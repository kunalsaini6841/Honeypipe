#!/usr/bin/env python3
"""
file_intel_backfill.py
──────────────────────
One-shot enricher that walks every report.json on disk, runs the VT /
MISP lookup chain against any zeek files.log hash that doesn't already
carry enrichment fields, writes the enriched fields back into the
report.json file, and (optionally) re-publishes the modified zeek
section to the honeypipe-ops-zeek-files-* ES index.

Why this exists
───────────────
analyzer/file_intel.py runs in-line during pipeline processing, but
reports written BEFORE that module existed have no enrichment. This
script back-fills them so historical files.log rows pick up the same
🦠 IOC badge in the dashboard.

Safe to run repeatedly
──────────────────────
* All lookups go through the FileIntelEnricher's SQLite cache. A hash
  that's already been queried (hit OR no-match) is never re-queried.
* The VT rate limiter (4 req/min on the free tier) is enforced
  transparently — the script blocks when the budget is empty.
* The report.json overwrite is atomic (tmp + rename).
* Resumable: kill it any time. The cache means the next run picks up
  where the last one left off in O(1) per already-seen hash.

Usage
─────
  python3 scripts/file_intel_backfill.py                     # full run
  python3 scripts/file_intel_backfill.py --no-publish        # disk only, skip ES
  python3 scripts/file_intel_backfill.py --max-lookups 100   # cap fresh VT calls
  python3 scripts/file_intel_backfill.py --since 2026-05-01  # newer reports first
  python3 scripts/file_intel_backfill.py --dry-run           # report what would change
"""
from __future__ import annotations

import argparse
import glob
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Optional

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

from config import load_config
from analyzer.file_intel import FileIntelEnricher
from analyzer.es_writer import get_writer
from analyzer.index_db import IndexDB


_HASH_KEYS = ("sha256", "sha1", "md5")
_ENRICH_KEYS = ("malware_family", "vt_detections", "vt_total_engines",
                "first_submission", "intel_source")


def _classify_path(report_path: Path) -> tuple[str, str, Optional[str]]:
    """Mirror es_backfill._classify_path so re-publish uses the same
    source / case_type / parent_case tagging the live pipeline did."""
    parts = report_path.parts
    if "live" in parts:
        day_idx = parts.index("live") + 1
        parent = parts[day_idx] if day_idx < len(parts) else None
        return ("live", "pcap", parent)
    if "manual" in parts:
        return ("manual", "pcap", None)
    return ("legacy", "pcap", None)


def _path_day(p: Path) -> str:
    for part in p.parts:
        if len(part) == 10 and part[4] == "-" and part[7] == "-":
            return part
    return ""


def _safe_port(combined: Optional[str]) -> Optional[int]:
    if not combined or ":" not in combined:
        return None
    try:
        return int(combined.rsplit(":", 1)[1])
    except (ValueError, IndexError):
        return None


def _is_enriched(row: dict) -> bool:
    """A files.log row is considered enriched when either
    vt_detections>0 or malware_family is set (matches the rendering
    rule in dashboard.html so we never re-look-up rows that already
    show a 🦠 badge)."""
    if int(row.get("vt_detections") or 0) > 0:
        return True
    if (row.get("malware_family") or "").strip():
        return True
    return False


def _collect_hashes(files_rows: list[dict]) -> tuple[set[str], dict[str, list[dict]]]:
    """Return (unique_hashes, hash → rows). Skips rows already enriched
    so we don't waste lookups on hashes already tagged in this report."""
    hash_to_rows: dict[str, list[dict]] = {}
    for row in files_rows:
        if _is_enriched(row):
            continue
        for k in _HASH_KEYS:
            v = (row.get(k) or "").strip().lower()
            if v:
                hash_to_rows.setdefault(v, []).append(row)
    return set(hash_to_rows.keys()), hash_to_rows


def _apply_enrichment(intel_map: dict[str, dict],
                      hash_to_rows: dict[str, list[dict]]) -> int:
    """Stamp enrichment fields onto the original report.json row dicts.
    Returns the number of rows actually modified."""
    touched = 0
    seen_ids: set[int] = set()
    for h, intel in intel_map.items():
        for row in hash_to_rows.get(h, []):
            rid = id(row)
            if rid in seen_ids:
                continue
            seen_ids.add(rid)
            row["malware_family"]   = intel.get("malware_family", "")
            row["vt_detections"]    = int(intel.get("vt_detections", 0))
            row["vt_total_engines"] = int(intel.get("vt_total_engines", 0))
            row["first_submission"] = intel.get("first_submission", "")
            row["intel_source"]     = intel.get("source", "")
            touched += 1
    return touched


def _atomic_write_json(path: Path, payload: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, path)


def _build_writer_kwargs(report: dict, path: Path) -> dict:
    """Re-shape the projected report.json sections into the kwargs
    OperationalESWriter.publish_report expects. Mirrors es_backfill.py."""
    raw_alerts = []
    for a in (report.get("suricata_alerts") or []):
        raw_alerts.append({
            "event_type": "alert",
            "timestamp":  a.get("timestamp"),
            "src_ip":     (a.get("src", "") or "").split(":")[0] or None,
            "src_port":   _safe_port(a.get("src")),
            "dest_ip":    (a.get("dst", "") or "").split(":")[0] or None,
            "dest_port":  _safe_port(a.get("dst")),
            "proto":      a.get("proto"),
            "alert": {
                "signature": a.get("signature"),
                "category":  a.get("category"),
                "severity":  a.get("severity"),
            },
        })

    source, case_type, parent_case = _classify_path(path)
    return {
        "report":              report,
        "ip_profiles":         report.get("ip_profiles", []) or [],
        "domain_results":      report.get("domain_intel", []) or [],
        "suricata_alerts_raw": raw_alerts,
        "zeek_logs":           report.get("zeek", {}) or {},
        "intel":               report.get("raw_intel", {}) or {},
        "source":              source,
        "case_type":           case_type,
        "parent_case":         parent_case,
    }


def main() -> int:
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--config", default="config.yaml")
    p.add_argument("--output-dir", default="output")
    p.add_argument("--since", default=None,
                   help="Only process reports with day-stamp >= this (YYYY-MM-DD)")
    p.add_argument("--limit", type=int, default=0,
                   help="Stop after N reports (0 = no cap)")
    p.add_argument("--max-lookups", type=int, default=0,
                   help="Hard cap on fresh (uncached) VT/MISP lookups for "
                        "this run. 0 = unlimited. Cache hits never count.")
    p.add_argument("--no-publish", action="store_true",
                   help="Update report.json but skip ES re-publish")
    p.add_argument("--dry-run", action="store_true",
                   help="Don't write report.json or publish; just print "
                        "what would change")
    args = p.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname).1s %(name)s · %(message)s",
        datefmt="%H:%M:%S",
    )
    log = logging.getLogger("file_intel_backfill")

    cfg = load_config(args.config)

    # ── enricher: lift the per-PCAP budget so the only throttle is the
    # 4 req/min rate limiter on the wire.
    enricher = FileIntelEnricher(cfg, log, output_dir=Path(args.output_dir))
    if not enricher.enabled:
        log.error("file_intel disabled — no VT API key or MISP URL in "
                  "config.yaml. Nothing to do.")
        return 1
    enricher.max_per_pcap = 10 ** 9  # effectively unlimited per call

    # ── ES writer (only needed when we re-publish)
    writer = None
    db = None
    if not args.no_publish and not args.dry_run:
        writer = get_writer(cfg)
        if writer is None:
            log.warning("ES writer not configured — falling back to "
                        "--no-publish mode")
        elif not writer.is_enabled():
            log.warning("ES unreachable at %s — falling back to "
                        "--no-publish mode", writer.host)
            writer = None
        else:
            db = IndexDB.for_output(Path(args.output_dir).resolve())

    # ── find every report.json
    out = Path(args.output_dir).resolve()
    patterns = [
        f"{out}/live/*/pcaps/*/report.json",
        f"{out}/manual/*/report.json",
        f"{out}/*/report.json",
    ]
    paths: list[Path] = []
    for pat in patterns:
        for path in glob.glob(pat):
            paths.append(Path(path))
    paths = sorted(set(paths))
    if args.since:
        paths = [p for p in paths if _path_day(p) >= args.since]
    if args.limit:
        paths = paths[:args.limit]
    if not paths:
        log.info("no report.json files matched the filters")
        return 0

    log.info("scanning %d report.json files (publish=%s, dry_run=%s, "
             "max_lookups=%s)",
             len(paths), bool(writer), args.dry_run,
             args.max_lookups or "unlimited")

    started = time.monotonic()
    reports_updated = 0
    reports_published = 0
    rows_enriched = 0
    fresh_lookups_done = 0
    skipped_no_hashes = 0
    skipped_already_enriched = 0
    failed = 0

    for i, path in enumerate(paths, 1):
        try:
            with open(path, encoding="utf-8") as f:
                report = json.load(f)
        except Exception as e:
            log.warning("[%d/%d] read failed %s: %s",
                        i, len(paths), path.name, e)
            failed += 1
            continue

        files_rows = (report.get("zeek") or {}).get("files.log") or []
        if not files_rows:
            skipped_no_hashes += 1
            continue

        unique_hashes, hash_to_rows = _collect_hashes(files_rows)
        if not unique_hashes:
            skipped_already_enriched += 1
            continue

        # Snapshot cache state BEFORE this report so we can count
        # exactly how many fresh wire lookups this report cost.
        before_misses = sum(1 for h in unique_hashes
                            if enricher._get_cached(h) is None)

        # Global lookup budget (for callers who want to bound the run).
        if args.max_lookups and fresh_lookups_done >= args.max_lookups:
            log.info("[%d/%d] global lookup cap (%d) reached — stopping",
                     i, len(paths), args.max_lookups)
            break
        if args.max_lookups:
            remaining = args.max_lookups - fresh_lookups_done
            enricher.max_per_pcap = remaining

        try:
            intel_map = enricher.enrich_hashes(unique_hashes)
        except Exception as e:
            log.warning("[%d/%d] enrich failed for %s: %s",
                        i, len(paths), path.name, e)
            failed += 1
            continue

        # Count fresh wire calls (cache misses we actually resolved this call).
        after_misses = sum(1 for h in unique_hashes
                           if enricher._get_cached(h) is None)
        fresh_this_call = max(0, before_misses - after_misses)
        fresh_lookups_done += fresh_this_call

        touched = _apply_enrichment(intel_map, hash_to_rows)
        rows_enriched += touched

        if touched == 0:
            # No matches — but the cache now knows that, so future runs
            # skip these hashes for free. Don't rewrite the file.
            if i % 25 == 0 or i == len(paths):
                _emit_progress(log, i, len(paths), started,
                               reports_updated, rows_enriched,
                               fresh_lookups_done)
            continue

        if args.dry_run:
            log.info("[%d/%d] DRY %s · %d rows would be enriched "
                     "(%d fresh lookups)",
                     i, len(paths), path.parent.name, touched, fresh_this_call)
            continue

        try:
            _atomic_write_json(path, report)
            reports_updated += 1
        except Exception as e:
            log.warning("[%d/%d] write failed %s: %s",
                        i, len(paths), path.name, e)
            failed += 1
            continue

        if writer is not None:
            try:
                writer.publish_report(
                    **_build_writer_kwargs(report, path),
                    index_db=db,
                )
                reports_published += 1
            except Exception as e:
                log.warning("[%d/%d] publish failed %s: %s",
                            i, len(paths), path.name, e)

        if i % 25 == 0 or i == len(paths):
            _emit_progress(log, i, len(paths), started,
                           reports_updated, rows_enriched,
                           fresh_lookups_done)

    elapsed = time.monotonic() - started
    print()
    log.info("done in %.1fs", elapsed)
    log.info("  reports scanned:           %d", len(paths))
    log.info("  reports updated on disk:   %d", reports_updated)
    log.info("  reports re-published to ES:%d", reports_published)
    log.info("  files.log rows enriched:   %d", rows_enriched)
    log.info("  fresh wire lookups:        %d", fresh_lookups_done)
    log.info("  skipped (no files.log):    %d", skipped_no_hashes)
    log.info("  skipped (already enriched):%d", skipped_already_enriched)
    log.info("  failed:                    %d", failed)
    return 0 if failed == 0 else 2


def _emit_progress(log, i, total, started,
                   reports_updated, rows_enriched, fresh_lookups):
    elapsed = time.monotonic() - started
    rate = i / max(0.001, elapsed)
    eta = (total - i) / max(0.001, rate)
    log.info("[%d/%d] %.1f r/s · ETA %.0fs · updated=%d · rows_tagged=%d "
             "· fresh_lookups=%d",
             i, total, rate, eta, reports_updated, rows_enriched,
             fresh_lookups)


if __name__ == "__main__":
    sys.exit(main())
