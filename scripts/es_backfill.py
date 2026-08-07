#!/usr/bin/env python3
"""
es_backfill.py
──────────────
One-shot publisher that walks every report.json on disk and pushes
its sections to the honeypipe-ops-* ES indices via the same
OperationalESWriter that ReportWriter uses live.

Use this when:
  • You added the ES write path (Phase B) AFTER the original PCAPs
    were processed, so SQLite has the data but ES doesn't.
  • You changed the @timestamp derivation (e.g. from processing time
    to packet capture time) and want existing docs re-published.

It's idempotent — each doc has a stable _id (job_id+ip etc.) so
re-running just upserts the same docs.

Usage:
  python3 scripts/es_backfill.py                # all live + manual reports
  python3 scripts/es_backfill.py --since YYYY-MM-DD
  python3 scripts/es_backfill.py --limit 100    # only the first N
  python3 scripts/es_backfill.py --dry-run      # parse but don't publish
"""
import argparse
import glob
import json
import os
import sys
import time
from pathlib import Path
from typing import Optional

# Add project root to path so we can import analyzer.* / config
HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

from config import load_config
from analyzer.es_writer import get_writer
from analyzer.index_db import IndexDB


def _classify_path(report_path: Path) -> tuple[str, str, Optional[str]]:
    """Replicate ReportWriter._classify_path's source/case_type logic
    from a disk path. (source, case_type, parent_case)"""
    parts = report_path.parts
    if "live" in parts:
        # output/live/<DAY>/pcaps/<job>/report.json
        day_idx = parts.index("live") + 1
        parent = parts[day_idx] if day_idx < len(parts) else None
        return ("live", "pcap", parent)
    if "manual" in parts:
        return ("manual", "pcap", None)
    return ("legacy", "pcap", None)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", default="config.yaml")
    p.add_argument("--output-dir", default="output",
                   help="Root output directory (default: output)")
    p.add_argument("--since", default=None,
                   help="Only publish reports whose path day-stamp is >= this (YYYY-MM-DD)")
    p.add_argument("--days", default=None,
                   help="Comma-separated EXACT YYYY-MM-DD day(s) to publish "
                        "(overrides --since). Use this to publish only the "
                        "freshly-processed day(s) instead of everything since.")
    p.add_argument("--limit", type=int, default=0,
                   help="Stop after N reports (0 = no limit)")
    p.add_argument("--dry-run", action="store_true",
                   help="Read + parse but don't publish to ES")
    args = p.parse_args()

    cfg = load_config(args.config)
    writer = get_writer(cfg)
    if writer is None:
        print("[backfill] Operational ES writer not available "
              "(config.elasticsearch.host empty or SDK missing)")
        return 1
    if not args.dry_run and not writer.is_enabled():
        print(f"[backfill] ES unreachable at {writer.host}")
        return 1
    print(f"[backfill] writer={writer.host}  output_dir={args.output_dir}  "
          f"dry_run={args.dry_run}")

    # Walk live + manual + legacy reports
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
    if args.days:
        want = {d.strip() for d in args.days.split(",") if d.strip()}
        paths = [p for p in paths if _path_day(p) in want]
    elif args.since:
        paths = [p for p in paths if _path_day(p) >= args.since]
    if args.limit:
        paths = paths[:args.limit]
    if not paths:
        print("[backfill] No report.json files matched the filters.")
        return 0
    print(f"[backfill] {len(paths)} report.json files to publish")

    db = IndexDB.for_output(out)  # for persistence enrichment

    started = time.monotonic()
    succeeded = failed = 0
    total_counters = {"job": 0, "ips": 0, "urls": 0,
                      "domains": 0, "alerts": 0, "zeek": 0}
    for i, path in enumerate(paths, 1):
        try:
            with open(path, encoding="utf-8") as f:
                report = json.load(f)
        except Exception as e:
            print(f"  [{i}/{len(paths)}] FAILED to read {path.name}: {e}")
            failed += 1
            continue

        job_id = report.get("meta", {}).get("job_id") \
                 or os.path.basename(path.parent)
        ip_profiles    = report.get("ip_profiles", []) or []
        domain_results = report.get("domain_intel", []) or []
        # Suricata alerts: report.json has the projected (flat) shape.
        # The writer's publish_report expects raw eve.json shape with
        # alert.{signature,severity}. Re-wrap to the nested shape so the
        # writer's projection logic works correctly.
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

        zeek_logs = report.get("zeek", {}) or {}
        # publish_report wants {"conn.log": [...], "dns.log": [...]}
        # report.json already stores it under "zeek" with those keys.
        intel = report.get("raw_intel", {}) or {}

        source, case_type, parent_case = _classify_path(path)

        if args.dry_run:
            print(f"  [{i}/{len(paths)}] DRY {job_id} "
                  f"(ips={len(ip_profiles)}, alerts={len(raw_alerts)})")
            succeeded += 1
            continue

        try:
            counters = writer.publish_report(
                report=report,
                ip_profiles=ip_profiles,
                domain_results=domain_results,
                suricata_alerts_raw=raw_alerts,
                zeek_logs=zeek_logs,
                intel=intel,
                source=source,
                case_type=case_type,
                parent_case=parent_case,
                index_db=db,
            )
            succeeded += 1
            for k in ("job", "ips", "urls", "domains", "alerts"):
                total_counters[k] += counters.get(k, 0) or 0
            for v in (counters.get("zeek") or {}).values():
                total_counters["zeek"] += v or 0
        except Exception as e:
            print(f"  [{i}/{len(paths)}] FAILED {job_id}: {e}")
            failed += 1
            continue

        if i % 25 == 0 or i == len(paths):
            elapsed = time.monotonic() - started
            rate = i / max(0.001, elapsed)
            eta = (len(paths) - i) / max(0.001, rate)
            print(f"  [{i}/{len(paths)}] OK · {rate:.1f}/s · ETA {eta:.0f}s · "
                  f"running totals: {total_counters}")

    print()
    print(f"[backfill] Done in {time.monotonic()-started:.1f}s")
    print(f"  succeeded: {succeeded}, failed: {failed}")
    print(f"  totals indexed: {total_counters}")
    return 0 if failed == 0 else 2


def _path_day(p: Path) -> str:
    """Extract YYYY-MM-DD from a path like output/live/2026-05-22/...
    Falls back to the file's mtime date when no day directory is present."""
    for part in p.parts:
        if len(part) == 10 and part[4] == "-" and part[7] == "-":
            return part
    try:
        from datetime import datetime, timezone
        return datetime.fromtimestamp(p.stat().st_mtime, timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        return ""


def _safe_port(combined: Optional[str]) -> Optional[int]:
    """`'1.2.3.4:80'` → `80`. Returns None when no port suffix."""
    if not combined or ":" not in combined:
        return None
    try:
        return int(combined.rsplit(":", 1)[1])
    except (ValueError, IndexError):
        return None


if __name__ == "__main__":
    sys.exit(main())
