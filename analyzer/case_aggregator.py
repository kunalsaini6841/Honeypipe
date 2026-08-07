"""
case_aggregator.py
──────────────────
Roll up many per-PCAP analyses under ``output/live/<DAY>/pcaps/*/`` into
a single day-level case at ``output/live/<DAY>/``.

The aggregator never re-runs Suricata or Zeek — each PCAP has already
been analysed individually and has its own ``report.json``. This module
just merges those existing per-PCAP reports into one day-level view so
the dashboard can show "today's traffic" as a single case.

When the aggregator runs
────────────────────────
* On demand via ``POST /api/cases/<day>/rebuild``.
* On API server startup, for any day folder whose per-PCAP contents
  have changed since the last aggregate was written.
* (Future) at midnight rollover via a daily scheduler.

Merge semantics
───────────────
* IPs              – union; risk_score = max; behaviour_class = the
                     highest-severity class seen for that IP; counts
                     (connection_count, bytes_sent, …) are summed.
* Domains          – union; label = highest of TRUSTED < SUSPICIOUS
                     < MALICIOUS; risk_score = max; flags = union.
* Suricata alerts  – concatenated (no dedup — the same signature firing
                     in 50 PCAPs is itself signal).
* Summary counts   – summed.
* raw_intel        – union of IPs / domains / URLs / blobs / encoded
                     payloads / user_agents; truncated flag preserved
                     when any child reported truncation.
* zeek             – intentionally NOT merged. Per-PCAP zeek tables
                     stay reachable via the child case's
                     ``/api/jobs/<pcap_id>/zeek`` endpoint.

The result has the same on-disk shape as a per-PCAP report.json so the
existing dashboard plumbing (summary.json, /api/jobs/<id>, CSV exports)
works unchanged on day cases.
"""
from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from analyzer.index_db import IndexDB

log = logging.getLogger(__name__)


# Higher index = more severe. Used to pick the "winning" class when the
# same IP appears in multiple PCAPs with different behaviour labels.
_BEHAVIOUR_SEVERITY = [
    "Benign / Unknown",
    "Suspicious / Probing",
    "DNS Reconnaissance",
    "Web Scanner / Crawler",
    "Port Scanner",
    "Brute Forcer",
    "Spam / SMTP Abuse",
    "DDoS / Flood",
    "Phishing / Credential Theft",
    "Malware / Exploit Delivery",
    "IoT Botnet (Mirai/Mozi)",
    "Data Exfiltration",
    "Botnet C2 / RAT",
    "Malicious (Unclassified)",
]
_BEHAVIOUR_RANK = {name: i for i, name in enumerate(_BEHAVIOUR_SEVERITY)}

_DOMAIN_LABEL_RANK = {"TRUSTED": 0, "SUSPICIOUS": 1, "MALICIOUS": 2, "UNKNOWN": 0}


def aggregate_day(day: str, output_root: Path) -> dict | None:
    """Build and return the aggregated report for ``output/live/<day>/``.

    Returns ``None`` when the day folder has no per-PCAP children — the
    caller decides whether that's an error or a no-op.

    Side-effect-free: this function reads per-PCAP reports but does not
    write anything to disk. Use :func:`write_day_aggregate` to persist
    the result and update the index.
    """
    day_dir = output_root / "live" / day
    pcaps_dir = day_dir / "pcaps"
    if not pcaps_dir.is_dir():
        return None
    children = sorted(p for p in pcaps_dir.iterdir() if p.is_dir())
    if not children:
        return None

    per_pcap: list[dict] = []
    for child in children:
        rj = child / "report.json"
        if not rj.exists():
            continue
        try:
            with open(rj, encoding="utf-8") as f:
                per_pcap.append(json.load(f))
        except (OSError, json.JSONDecodeError) as e:
            log.warning("aggregate_day: skipping unreadable %s: %s", rj, e)
            continue

    if not per_pcap:
        return None

    return _merge_reports(day, per_pcap, output_root)


def write_day_aggregate(day: str, output_root: Path) -> Path | None:
    """Aggregate *day* and write the result to ``output/live/<day>/``.

    Produces (atomically, via tmp + os.replace):
      * report.json   — full aggregated report
      * summary.json  — slim meta + summary (same shape as per-PCAP)

    Also upserts a row into ``output/index.sqlite`` with
    ``case_type='day'`` and ``parent_case=NULL`` so the day appears in
    the dashboard's case list.

    Returns the path of the written ``report.json``, or ``None`` if the
    day had no per-PCAP children to aggregate.
    """
    report = aggregate_day(day, output_root)
    if report is None:
        return None

    day_dir = output_root / "live" / day
    day_dir.mkdir(parents=True, exist_ok=True)

    report_path = day_dir / "report.json"
    _atomic_write_json(report_path, report)

    summary_path = day_dir / "summary.json"
    _atomic_write_json(summary_path, {
        "meta":    report.get("meta", {}),
        "summary": report.get("summary", {}),
    })

    # Mirror the per-PCAP CSV exports so day-level downloads work too.
    _write_ip_csv(day_dir / "ip_profiles.csv",
                  report.get("ip_profiles", []) or [])
    _write_domain_csv(day_dir / "domain_intel.csv",
                      report.get("domain_intel", []) or [])

    try:
        db = IndexDB.for_output(output_root)
        db.upsert_job(
            job_id=day,
            report=report,
            ip_profiles=report.get("ip_profiles", []) or [],
            domain_results=report.get("domain_intel", []) or [],
            source="live",
            case_type="day",
            parent_case=None,
            # The day-case is a synthetic aggregate — its IPs already live in
            # ip_history via the per-PCAP children (which _recompute_ip_history
            # excludes day rows to avoid double-counting anyway). Recomputing
            # here is both redundant AND overflows SQLite's bound-variable
            # limit on busy days (one IN(...) over 100k+ IPs → "too many SQL
            # variables"), which silently dropped the day from the Cases list.
            recompute_history=False,
        )
    except Exception as e:
        log.warning("Day-case index upsert failed for %s: %s", day, e)

    return report_path


# ───── Merge implementation ─────

def _merge_reports(day: str, per_pcap: list[dict],
                   output_root: Path) -> dict:
    """Build the merged report dict for *day* from *per_pcap* children.

    All merge work lives here so the shape is in one place. Refactor
    candidates if this grows further: break each section (ips, domains,
    intel, alerts) into its own helper.
    """
    # ── Meta + summary scaffolding ────────────────────────────────
    pcap_count = len(per_pcap)
    pcap_sources = [
        (r.get("meta", {}) or {}).get("pcap", "") for r in per_pcap
    ]
    pcap_size_total = sum(
        int((r.get("meta", {}) or {}).get("pcap_size_b") or 0)
        for r in per_pcap
    )
    meta = {
        "job_id":      day,
        "case_type":   "day",
        "day":         day,
        "pcap_count":  pcap_count,
        "pcap_size_b": pcap_size_total,
        "pcap":        f"<day aggregate: {pcap_count} PCAPs>",
        "timestamp":   datetime.now(timezone.utc).isoformat(),
        "pcap_paths":  pcap_sources,
    }

    # ── IP profiles ───────────────────────────────────────────────
    ip_merged: dict[str, dict] = {}
    for r in per_pcap:
        for p in r.get("ip_profiles", []) or []:
            ip = p.get("ip")
            if not ip:
                continue
            existing = ip_merged.get(ip)
            if existing is None:
                ip_merged[ip] = _merge_ip_seed(p)
            else:
                _merge_ip_into(existing, p)
    ip_profiles = sorted(
        ip_merged.values(), key=lambda x: x.get("risk_score", 0), reverse=True,
    )

    # ── Domain intel ──────────────────────────────────────────────
    dom_merged: dict[str, dict] = {}
    for r in per_pcap:
        for d in r.get("domain_intel", []) or []:
            name = d.get("domain")
            if not name:
                continue
            existing = dom_merged.get(name)
            if existing is None:
                dom_merged[name] = dict(d)
            else:
                _merge_domain_into(existing, d)
    domain_intel = sorted(
        dom_merged.values(), key=lambda x: x.get("risk_score", 0), reverse=True,
    )

    # ── Suricata alerts (concat) ──────────────────────────────────
    suricata_alerts: list[dict] = []
    severity_counts: dict[str, int] = {}
    for r in per_pcap:
        for a in r.get("suricata_alerts", []) or []:
            suricata_alerts.append(a)
            sev = str(a.get("severity") or "?")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

    # ── raw_intel union ───────────────────────────────────────────
    raw_intel = _merge_raw_intel(per_pcap)

    # ── Summary counts (sum/aggregate from per-PCAP summary blocks)
    summary = _merge_summary([r.get("summary", {}) or {} for r in per_pcap])
    # Re-derive a few counts from the merged data so the aggregated view
    # is internally consistent (per-PCAP totals would double-count IPs
    # that appear in multiple PCAPs).
    summary["total_ips_profiled"] = len(ip_profiles)
    summary["high_risk_ips"] = sum(
        1 for p in ip_profiles if p.get("risk_score", 0) >= 65
    )
    summary["suspicious_ips"] = sum(
        1 for p in ip_profiles if 30 <= p.get("risk_score", 0) < 65
    )
    summary["total_domains"] = len(domain_intel)
    summary["malicious_domains"] = sum(
        1 for d in domain_intel if d.get("label") == "MALICIOUS"
    )
    summary["suspicious_domains"] = sum(
        1 for d in domain_intel if d.get("label") == "SUSPICIOUS"
    )
    summary["severity_counts"] = severity_counts
    summary["pcap_count"] = pcap_count

    # ── Top threats — same selectors as the per-PCAP report ───────
    high_risk_ips = [p for p in ip_profiles if p.get("risk_score", 0) >= 65]
    malicious_domains = [d for d in domain_intel
                         if d.get("label") == "MALICIOUS"]
    suspicious_domains = [d for d in domain_intel
                          if d.get("label") == "SUSPICIOUS"]

    return {
        "meta":    meta,
        "summary": summary,
        "top_threats": {
            "high_risk_ips":      high_risk_ips[:20],
            "malicious_domains":  malicious_domains[:30],
            "suspicious_domains": suspicious_domains[:20],
        },
        "suricata_alerts": suricata_alerts,
        # Zeek tables are not aggregated; analysts drill into the per-PCAP
        # case folder to inspect raw protocol logs.
        "zeek":         {},
        "ip_profiles":  ip_profiles,
        "domain_intel": domain_intel,
        "raw_intel":    raw_intel,
    }


def _merge_ip_seed(p: dict) -> dict:
    """Initial merged IP profile entry — deep enough to avoid sharing
    mutable state with the per-PCAP source dict on subsequent merges."""
    seed = dict(p)
    for key in ("protocols", "services", "ports_targeted", "src_ports",
                "user_agents", "dns_queries", "ssl_snis", "ja3_hashes",
                "raw_behaviour_signals", "http_requests", "smtp_activity",
                "files_seen", "suricata_alerts"):
        v = seed.get(key)
        seed[key] = list(v) if isinstance(v, (list, tuple, set)) else []
    seed["conn_states"] = dict(p.get("conn_states") or {})
    return seed


def _merge_ip_into(dst: dict, src: dict) -> None:
    """Fold *src* (a per-PCAP IP profile) into *dst* (the running merge).
    Pure side-effect on *dst*; *src* is read-only."""
    # Risk: take the max — the most-alarming run wins.
    dst["risk_score"] = max(dst.get("risk_score", 0) or 0,
                            src.get("risk_score", 0) or 0)

    # Behaviour class: pick the highest-severity. Unknown classes get
    # rank 0 so they never displace a known label.
    new_class = src.get("behaviour_class") or ""
    cur_class = dst.get("behaviour_class") or ""
    if (_BEHAVIOUR_RANK.get(new_class, 0)
            > _BEHAVIOUR_RANK.get(cur_class, 0)):
        dst["behaviour_class"] = new_class

    # Counts — sum.
    for key in ("connection_count", "bytes_sent", "bytes_recv",
                "total_bytes", "packets_sent", "alert_count"):
        dst[key] = (dst.get(key, 0) or 0) + (src.get(key, 0) or 0)

    # conn_states (dict of state → count) — element-wise sum.
    cs_dst = dst.get("conn_states") or {}
    for k, v in (src.get("conn_states") or {}).items():
        cs_dst[k] = (cs_dst.get(k, 0) or 0) + int(v or 0)
    dst["conn_states"] = cs_dst

    # Union lists — order doesn't matter for the dashboard.
    for key in ("protocols", "services", "ports_targeted", "src_ports",
                "user_agents", "dns_queries", "ssl_snis", "ja3_hashes",
                "raw_behaviour_signals", "suricata_alerts",
                "http_requests", "smtp_activity", "files_seen"):
        dst[key] = _union_list(dst.get(key), src.get(key))

    # GeoIP / direction — prefer the existing value, fill from src only
    # if dst is empty.
    for key in ("country", "country_code", "city", "asn", "org",
                "direction", "first_seen"):
        if not dst.get(key) and src.get(key):
            dst[key] = src[key]
    # last_seen — keep the latest.
    if src.get("last_seen") and src["last_seen"] > (dst.get("last_seen") or ""):
        dst["last_seen"] = src["last_seen"]
    # first_seen — keep the earliest.
    if src.get("first_seen"):
        cur_first = dst.get("first_seen") or ""
        if not cur_first or src["first_seen"] < cur_first:
            dst["first_seen"] = src["first_seen"]


def _merge_domain_into(dst: dict, src: dict) -> None:
    """Fold *src* domain row into *dst*."""
    new_rank = _DOMAIN_LABEL_RANK.get(src.get("label") or "", 0)
    cur_rank = _DOMAIN_LABEL_RANK.get(dst.get("label") or "", 0)
    if new_rank > cur_rank:
        dst["label"] = src.get("label")
    dst["risk_score"] = max(dst.get("risk_score", 0) or 0,
                            src.get("risk_score", 0) or 0)
    dst["confidence"] = max(dst.get("confidence", 0.0) or 0.0,
                            src.get("confidence", 0.0) or 0.0)
    dst["flags"] = _union_list(dst.get("flags"), src.get("flags"))


def _merge_raw_intel(per_pcap: list[dict]) -> dict:
    """Union the ``raw_intel`` blocks across *per_pcap*. Lists are
    deduplicated by stringification — a coarse but consistent heuristic
    that matches the way the dashboard renders these rows."""
    out: dict = {
        "ips":          [],
        "urls":         [],
        "base64_blobs": [],
        "url_encoded":  [],
        "user_agents":  [],
        "truncated":    {},
    }
    seen: dict[str, set] = {
        "ips":          set(),
        "urls":         set(),
        "base64_blobs": set(),
        "url_encoded":  set(),
        "user_agents":  set(),
    }
    for r in per_pcap:
        ri = r.get("raw_intel", {}) or {}
        for key in seen:
            for item in ri.get(key, []) or []:
                fingerprint = _intel_fingerprint(key, item)
                if fingerprint in seen[key]:
                    continue
                seen[key].add(fingerprint)
                out[key].append(item)
        # Propagate truncation flags — if any child was truncated, the
        # aggregate is at least as truncated for that bucket.
        for k, v in (ri.get("truncated") or {}).items():
            if k not in out["truncated"]:
                out["truncated"][k] = v
    return out


def _intel_fingerprint(bucket: str, item) -> str:
    """Stable string for dedup in :func:`_merge_raw_intel`.
    Records are dicts in most buckets; collapse to a key that captures
    the user-visible identity (URL string, hash, etc.)."""
    if isinstance(item, dict):
        if bucket == "urls":
            return str(item.get("url", ""))
        if bucket == "base64_blobs":
            return str(item.get("decoded_hex") or item.get("raw") or "")
        if bucket == "url_encoded":
            return str(item.get("raw") or item.get("decoded") or "")
        # Fall through — use the JSON serialisation as identity.
        try:
            return json.dumps(item, sort_keys=True, default=str)
        except TypeError:
            return repr(item)
    return str(item)


def _merge_summary(blocks: Iterable[dict]) -> dict:
    """Sum simple numeric summary fields. List-typed entries (zeek row
    counts) are summed element-wise."""
    out: dict = {}
    int_keys = (
        "suricata_events", "suricata_alerts",
        "urls_extracted", "base64_blobs", "url_encoded_hits",
    )
    for block in blocks:
        for k in int_keys:
            out[k] = (out.get(k, 0) or 0) + int(block.get(k) or 0)
    return out


def _union_list(a, b) -> list:
    """Union *a* and *b* preserving insertion order and deduping by
    stringified identity (so dicts and primitives both work)."""
    out: list = []
    seen: set = set()
    for src in (a or [], b or []):
        for item in src:
            fp = _fingerprint(item)
            if fp in seen:
                continue
            seen.add(fp)
            out.append(item)
    return out


def _fingerprint(x) -> str:
    if isinstance(x, (dict, list)):
        try:
            return json.dumps(x, sort_keys=True, default=str)
        except TypeError:
            return repr(x)
    return str(x)


# ───── On-disk artifacts ─────

def _atomic_write_json(path: Path, payload) -> None:
    """Write *payload* to *path* atomically via tmp + os.replace, matching
    ReportWriter's atomic-write contract so concurrent readers never see
    a half-written file."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)
    os.replace(tmp, path)


# IPv4-shape guard for CSV: viewers that treat '.' as a thousands
# separator strip the dots from 3-3-3-3 IPs (159.223.189.180 →
# 159223189180). Wrapping as ="x.x.x.x" forces text. Mirrors api.py's
# _csv_cell and dashboard.html's _csvCell so every CSV path is consistent.
_IPV4_CSV_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


def _write_ip_csv(path: Path, profiles: list) -> None:
    import csv
    fields = [
        "ip", "risk_score", "behaviour_class", "direction",
        "country", "country_code", "city", "asn", "org",
        "connection_count", "bytes_sent", "bytes_recv", "total_bytes",
        "packets_sent", "alert_count",
        "protocols", "services", "ports_targeted",
        "first_seen", "last_seen",
        "user_agents", "dns_queries", "ssl_snis", "ja3_hashes",
        "raw_behaviour_signals",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for p in profiles:
            row = dict(p)
            # Excel/locale guard: wrap IPv4 so '.'-as-thousands-separator
            # viewers don't strip the dots (159.223.189.180 → 159223189180).
            ip = row.get("ip")
            if isinstance(ip, str) and _IPV4_CSV_RE.match(ip):
                row["ip"] = f'="{ip}"'
            for k in ("protocols", "services", "user_agents", "dns_queries",
                      "ssl_snis", "ja3_hashes", "raw_behaviour_signals"):
                v = row.get(k)
                if isinstance(v, (list, tuple, set)):
                    row[k] = " | ".join(str(x) for x in v)
            v = row.get("ports_targeted")
            if isinstance(v, (list, tuple, set)):
                row["ports_targeted"] = " ".join(str(x) for x in v)
            try:
                w.writerow(row)
            except (ValueError, TypeError):
                continue


def _write_domain_csv(path: Path, domains: list) -> None:
    import csv
    fields = ["domain", "label", "risk_score", "confidence", "flags"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for d in sorted(domains,
                        key=lambda x: x.get("risk_score", 0), reverse=True):
            row = dict(d)
            v = row.get("flags")
            if isinstance(v, (list, tuple, set)):
                row["flags"] = " | ".join(str(x) for x in v)
            try:
                w.writerow(row)
            except (ValueError, TypeError):
                continue


# ───── Helpers used by the API for "which days have pending rebuilds" ─────

def list_live_day_dirs(output_root: Path) -> list[str]:
    """Return the day strings (YYYY-MM-DD) that have at least one
    per-PCAP child under ``output/live/<day>/pcaps/``. Sorted descending."""
    live_root = output_root / "live"
    if not live_root.is_dir():
        return []
    days: list[str] = []
    for entry in live_root.iterdir():
        if not entry.is_dir():
            continue
        # Skip if the entry looks like a per-PCAP case folder (legacy
        # layout from before bucketing). Day folders are YYYY-MM-DD.
        if not _is_day_name(entry.name):
            continue
        if (entry / "pcaps").is_dir():
            days.append(entry.name)
    days.sort(reverse=True)
    return days


def _is_day_name(name: str) -> bool:
    if len(name) != 10 or name[4] != "-" or name[7] != "-":
        return False
    try:
        datetime.strptime(name, "%Y-%m-%d")
        return True
    except ValueError:
        return False


def is_aggregate_stale(day: str, output_root: Path) -> bool:
    """True when ``output/live/<day>/report.json`` is missing OR older
    than any per-PCAP report under that day. Used at server startup to
    decide whether to rebuild without doing the full aggregation work."""
    day_dir = output_root / "live" / day
    agg = day_dir / "report.json"
    pcaps_dir = day_dir / "pcaps"
    if not pcaps_dir.is_dir():
        return False
    try:
        agg_mtime = agg.stat().st_mtime if agg.exists() else 0.0
    except OSError:
        agg_mtime = 0.0
    for child in pcaps_dir.iterdir():
        rj = child / "report.json"
        if not rj.exists():
            continue
        try:
            if rj.stat().st_mtime > agg_mtime:
                return True
        except OSError:
            continue
    return False
