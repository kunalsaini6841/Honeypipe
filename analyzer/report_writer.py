"""
report_writer.py  (v2)
──────────────────────
Writes:
  report.json          – full structured report (all data)
  report.txt           – human-readable threat brief
  ip_profiles.csv      – one row per IP (cybersecurity pivot table)
  domain_intel.csv     – one row per domain with ML risk score
"""

import csv
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

from analyzer.index_db import IndexDB


# Fields we expose per Zeek log type (kept compact so report.json stays
# small even on heavy PCAPs). Cap is per-log-type, per-job.
_ZEEK_ROW_CAP = 1000
_ZEEK_FIELDS: dict[str, list[str]] = {
    "conn.log": ["ts", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                 "proto", "service", "duration", "orig_bytes", "resp_bytes",
                 "conn_state", "history"],
    "dns.log":  ["ts", "id.orig_h", "id.resp_h", "proto",
                 "query", "qtype_name", "rcode_name", "answers"],
    "http.log": ["ts", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                 "method", "host", "uri", "user_agent", "status_code",
                 "response_body_len"],
    "ssl.log":  ["ts", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                 "version", "cipher", "server_name", "ja3", "ja3s"],
    "smtp.log": ["ts", "id.orig_h", "id.resp_h",
                 "helo", "mailfrom", "rcptto", "subject", "user_agent"],
    # files.log: Zeek-extracted file metadata. Hashes (MD5/SHA1/SHA256)
    # land here when base/files/hash is loaded (see zeek_runner.py).
    # `extracted` is the on-disk filename Zeek wrote under
    # <job>/zeek/extract_files/<name> — used by the download endpoint.
    # `fuid` + `conn_uids` are correlation pivots: fuid links to the file
    # globally; conn_uids ties this row back to conn.log / http.log /
    # smtp.log so analysts can follow how the file was delivered.
    # `source_url` is a synthesised field populated by _project_zeek from
    # the matching http.log request (method + host + uri).
    "files.log": ["ts", "fuid", "source",
                  "id.orig_h", "id.resp_h", "tx_hosts", "rx_hosts",
                  "conn_uids", "mime_type", "filename", "seen_bytes",
                  "md5", "sha1", "sha256", "extracted"],
}


def _synth_filename_from_url(source_url: str | None) -> str | None:
    """Best-effort filename synthesis from a 'METHOD host/uri' source_url.

    Returns the last path segment when it looks file-like (has a dot or is
    non-empty), else None. Used to give files.log rows a sensible filename
    when Zeek's protocol parser couldn't extract one (typical for HTTP GETs
    that don't carry Content-Disposition).
    """
    if not source_url:
        return None
    parts = source_url.split(maxsplit=1)
    if len(parts) < 2:
        return None
    rest = parts[1].split("?", 1)[0].split("#", 1)[0]
    if "/" not in rest:
        return None
    last = rest.rsplit("/", 1)[1].strip()
    return last or None


def _build_conn_uid_to_http(zeek_logs: dict) -> dict[str, str]:
    """Build a map of Zeek connection UID → 'METHOD host/uri' string.

    Used to enrich files.log rows with the URL the attacker served the
    file from (the "drop path").  Zeek's files.log carries ``conn_uids``
    (list of flow IDs); we look up the first one in http.log to get the
    request details.
    """
    out: dict[str, str] = {}
    for r in zeek_logs.get("http.log", []) or []:
        uid = r.get("uid")
        if not uid:
            continue
        method = (r.get("method") or "").strip()
        host   = (r.get("host")   or "").strip()
        uri    = (r.get("uri")    or "").strip()
        if host and not uri.startswith("/"):
            uri = "/" + uri if uri else ""
        out[uid] = f"{method} {host}{uri}".strip()
    return out


def _project_zeek(zeek_logs: dict) -> dict:
    """Build a compact projection of Zeek logs for inclusion in report.json.

    Each log type keeps only the columns declared in :data:`_ZEEK_FIELDS`
    and is capped at :data:`_ZEEK_ROW_CAP` rows. The raw TSVs on disk are
    untouched; this is purely a UI/export projection.

    files.log rows are additionally enriched with ``source_url`` (the
    HTTP request that delivered the file, when Zeek recorded one) so the
    dashboard can show "where the attacker dropped it from".
    """
    url_by_uid = _build_conn_uid_to_http(zeek_logs)
    out: dict[str, list[dict]] = {}
    for log_name, fields in _ZEEK_FIELDS.items():
        rows = zeek_logs.get(log_name, []) or []
        if not rows:
            out[log_name] = []
            continue
        picked = []
        for r in rows[:_ZEEK_ROW_CAP]:
            row = {f: r.get(f) for f in fields if r.get(f) is not None}
            if log_name == "files.log":
                # Zeek's TSV parser gives conn_uids / tx_hosts / rx_hosts
                # as a single string or comma-separated list depending on
                # version. Normalize all set-typed fields to lists so the
                # dashboard renders them consistently.
                for set_field in ("conn_uids", "tx_hosts", "rx_hosts"):
                    v = row.get(set_field)
                    if isinstance(v, str):
                        row[set_field] = [u for u in v.split(",") if u]
                conn_uids = row.get("conn_uids") or []
                if isinstance(conn_uids, str):
                    conn_uids = [u for u in conn_uids.split(",") if u]
                for uid in conn_uids:
                    if uid in url_by_uid:
                        row["source_url"] = url_by_uid[uid]
                        break
                # Zeek only sets `filename` when the protocol exposes one
                # (HTTP Content-Disposition, FTP RETR, SMTP attachments).
                # For most HTTP responses there isn't one — synthesize
                # from the URI's last path segment so the dashboard always
                # has *some* filename to show.
                if not row.get("filename"):
                    syn = _synth_filename_from_url(row.get("source_url"))
                    if syn:
                        row["filename"] = syn
            picked.append(row)
        out[log_name] = picked
    return out


class ReportWriter:

    def __init__(self, config: dict, logger: logging.Logger):
        self.cfg  = config.get("report", {})
        self.log  = logger.getChild("Report")
        self.formats = self.cfg.get("formats", ["json", "txt", "csv"])
        # Full config kept for downstream subsystems (e.g. the
        # operational ES writer in Phase B of the ES migration).
        # The writer is created lazily on first publish so importing
        # ReportWriter remains free when ES is disabled.
        self._full_config = config

        # File-hash threat-intel enricher. Lazy-imported so a missing
        # API key (or the whole module being absent) never blocks the
        # pipeline — it's a pure enrichment layer.
        self._file_intel = None
        if (config.get("file_intel") or {}).get("enabled", True):
            try:
                from analyzer.file_intel import FileIntelEnricher
                self._file_intel = FileIntelEnricher(
                    config, logger,
                    output_dir=Path(config.get("output_dir") or "output"),
                )
            except Exception as e:
                self.log.warning("file_intel disabled (%s); reports will "
                                 "not carry VT/MISP enrichment", e)

    # ─── Public API ───────────────────────────────────────────────────────────

    def write(
        self,
        job_id: str,
        pcap: Path,
        suricata_alerts: list,
        zeek_logs: dict,
        intel: dict,
        ip_profiles: list,
        domain_results: list,
        output_dir: Path,
    ) -> Path:

        report = self._build(
            job_id, pcap, suricata_alerts, zeek_logs,
            intel, ip_profiles, domain_results
        )

        paths = []
        if "json" in self.formats:
            paths.append(self._write_json(report, output_dir))
        if "txt" in self.formats:
            paths.append(self._write_txt(report, output_dir))
        if "csv" in self.formats:
            self._write_ip_csv(ip_profiles, output_dir)
            self._write_domain_csv(domain_results, output_dir)

        # summary.json is a tiny (~few KB) sibling of report.json that
        # the dashboard's job-list endpoint reads instead of parsing the
        # full report. Always written so backfill stays simple.
        self._write_summary(report, output_dir)

        # Index the job in output/index.sqlite so aggregate endpoints
        # (/api/summary, /api/reports/daily, /api/export/*.csv) can answer
        # in milliseconds without touching every report.json. The index
        # is a derived cache; failures here never block report writing.
        self._update_index(job_id, report, ip_profiles, domain_results,
                           output_dir)

        # Phase B: publish operational data to Elasticsearch indices
        # (honeypipe-ops-*). Runs AFTER _update_index so ip_history
        # persistence fields are fresh and can enrich the IP docs.
        # Fail-soft — disk + SQLite stay the source of truth.
        self._publish_es(
            job_id, report, ip_profiles, domain_results,
            suricata_alerts, zeek_logs, intel, output_dir,
        )

        return paths[0] if paths else output_dir

    # ─── Build full report dict ───────────────────────────────────────────────

    def _build(self, job_id, pcap, suricata_alerts, zeek_logs,
               intel, ip_profiles, domain_results) -> dict:

        alerts_only = [e for e in suricata_alerts if e.get("event_type") == "alert"]
        severity_counts: dict = {}
        for a in alerts_only:
            sev = str(a.get("alert", {}).get("severity", "?"))
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        high_risk_ips      = [p for p in ip_profiles    if p["risk_score"] >= 65]
        suspicious_ips     = [p for p in ip_profiles    if 30 <= p["risk_score"] < 65]
        malicious_domains  = [d for d in domain_results if d["label"] == "MALICIOUS"]
        suspicious_domains = [d for d in domain_results if d["label"] == "SUSPICIOUS"]

        # Compact Zeek projection for the dashboard's "Zeek" page.
        zeek_projection = _project_zeek(zeek_logs)
        zeek_total_rows = {k: len(zeek_logs.get(k, []) or [])
                           for k in _ZEEK_FIELDS}

        # File-hash threat-intel enrichment. Walks every files.log
        # row, collects unique hashes (sha256 → md5 → sha1 fallback),
        # queries VT / MISP for any not-yet-cached, and writes the
        # matched intel back onto the matching row(s). All wiring is
        # transparent to the dashboard — extra keys (malware_family,
        # vt_detections, first_submission, vt_total_engines, intel_source)
        # just appear on the row when there's a hit. The dashboard's
        # 🦠 IOC badge keys off `vt_detections > 0 OR malware_family`.
        if self._file_intel is not None and self._file_intel.enabled:
            files_rows = zeek_projection.get("files.log") or []
            # Build {hash: list_of_row_refs}. We carry every supported
            # hash so a single VT hit lights up the right row even if
            # only sha1 was recorded by Zeek for that file.
            hash_to_rows: dict[str, list[dict]] = {}
            for row in files_rows:
                for k in ("sha256", "md5", "sha1"):
                    v = (row.get(k) or "").strip().lower()
                    if v:
                        hash_to_rows.setdefault(v, []).append(row)
            if hash_to_rows:
                try:
                    intel_map = self._file_intel.enrich_hashes(hash_to_rows.keys())
                except Exception as e:
                    intel_map = {}
                    self.log.warning("file_intel.enrich_hashes raised: %s", e)
                for h, intel_rec in intel_map.items():
                    for row in hash_to_rows.get(h, []):
                        # First hit wins per row — don't overwrite a
                        # richer (family-tagged) record with a thinner one.
                        if row.get("vt_detections"):
                            continue
                        row["malware_family"]   = intel_rec.get("malware_family", "")
                        row["vt_detections"]    = intel_rec.get("vt_detections", 0)
                        row["vt_total_engines"] = intel_rec.get("vt_total_engines", 0)
                        row["first_submission"] = intel_rec.get("first_submission", "")
                        row["intel_source"]     = intel_rec.get("source", "")

        return {
            "meta": {
                "job_id":      job_id,
                "pcap":        str(pcap),
                "pcap_size_b": pcap.stat().st_size if pcap.exists() else 0,
                "timestamp":   datetime.now(timezone.utc).isoformat(),
            },
            "summary": {
                "suricata_events":    len(suricata_alerts),
                "suricata_alerts":    len(alerts_only),
                "severity_counts":    severity_counts,
                "total_ips_profiled": len(ip_profiles),
                "high_risk_ips":      len(high_risk_ips),
                "suspicious_ips":     len(suspicious_ips),
                "total_domains":      len(domain_results),
                "malicious_domains":  len(malicious_domains),
                "suspicious_domains": len(suspicious_domains),
                "urls_extracted":     len(intel.get("urls", [])),
                "base64_blobs":       len(intel.get("base64_blobs", [])),
                "url_encoded_hits":   len(intel.get("url_encoded", [])),
                "zeek_rows_total":    zeek_total_rows,  # actual row counts on disk
                "zeek_row_cap":       _ZEEK_ROW_CAP,    # cap applied per log
            },
            "top_threats": {
                "high_risk_ips":      high_risk_ips[:20],
                "malicious_domains":  malicious_domains[:30],
                "suspicious_domains": suspicious_domains[:20],
            },
            "suricata_alerts": [
                {
                    "timestamp": a.get("timestamp"),
                    "src":  f"{a.get('src_ip')}:{a.get('src_port')}",
                    "dst":  f"{a.get('dest_ip')}:{a.get('dest_port')}",
                    "proto":     a.get("proto"),
                    "severity":  a.get("alert", {}).get("severity"),
                    "signature": a.get("alert", {}).get("signature"),
                    "category":  a.get("alert", {}).get("category"),
                }
                for a in alerts_only
            ],
            "zeek":         zeek_projection,
            "ip_profiles":  ip_profiles,
            "domain_intel": domain_results,
            "raw_intel": {
                "ips":          intel.get("ips", []),
                "urls":         intel.get("urls", []),
                "base64_blobs": intel.get("base64_blobs", []),
                "url_encoded":  intel.get("url_encoded", []),
                "user_agents":  list(intel.get("user_agents", [])),
                # ``truncated`` records which intel buckets hit their cap
                # during extraction. Empty dict means full results; a
                # non-empty dict tells the dashboard to surface a
                # "results truncated" badge per listed key.
                "truncated":    intel.get("truncated", {}),
            },
        }

    # ─── JSON ─────────────────────────────────────────────────────────────────

    def _write_json(self, report: dict, out_dir: Path) -> Path:
        """Atomically write report.json so readers (SSE, /api/jobs/*) never
        observe a half-written file. Writes to a sibling tmp file then
        os.replace() swaps it in as a single filesystem operation."""
        path = out_dir / "report.json"
        tmp = path.with_suffix(".json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, default=str)
        os.replace(tmp, path)
        return path

    def _write_summary(self, report: dict, out_dir: Path) -> Path:
        """Write the meta + summary slice of *report* as summary.json.

        This is what the dashboard's job-list endpoint reads. Keeping it
        separate from report.json drops listing cost from O(report_bytes)
        to O(few KB) per job — the difference between hundreds of MB and
        kilobytes on a busy honeypot.
        """
        path = out_dir / "summary.json"
        tmp = path.with_suffix(".json.tmp")
        slim = {
            "meta":    report.get("meta", {}),
            "summary": report.get("summary", {}),
        }
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(slim, f, indent=2, default=str)
        os.replace(tmp, path)
        return path

    # Bucket names that indicate "this case folder is one level deeper
    # than the legacy layout because it sits inside output/<source>/".
    _KNOWN_SOURCES = frozenset({"manual", "live"})

    def _update_index(
        self,
        job_id: str,
        report: dict,
        ip_profiles: list,
        domain_results: list,
        out_dir: Path,
    ) -> None:
        """Upsert this job's row set into ``output/index.sqlite``.

        Source / case_type / parent_case are derived from the on-disk
        path so the pipeline never has to thread metadata through:

          * ``output/manual/<job_id>/``
              → source="manual", case_type="pcap", parent_case=NULL
          * ``output/live/<DAY>/pcaps/<job_id>/``
              → source="live",   case_type="pcap", parent_case=<DAY>
          * ``output/<job_id>/``  (legacy single-folder layout)
              → source="legacy", case_type="pcap", parent_case=NULL

        Failures are logged and swallowed — the on-disk report.json
        remains the source of truth and the API can rebuild the index
        from disk on next start.
        """
        # Phase E — opt-in single-store mode. When the operator has
        # validated Ops mode (ES-backed dashboard) end-to-end, they can
        # set config.index_db.disable_writes: true to skip the SQLite
        # write path entirely. The on-disk report.json + ES indices
        # become the only stores; SQLite stays as a frozen-in-place
        # cold backup for emergency rollback (a manual restart of the
        # pipeline with disable_writes=false re-populates it).
        if (self._full_config.get("index_db", {}) or {}).get("disable_writes"):
            self.log.debug(
                "Index update skipped for %s (config.index_db.disable_writes=true)",
                job_id,
            )
            return

        try:
            source, case_type, parent_case, index_root = \
                self._classify_path(out_dir)
            db = IndexDB.for_output(index_root)
            # Batch ingestion (main.py processing the existing-PCAP
            # backlog) sets index_db.defer_ip_history so the expensive
            # per-job ip_history re-aggregation is skipped here and run
            # once via backfill_ip_history() after the batch. The live
            # watcher leaves it unset, so single PCAPs still refresh the
            # repeat-offender signal immediately.
            defer_hist = bool(
                (self._full_config.get("index_db", {}) or {}).get(
                    "defer_ip_history"
                )
            )
            db.upsert_job(
                job_id, report, ip_profiles, domain_results,
                source=source, case_type=case_type, parent_case=parent_case,
                recompute_history=not defer_hist,
            )
        except Exception as e:
            self.log.warning(
                "Index update failed for %s (non-fatal): %s",
                job_id, e, exc_info=False,
            )

    def _publish_es(
        self,
        job_id: str,
        report: dict,
        ip_profiles: list,
        domain_results: list,
        suricata_alerts_raw: list,
        zeek_logs: dict,
        intel: dict,
        out_dir: Path,
    ) -> None:
        """Phase-B handoff to the operational ES indices. Reads
        elasticsearch:{} from the full config; no-op when ES is
        disabled or unreachable. Errors are warned-and-swallowed so
        a degraded ES never blocks PCAP processing — on-disk
        report.json stays the source of truth.
        """
        # Skip ES publish when the batch defers it (config
        # elasticsearch.defer_publish=true). The existing-PCAP batch sets
        # this: publishing thousands of zeek/ip/alert docs per PCAP from
        # 14 workers swamped the ES heap (HTTP 429 circuit-breaking) and
        # added memory/CPU load during the run. The dashboard's primary
        # views (IP Profiles, Threat IPs, jobs, summary) are SQLite-backed
        # and unaffected; the live watcher keeps publishing for the ES
        # Operational/Forensic tabs.
        if (self._full_config.get("elasticsearch", {}) or {}).get("defer_publish"):
            self.log.debug("ES publish deferred for %s (batch)", job_id)
            return
        try:
            from analyzer.es_writer import get_writer
            writer = get_writer(self._full_config)
            if writer is None or not writer.is_enabled():
                return
            source, case_type, parent_case, index_root = \
                self._classify_path(out_dir)
            # Reuse the same IndexDB that _update_index just wrote to
            # so persistence enrichment sees the freshest ip_history.
            db = IndexDB.for_output(index_root)
            # Swap in the enriched files.log rows so the file_intel
            # fields (malware_family, vt_detections, …) survive into
            # the honeypipe-ops-zeek-files-* index. The raw zeek_logs
            # we received from ZeekRunner doesn't carry these — the
            # enrichment was added during _build on the projected
            # files.log inside report['zeek'].
            zeek_for_es = dict(zeek_logs)
            enriched_files = (report.get("zeek") or {}).get("files.log") or []
            if enriched_files:
                zeek_for_es["files.log"] = enriched_files

            counters = writer.publish_report(
                report=report,
                ip_profiles=ip_profiles,
                domain_results=domain_results,
                suricata_alerts_raw=suricata_alerts_raw,
                zeek_logs=zeek_for_es,
                intel=intel,
                source=source,
                case_type=case_type,
                parent_case=parent_case,
                index_db=db,
            )
            self.log.info(
                "ES publish for %s: job=%d ips=%d urls=%d domains=%d alerts=%d zeek=%s",
                job_id,
                counters.get("job", 0),
                counters.get("ips", 0),
                counters.get("urls", 0),
                counters.get("domains", 0),
                counters.get("alerts", 0),
                counters.get("zeek", {}),
            )
        except Exception as e:
            self.log.warning(
                "ES publish failed for %s (non-fatal): %s",
                job_id, e, exc_info=False,
            )

    @classmethod
    def _classify_path(cls, out_dir: Path) -> tuple[str, str, "str | None", Path]:
        """Inspect *out_dir* and return (source, case_type, parent_case,
        index_root). See :meth:`_update_index` for the layout rules.

        Live per-PCAP folders are nested two levels deep
        (``output/live/<DAY>/pcaps/<job>``); everything else is one level.
        """
        parts = out_dir.parts
        # Walk from the back: pcaps/<job> sitting inside live/<DAY>/.
        if (len(parts) >= 4 and parts[-2] == "pcaps"
                and parts[-4] == "live"):
            day = parts[-3]
            # index_root = the ``output/`` containing the live/ bucket.
            index_root = Path(*parts[:-4])
            return "live", "pcap", day, index_root

        parent = out_dir.parent
        if parent.name in cls._KNOWN_SOURCES:
            # Bucketed layout for manual: output/<source>/<job>/. Live
            # never reaches here after the nested layout above.
            return parent.name, "pcap", None, parent.parent

        # Legacy flat layout: output/<job>/.
        return "legacy", "pcap", None, parent

    # ─── Plain-text threat brief ──────────────────────────────────────────────

    def _write_txt(self, report: dict, out_dir: Path) -> Path:
        path = out_dir / "report.txt"
        W = 72
        lines = []

        def hr(c="─"):
            lines.append(c * W)

        def sec(t):
            lines.append("")
            hr("═")
            lines.append(f"  {t}")
            hr("═")

        meta = report["meta"]
        summ = report["summary"]
        thr  = report["top_threats"]

        hr("═")
        lines.append("  HoneyPipe Threat Intelligence Report")
        lines.append(f"  Job    : {meta['job_id']}")
        lines.append(f"  PCAP   : {meta['pcap']}  ({meta['pcap_size_b']:,} B)")
        lines.append(f"  Time   : {meta['timestamp']}")
        hr("═")

        sec("EXECUTIVE SUMMARY")
        lines += [
            f"  Suricata alerts      : {summ['suricata_alerts']}",
            f"    Severity 1 (HIGH)  : {summ['severity_counts'].get('1', 0)}",
            f"    Severity 2 (MED)   : {summ['severity_counts'].get('2', 0)}",
            f"    Severity 3 (LOW)   : {summ['severity_counts'].get('3', 0)}",
            f"  IPs profiled         : {summ['total_ips_profiled']}",
            f"    High-risk IPs      : {summ['high_risk_ips']}",
            f"    Suspicious IPs     : {summ['suspicious_ips']}",
            f"  Domains analysed     : {summ['total_domains']}",
            f"    Malicious          : {summ['malicious_domains']}",
            f"    Suspicious         : {summ['suspicious_domains']}",
            f"  Base64 payloads      : {summ['base64_blobs']}",
            f"  URL-encoded payloads : {summ['url_encoded_hits']}",
        ]

        sec("HIGH-RISK IP PROFILES  (risk >= 65)")
        for p in thr["high_risk_ips"]:
            hr()
            loc = f"{p.get('city', '')}, {p.get('country', '?')}"
            lines += [
                f"  IP        : {p.get('ip', '?')}",
                f"  Risk      : {p.get('risk_score', 0)}/100   "
                f"Behaviour: {p.get('behaviour_class', '')}",
                f"  Location  : {loc}   ASN: {p.get('asn', '')}  {p.get('org', '')}",
                f"  Direction : {p.get('direction', '')}   "
                f"Conns: {p.get('connection_count', 0)}   "
                f"Bytes-sent: {p.get('bytes_sent', 0):,}   "
                f"Bytes-recv: {p.get('bytes_recv', 0):,}",
                f"  Protocols : {', '.join(p.get('protocols', []))}",
                f"  Services  : {', '.join(p.get('services', [])) or '-'}",
                f"  Dst Ports : {str(list(p.get('ports_targeted', []))[:20])}",
                f"  Alerts    : {p.get('alert_count', 0)}",
            ]
            sigs = sorted({
                s.get("signature", "UNKNOWN")
                for s in p.get("suricata_alerts", [])
            })
            for sig in sigs:
                lines.append(f"    [!] {sig}")
            for s in p.get("raw_behaviour_signals", []):
                lines.append(f"    --> {s}")

        sec("MALICIOUS DOMAINS  (ML classification)")
        for d in thr["malicious_domains"]:
            flags = ", ".join(d.get("flags", []))
            lines.append(
                f"  {d['domain']:<45}  "
                f"RISK:{d['risk_score']:>3}  CONF:{d['confidence']:.2f}"
                + (f"  [{flags}]" if flags else "")
            )

        sec("SUSPICIOUS DOMAINS")
        for d in thr["suspicious_domains"]:
            flags = ", ".join(d.get("flags", []))
            lines.append(
                f"  {d['domain']:<45}  "
                f"RISK:{d['risk_score']:>3}  CONF:{d['confidence']:.2f}"
                + (f"  [{flags}]" if flags else "")
            )

        sec("SURICATA ALERTS  (all)")
        for a in report["suricata_alerts"]:
            lines.append(
                f"  [SEV {a['severity']}] {str(a.get('timestamp',''))[:19]}  "
                f"{a['src']} -> {a['dst']}  ({a['proto']})"
            )
            lines.append(f"         {a['signature']}")

        sec("BASE64 DECODED PAYLOADS")
        for b in report["raw_intel"]["base64_blobs"][:15]:
            lines.append(f"  Entropy:{b['entropy']}  Len:{b['length']}B")
            if b.get("decoded_text"):
                lines.append(f"    TEXT: {b['decoded_text'][:120]}")
            else:
                lines.append(f"    HEX : {b['decoded_hex'][:64]}")
            hr()

        sec("URL-ENCODED PAYLOADS")
        for e in report["raw_intel"]["url_encoded"][:15]:
            lines.append(f"  RAW    : {e['raw'][:80]}")
            lines.append(f"  DECODED: {e['decoded'][:80]}")
            hr()

        lines += ["", "=" * W, "  End of Report", "=" * W]

        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        return path

    # ─── CSV: IP profiles ─────────────────────────────────────────────────────

    def _write_ip_csv(self, profiles: list, out_dir: Path):
        path = out_dir / "ip_profiles.csv"
        fields = [
            "ip", "risk_score", "behaviour_class", "direction",
            "country", "country_code", "city", "asn", "org",
            "connection_count", "bytes_sent", "bytes_recv", "total_bytes",
            "packets_sent", "alert_count",
            "protocols", "services", "ports_targeted",
            "first_seen", "last_seen",
            "user_agents", "dns_queries", "ssl_snis", "ja3_hashes",
            "raw_behaviour_signals", "suricata_signatures",
        ]
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            for p in profiles:
                row = dict(p)
                row["protocols"]    = " | ".join(p.get("protocols", []))
                row["services"]     = " | ".join(p.get("services", []))
                row["ports_targeted"] = " ".join(map(str, p.get("ports_targeted", [])))
                row["user_agents"]  = " | ".join(p.get("user_agents", []))
                row["dns_queries"]  = " | ".join(list(p.get("dns_queries", []))[:20])
                row["ssl_snis"]     = " | ".join(p.get("ssl_snis", []))
                row["ja3_hashes"]   = " | ".join(p.get("ja3_hashes", []))
                row["raw_behaviour_signals"] = " | ".join(
                    p.get("raw_behaviour_signals", []))
                row["suricata_signatures"] = " | ".join({
                    s.get("signature", "UNKNOWN")
                    for s in p.get("suricata_alerts", [])
                })
                try:
                    w.writerow(row)
                except (ValueError, TypeError) as e:
                    self.log.warning("CSV row skipped (%s): %s", e, p.get("ip"))

    # ─── CSV: Domain intel ────────────────────────────────────────────────────

    def _write_domain_csv(self, domains: list, out_dir: Path):
        path = out_dir / "domain_intel.csv"
        fields = ["domain", "label", "risk_score", "confidence", "flags"]
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            for d in sorted(domains, key=lambda x: x["risk_score"], reverse=True):
                row = dict(d)
                row["flags"] = " | ".join(d.get("flags", []))
                w.writerow(row)
