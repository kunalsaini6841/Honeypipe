"""
es_writer.py
────────────
Operational-data writer for HoneyPipe's Elasticsearch backend.

Publishes per-PCAP analysis output to a set of daily indices that back
the operational dashboard:

  honeypipe-ops-jobs-<YYYY.MM.DD>      — one doc per PCAP
  honeypipe-ops-ips-<YYYY.MM.DD>       — one doc per IP per PCAP
  honeypipe-ops-urls-<YYYY.MM.DD>      — one doc per unique URL per PCAP
  honeypipe-ops-domains-<YYYY.MM.DD>   — one doc per classified domain
  honeypipe-ops-alerts-<YYYY.MM.DD>    — one doc per Suricata alert
  honeypipe-ops-zeek-<type>-<YYYY.MM.DD>  — one doc per Zeek log line

Index templates and ILM (30-day retention) ship in
elk/logstash/templates/honeypipe-ops-*.json.

Architecture
────────────
Called from ReportWriter.write() after the on-disk report has been
written. Failures are warned-and-swallowed — the on-disk report stays
the source of truth and a separate backfill path (Phase D) can replay
missing data.

The IP docs are enriched at write time with cloud_provider /
cloud_category (from analyzer/cloud_ip_filter.py) and persistence
fields (from IndexDB.ip_history) so the dashboard never has to
re-stamp them at query time. Forensic-mode indices (honeypipe-ips-*
without `-ops-`) keep the legacy raw shape; do not mix the two.

Phase A (this file)
───────────────────
Skeleton only. Implements:
  • Client construction from config.yaml
  • Connectivity probe
  • Bulk-publish entry point with the right index naming + routing

Bulk-write payloads and the wire-up call from ReportWriter come in
Phase B. The skeleton is safe to import today — if ES is disabled
in config.yaml, every method is a no-op.
"""
from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

log = logging.getLogger(__name__)

try:
    from elasticsearch import Elasticsearch  # type: ignore
    from elasticsearch.helpers import bulk    # type: ignore
    _ES_OK = True
except ImportError:
    _ES_OK = False


# Override via HONEYPIPE_OPS_PREFIX to publish to an isolated index set
# (e.g. perf testing) without touching the production honeypipe-ops-*
# indices. Defaults to the production prefix.
_INDEX_PREFIX_OPS = os.environ.get("HONEYPIPE_OPS_PREFIX", "honeypipe-ops")


class OperationalESWriter:
    """Publishes per-PCAP operational data to ES. One instance per
    process; the Elasticsearch client is created lazily on first
    publish so importing the module is free even when ES is disabled.
    """

    _instance: Optional["OperationalESWriter"] = None

    def __init__(self, host: str, *, api_key: Optional[str] = None,
                 username: Optional[str] = None, password: Optional[str] = None,
                 ca_certs: Optional[str] = None, verify_certs: bool = True,
                 request_timeout: float = 10.0):
        self.host = host
        self._api_key = api_key
        self._username = username
        self._password = password
        self._ca_certs = ca_certs
        self._verify_certs = verify_certs
        self._request_timeout = request_timeout
        self._client: Optional["Elasticsearch"] = None
        self._unreachable_since: Optional[float] = None

    # ───── Factory + config plumbing ─────

    @classmethod
    def from_config(cls, config: dict) -> Optional["OperationalESWriter"]:
        """Build a writer from the elasticsearch:{} block in config.yaml.
        Returns None if ES is disabled (empty host) or the SDK isn't
        installed — callers should treat None as 'no ES writes'."""
        if not _ES_OK:
            log.info("elasticsearch-py not installed — operational ES disabled")
            return None
        es_cfg = (config.get("elasticsearch") or {}) if isinstance(config, dict) else {}
        host = (es_cfg.get("host") or "").strip()
        if not host:
            log.info("config.elasticsearch.host empty — operational ES disabled")
            return None
        return cls(
            host=host,
            api_key=es_cfg.get("api_key"),
            username=es_cfg.get("username"),
            password=es_cfg.get("password"),
            ca_certs=es_cfg.get("ca_certs"),
            verify_certs=bool(es_cfg.get("verify_certs", True)),
            request_timeout=float(es_cfg.get("request_timeout", 10.0)),
        )

    # ───── Connection (lazy) ─────

    def _connect(self) -> Optional["Elasticsearch"]:
        if self._client is not None:
            return self._client
        if not _ES_OK:
            return None
        try:
            kwargs: dict[str, Any] = {
                "hosts": [self.host],
                "request_timeout": self._request_timeout,
                "verify_certs": self._verify_certs,
            }
            if self._api_key:
                kwargs["api_key"] = self._api_key
            elif self._username and self._password:
                kwargs["basic_auth"] = (self._username, self._password)
            if self._ca_certs:
                kwargs["ca_certs"] = self._ca_certs
            client = Elasticsearch(**kwargs)
            if not client.ping():
                raise ConnectionError("ping failed")
            self._client = client
            log.info("Operational ES connected: %s", self.host)
            return client
        except Exception as e:  # noqa: BLE001
            log.warning("Operational ES connect failed (%s): %s",
                        self.host, e)
            return None

    def is_enabled(self) -> bool:
        """True iff the writer has a working client (or can build one)."""
        return self._connect() is not None

    # ───── Index name helpers ─────

    @staticmethod
    def _day_suffix(ts_iso) -> str:
        """Index suffix in YYYY.MM.DD form derived from the doc's
        timestamp. Handles ISO strings with or without colon in the
        timezone offset, Unix epoch seconds (int/float/string), and
        nullish inputs (falls back to today UTC).
        Previously: 'YYYY-MM-DDTHH:MM:SS+0530' (Suricata format) failed
        fromisoformat on Python <3.11, silently defaulted to 'now',
        and put April alerts in the May 22 index.
        """
        if ts_iso is None or ts_iso == "":
            return datetime.now(timezone.utc).strftime("%Y.%m.%d")

        # Numeric epoch — int, float, or numeric string
        if isinstance(ts_iso, (int, float)):
            try:
                if ts_iso > 1e9:
                    return datetime.fromtimestamp(float(ts_iso), timezone.utc).strftime("%Y.%m.%d")
            except Exception:
                pass
            return datetime.now(timezone.utc).strftime("%Y.%m.%d")

        s = str(ts_iso).strip()
        # Numeric epoch as string
        try:
            v = float(s)
            if v > 1e9:
                return datetime.fromtimestamp(v, timezone.utc).strftime("%Y.%m.%d")
        except ValueError:
            pass

        # Normalise the TZ form so fromisoformat accepts it on Python
        # versions that require "+05:30" with a colon. The pattern we're
        # fixing: trailing "+0530" / "-0700" → "+05:30" / "-07:00".
        import re as _re
        s = s.replace("Z", "+00:00")
        m = _re.match(r"^(.*)([+-])(\d{2})(\d{2})$", s)
        if m:
            s = f"{m.group(1)}{m.group(2)}{m.group(3)}:{m.group(4)}"

        try:
            dt = datetime.fromisoformat(s)
        except ValueError:
            return datetime.now(timezone.utc).strftime("%Y.%m.%d")

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y.%m.%d")

    @classmethod
    def index_for(cls, section: str, ts_iso: Optional[str]) -> str:
        """Daily index name for a given section ('jobs', 'ips', …).
        Zeek logs pass a compound section like 'zeek-conn'.
        """
        return f"{_INDEX_PREFIX_OPS}-{section}-{cls._day_suffix(ts_iso)}"

    # ───── Phase B: bulk-publish implementations ─────

    def publish_job(self, doc: dict) -> bool:
        """Publish the per-PCAP job summary doc. Returns True iff written."""
        client = self._connect()
        if client is None:
            return False
        index = self.index_for("jobs", doc.get("@timestamp"))
        try:
            client.index(
                index=index,
                id=doc.get("job_id"),    # one doc per job → re-runs overwrite cleanly
                document=doc,
                op_type="index",
            )
            return True
        except Exception as e:  # noqa: BLE001
            log.warning("ES publish_job failed (%s): %s", index, e)
            return False

    def publish_ips(self, docs: Iterable[dict]) -> int:
        """Bulk-publish enriched IP profile docs. Returns count written."""
        return self._bulk_section("ips", docs, id_field=("job_id", "ip"))

    def publish_urls(self, docs: Iterable[dict]) -> int:
        return self._bulk_section("urls", docs, id_field=("job_id", "url"))

    def publish_domains(self, docs: Iterable[dict]) -> int:
        return self._bulk_section("domains", docs, id_field=("job_id", "domain"))

    def publish_alerts(self, docs: Iterable[dict]) -> int:
        return self._bulk_section("alerts", docs)

    def publish_zeek(self, log_type: str, docs: Iterable[dict]) -> int:
        """log_type is one of conn / dns / http / ssl / smtp / files.

        ``files`` rows use ``(job_id, fuid)`` as the doc _id so a
        re-publish of the same PCAP (e.g. by file_intel_backfill.py
        after enrichment fields are filled in) overwrites the previous
        doc in place. Without this, every re-publish appended a fresh
        copy and the dashboard's hash-dedup would surface whichever
        copy came first — often the older unenriched one."""
        id_field = ("job_id", "fuid") if log_type == "files" else None
        return self._bulk_section(f"zeek-{log_type}", docs, id_field=id_field)

    # ───── Bulk helper ─────

    def _bulk_section(
        self,
        section: str,
        docs: Iterable[dict],
        id_field: Optional[tuple] = None,
    ) -> int:
        """Bulk-index *docs* into the daily index for *section*.

        ``id_field`` — tuple of doc keys whose values get joined with ":"
        to form the document _id. Stable IDs let re-runs of the same
        PCAP overwrite previous docs instead of accumulating duplicates.
        When None, ES auto-generates the _id (used for alerts/zeek
        where each doc is naturally unique by content).

        Returns the count of documents successfully indexed.
        """
        client = self._connect()
        if client is None:
            return 0

        docs = list(docs)  # materialise once — we both count and iterate
        if not docs:
            return 0

        def _actions():
            for d in docs:
                index = self.index_for(section, d.get("@timestamp"))
                action: dict[str, Any] = {
                    "_op_type": "index",
                    "_index":   index,
                    "_source":  d,
                }
                if id_field is not None:
                    parts = [str(d.get(k, "") or "") for k in id_field]
                    if all(parts):
                        action["_id"] = ":".join(parts)
                yield action

        try:
            ok, errors = bulk(
                client,
                _actions(),
                raise_on_error=False,
                raise_on_exception=False,
                request_timeout=self._request_timeout,
            )
            if errors:
                # `errors` is non-empty only when at least one doc failed;
                # the bulk helper still returns the count of successes.
                log.warning("ES bulk publish_%s: %d errors (sample: %s)",
                            section, len(errors), str(errors[0])[:200])
            return int(ok)
        except Exception as e:  # noqa: BLE001
            log.warning("ES bulk publish_%s exception: %s", section, e)
            return 0


    # ───── High-level orchestrator ─────

    def publish_report(
        self,
        *,
        report: dict,
        ip_profiles: list,
        domain_results: list,
        suricata_alerts_raw: list,
        zeek_logs: dict,
        intel: dict,
        source: str,
        case_type: str,
        parent_case: Optional[str],
        index_db: Any = None,
    ) -> dict:
        """One-shot per-PCAP publisher. Called from ReportWriter.write()
        AFTER the SQLite upsert so ip_history persistence fields are
        fresh. Builds the per-section docs, enriches IPs with
        cloud_provider / persistence / scanner_subnet flags, then
        bulk-publishes to each ``honeypipe-ops-*`` index.

        Fail-soft: any per-section error is logged but does not raise
        — the on-disk report.json stays the source of truth.

        Returns counters dict for observability.
        """
        if not self.is_enabled():
            return {"enabled": False}

        meta    = report.get("meta", {}) or {}
        summary = report.get("summary", {}) or {}
        sev     = summary.get("severity_counts", {}) or {}
        # `processing_ts` is when ReportWriter ran (today). For Phase D's
        # date picker to surface attacks from the actual capture window
        # (often days/weeks earlier than processing), we derive a
        # `capture_ts` from packet-time fields in the data: earliest
        # IP first_seen across the profile list, or earliest Suricata
        # alert / Zeek conn row. Fall back to processing_ts only when
        # the report has no packet-time signal at all.
        processing_ts = meta.get("timestamp") or _now_iso()
        capture_ts = _derive_capture_ts(
            ip_profiles, suricata_alerts_raw, zeek_logs,
        ) or processing_ts
        ts      = capture_ts
        day     = (ts or "")[:10] or None
        job_id  = meta.get("job_id", "") or ""
        pcap    = meta.get("pcap", "") or ""
        # PCAP basename for display (the full path is in `pcap`).
        try:
            pcap_basename = os.path.basename(pcap.replace("\\", "/"))
        except Exception:
            pcap_basename = pcap

        # ── 1. Job doc (one per PCAP) ──
        job_doc = {
            "@timestamp":          ts,
            "job_id":              job_id,
            "pcap":                pcap,
            "pcap_size_b":         _safe_int(meta.get("pcap_size_b")),
            "completed_at":        ts,
            "day":                 day,
            "source":              source or "legacy",
            "case_type":           case_type or "pcap",
            "parent_case":         parent_case,
            "pcap_count":          _safe_int(summary.get("pcap_count") or 1),
            "suricata_events":     _safe_int(summary.get("suricata_events")),
            "suricata_alerts":     _safe_int(summary.get("suricata_alerts")),
            "severity_1":          _safe_int(sev.get("1")),
            "severity_2":          _safe_int(sev.get("2")),
            "severity_3":          _safe_int(sev.get("3")),
            "total_ips":           _safe_int(summary.get("total_ips_profiled")),
            "high_risk_ips":       _safe_int(summary.get("high_risk_ips")),
            "suspicious_ips":      _safe_int(summary.get("suspicious_ips")),
            "total_domains":       _safe_int(summary.get("total_domains")),
            "suspicious_domains":  _safe_int(summary.get("suspicious_domains")),
            "malicious_domains":   _safe_int(summary.get("malicious_domains")),
            "urls_extracted":      _safe_int(summary.get("urls_extracted")),
            "base64_blobs":        _safe_int(summary.get("base64_blobs")),
            "url_encoded_hits":    _safe_int(summary.get("url_encoded_hits")),
        }

        # ── 2. Enrich IP profiles (cloud + persistence + scanner-subnet) ──
        # Cloud tag lookup is in-process (no I/O). Persistence comes from
        # IndexDB.ip_history; we use bulk lookup to keep this one query.
        try:
            from analyzer.cloud_ip_filter import CloudIPFilter
            cloud = CloudIPFilter.get()
        except Exception:  # noqa: BLE001
            cloud = None

        all_ips = [p.get("ip", "") for p in ip_profiles if p.get("ip")]
        persistence_map: dict = {}
        if index_db is not None and all_ips:
            try:
                persistence_map = index_db.get_ip_history_bulk(all_ips)
            except Exception as e:  # noqa: BLE001
                log.warning("ip_history bulk lookup failed: %s", e)

        scanner24, scanner16, scanner8 = _flag_scanner_subnets(ip_profiles)

        ip_docs = []
        for p in ip_profiles:
            ip = p.get("ip", "") or ""
            if not ip:
                continue
            hit = cloud.lookup(ip) if cloud is not None else None
            hist = persistence_map.get(ip)
            # Prefer the per-IP first_seen (actual packet time) over the
            # PCAP-wide capture_ts. Falling back to the PCAP value keeps
            # rows queryable when first_seen is missing.
            ip_ts = p.get("first_seen") or ts
            ip_docs.append({
                "@timestamp":          ip_ts,
                "job_id":              job_id,
                "pcap":                pcap_basename,
                "day":                 day,
                "ip":                  ip,
                "risk_score":          _safe_int(p.get("risk_score")),
                "behaviour_class":     p.get("behaviour_class") or "",
                "direction":           p.get("direction") or "",
                "country":             p.get("country") or "",
                "country_code":        p.get("country_code") or "",
                "city":                p.get("city") or "",
                "asn":                 p.get("asn") or "",
                "org":                 p.get("org") or "",
                "connection_count":    _safe_int(p.get("connection_count")),
                "bytes_sent":          _safe_int(p.get("bytes_sent")),
                "bytes_recv":          _safe_int(p.get("bytes_recv")),
                "alert_count":         _safe_int(p.get("alert_count")),
                "protocols":           _as_list(p.get("protocols")),
                "services":            _as_list(p.get("services")),
                "ports_targeted":      _as_int_list(p.get("ports_targeted")),
                "first_seen":          p.get("first_seen") or None,
                "last_seen":           p.get("last_seen") or None,
                "suricata_signatures": _signatures_text(p.get("suricata_alerts")),
                "raw_behaviour_signals": _as_list(p.get("raw_behaviour_signals")),

                "cloud_provider":      (hit or {}).get("provider", "") if hit else "",
                "cloud_cidr":          (hit or {}).get("cidr", "")     if hit else "",
                "cloud_category":      (hit or {}).get("category", "") if hit else "",

                "persistence":         _persistence_doc(hist) if hist else None,

                "scanner_subnet_24":   ip in scanner24,
                "scanner_subnet_16":   ip in scanner16,
                "scanner_subnet_8":    ip in scanner8,

                # ── Beacon detector (analyzer/beacon_detector.py) ──
                # Stamped by _worker_ip_profiler when this IP's traffic
                # to a single dst:port looks like a fixed-cadence C2
                # heartbeat. We send None (not "") for non-beacon IPs
                # so ES skips the field — the index template types
                # `beacon_dst` as ip and `beacon_dst_port` as integer,
                # which would reject empty strings.
                "beacon":              bool(p.get("beacon")),
                "beacon_dst":          (p.get("beacon_dst") or None) if p.get("beacon") else None,
                "beacon_dst_port":     _safe_int(p.get("beacon_dst_port")) if p.get("beacon") else None,
                "beacon_interval_s":   p.get("beacon_interval_s") if p.get("beacon") else None,
                "beacon_jitter_pct":   p.get("beacon_jitter_pct") if p.get("beacon") else None,
                "beacon_packets":      _safe_int(p.get("beacon_packets")) if p.get("beacon") else None,
                "beacon_confidence":   p.get("beacon_confidence") if p.get("beacon") else None,
                "beacon_fft_peak":     p.get("beacon_fft_peak") if p.get("beacon") else None,

                # ── HASSH (analyzer/hassh_analyzer.py) ──
                # Stamped when this IP made at least one SSH session;
                # `ssh_hassh` is the client fingerprint, plus the
                # cross-PCAP roll-up counters and the two flag bits.
                "ssh_hassh":             p.get("ssh_hassh") or None,
                "ssh_client":            p.get("ssh_client") or None,
                "ssh_hassh_known_bad":   bool(p.get("ssh_hassh_known_bad")) if p.get("ssh_hassh") else None,
                "ssh_hassh_widespread":  bool(p.get("ssh_hassh_widespread")) if p.get("ssh_hassh") else None,
                "ssh_hassh_pcap_count":  _safe_int(p.get("ssh_hassh_pcap_count")) if p.get("ssh_hassh") else None,
                "ssh_hassh_asn_count":   _safe_int(p.get("ssh_hassh_asn_count")) if p.get("ssh_hassh") else None,
            })

        # ── 3. URL docs ──
        url_docs = []
        for u in (intel.get("urls") or []):
            if isinstance(u, str):
                u = {"url": u, "source": "unknown"}
            elif not isinstance(u, dict):
                continue
            url_str = u.get("url", "") or ""
            if not url_str:
                continue
            host, host_ip = _extract_url_host(url_str)
            url_docs.append({
                "@timestamp":          ts,
                "job_id":              job_id,
                "pcap":                pcap_basename,
                "day":                 day,
                "url":                 url_str,
                "host":                host,
                "host_ip":             host_ip,
                "source":              u.get("source", "") or "",
                "src_ip":              u.get("src_ip", "") or None,
                "dst_ip":              u.get("dst_ip", "") or None,
                "method":              u.get("method", "") or "",
                "count":               _safe_int(u.get("count", 1)) or 1,
                "ts":                  u.get("ts") or ts,
                "payload":             (u.get("payload") or "")[:8192] or None,
            })

        # ── 4. Domain docs ──
        domain_docs = []
        for d in (domain_results or []):
            if not isinstance(d, dict):
                continue
            domain = d.get("domain", "") or ""
            if not domain:
                continue
            domain_docs.append({
                "@timestamp":          ts,
                "job_id":              job_id,
                "pcap":                pcap_basename,
                "day":                 day,
                "domain":              domain,
                "label":               d.get("label") or "",
                "risk_score":          _safe_int(d.get("risk_score")),
                "confidence":          _safe_float(d.get("confidence")),
                "flags":               _as_list(d.get("flags")),
                "registered_domain":   d.get("registered_domain") or "",
                "tld":                 d.get("tld") or "",
                # Stamped by analyzer/dns_anomaly.py when this zone's
                # query traffic looks like DNS tunneling/exfil. Absent
                # for normal classified domains.
                "dns_anomaly":         d.get("dns_anomaly") or None,
            })

        # ── 5. Suricata alert docs (from raw eve.json entries) ──
        alert_docs = []
        for a in (suricata_alerts_raw or []):
            if not isinstance(a, dict) or a.get("event_type") != "alert":
                continue
            alert = a.get("alert") or {}
            alert_docs.append({
                "@timestamp":          a.get("timestamp") or ts,
                "job_id":              job_id,
                "pcap":                pcap_basename,
                "day":                 day,
                "ts":                  a.get("timestamp"),
                "src":                 a.get("src_ip") or None,
                "dst":                 a.get("dest_ip") or None,
                "src_port":            _safe_int(a.get("src_port")),
                "dst_port":            _safe_int(a.get("dest_port")),
                "proto":               a.get("proto") or "",
                "app_proto":           a.get("app_proto") or "",
                "signature":           alert.get("signature") or "",
                "signature_id":        _safe_int(alert.get("signature_id")),
                "category":            alert.get("category") or "",
                "severity":            _safe_int(alert.get("severity")),
                "action":              alert.get("action") or "",
                "rev":                 _safe_int(alert.get("rev")),
                "gid":                 _safe_int(alert.get("gid")),
            })

        # ── 6. Zeek docs (per log type) ──
        zeek_counts: dict[str, int] = {}
        for log_type, rows in (zeek_logs or {}).items():
            # Zeek dict keys come in as 'conn.log', 'dns.log', …
            short = log_type.replace(".log", "")
            if short not in {"conn", "dns", "http", "ssl", "smtp", "files"}:
                continue
            docs = []
            for r in (rows or []):
                if not isinstance(r, dict):
                    continue
                z_ts = r.get("ts") or ts
                # Zeek's `ts` arrives as int/float (live pipeline) or
                # as a numeric STRING (after report.json round-trip).
                # Normalise both into ISO so ES indexes them by the
                # actual capture date, not the read-back day.
                if isinstance(z_ts, (int, float)) and z_ts > 1e9:
                    z_ts = datetime.fromtimestamp(float(z_ts), timezone.utc).isoformat()
                elif isinstance(z_ts, str):
                    try:
                        v = float(z_ts)
                        if v > 1e9:
                            z_ts = datetime.fromtimestamp(v, timezone.utc).isoformat()
                    except ValueError:
                        pass  # already ISO (or unknown) — leave as-is
                d = {
                    "@timestamp": z_ts,
                    "ts":         z_ts,
                    "job_id":     job_id,
                    "pcap":       pcap_basename,
                    "day":        day,
                    "log_type":   short,
                }
                # Pass through the Zeek fields as-is; the template uses
                # dynamic: true for this index so new Zeek fields are OK.
                for k, v in r.items():
                    if k == "ts":
                        continue
                    d[k] = v
                docs.append(d)
            zeek_counts[short] = self.publish_zeek(short, docs)

        # ── 7. Publish all sections ──
        counters = {
            "enabled":  True,
            "job":      1 if self.publish_job(job_doc) else 0,
            "ips":      self.publish_ips(ip_docs),
            "urls":     self.publish_urls(url_docs),
            "domains":  self.publish_domains(domain_docs),
            "alerts":   self.publish_alerts(alert_docs),
            "zeek":     zeek_counts,
        }
        return counters


# ───── Helpers used by publish_report ─────

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_int(v) -> int:
    try:
        return int(v) if v is not None else 0
    except (TypeError, ValueError):
        return 0


def _safe_float(v) -> float:
    try:
        return float(v) if v is not None else 0.0
    except (TypeError, ValueError):
        return 0.0


def _as_list(v) -> list:
    if v is None:
        return []
    if isinstance(v, (list, tuple, set)):
        return [str(x) for x in v]
    return [str(v)]


def _as_int_list(v) -> list:
    if v is None:
        return []
    if isinstance(v, (list, tuple, set)):
        out = []
        for x in v:
            try:
                out.append(int(x))
            except (TypeError, ValueError):
                pass
        return out
    try:
        return [int(v)]
    except (TypeError, ValueError):
        return []


def _signatures_text(alerts) -> str:
    if not alerts:
        return ""
    seen = set()
    for a in alerts:
        sig = a.get("signature") if isinstance(a, dict) else None
        if sig:
            seen.add(sig)
    return " | ".join(sorted(seen))


def _persistence_doc(hist: dict) -> dict:
    return {
        "pcap_count":     _safe_int(hist.get("pcap_count")),
        "days_active":    _safe_int(hist.get("days_active")),
        "first_seen":     hist.get("first_seen") or None,
        "last_seen":      hist.get("last_seen") or None,
        "max_risk_score": _safe_int(hist.get("max_risk_score")),
        "is_repeat":      bool(_safe_int(hist.get("pcap_count")) >= 6),
    }


def _extract_url_host(url: str) -> tuple[str, Optional[str]]:
    """Pull the host out of a URL. Returns (host, host_ip_if_ipv4)."""
    try:
        from urllib.parse import urlparse
        host = (urlparse(url).hostname or "").strip()
    except Exception:  # noqa: BLE001
        return ("", None)
    if not host:
        return ("", None)
    # Detect IPv4-host URLs (Mirai-style payload drops)
    import re as _re
    if _re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", host):
        return (host, host)
    return (host, None)


def _flag_scanner_subnets(ip_profiles: list) -> tuple[set, set, set]:
    """Compute /24, /16, /8 scanner-subnet membership for this PCAP's
    IPs only. Mirrors the dashboard-side rule:
      scanner /24 = ≥5 IPs from same /24 AND no member has risk ≥ 65
      scanner /16 = ≥20 IPs from same /16, same risk gate
      scanner /8  = ≥1000 IPs from same /8,  same risk gate
    Per-PCAP scope means this is a heuristic — the dashboard's
    cross-PCAP version is more authoritative — but it lets ES docs
    arrive pre-stamped so queries don't re-aggregate every time.
    """
    from collections import defaultdict
    by24: dict[str, list] = defaultdict(list)
    by16: dict[str, list] = defaultdict(list)
    by8:  dict[str, list] = defaultdict(list)
    for p in ip_profiles:
        ip = (p.get("ip") or "").strip()
        if not ip or "." not in ip:
            continue
        parts = ip.split(".")
        if len(parts) != 4:
            continue
        by24[f"{parts[0]}.{parts[1]}.{parts[2]}"].append(p)
        by16[f"{parts[0]}.{parts[1]}"].append(p)
        by8[parts[0]].append(p)

    FLOOR = 65
    s24, s16, s8 = set(), set(), set()
    for members in by24.values():
        if len(members) >= 5 and not any(_safe_int(m.get("risk_score")) >= FLOOR
                                          for m in members):
            for m in members:
                s24.add(m.get("ip", "") or "")
    for members in by16.values():
        if len(members) >= 20 and not any(_safe_int(m.get("risk_score")) >= FLOOR
                                           for m in members):
            for m in members:
                s16.add(m.get("ip", "") or "")
    for members in by8.values():
        if len(members) >= 1000 and not any(_safe_int(m.get("risk_score")) >= FLOOR
                                             for m in members):
            for m in members:
                s8.add(m.get("ip", "") or "")
    return s24, s16, s8


# ───── Capture-time derivation ─────

def _derive_capture_ts(
    ip_profiles: list,
    suricata_alerts_raw: list,
    zeek_logs: dict,
) -> Optional[str]:
    """Find the earliest packet-time signal in the report and use it
    as the canonical PCAP capture timestamp. Search order is by
    cost+precision: IP first_seen (cheap, already ISO) → Suricata
    alert timestamps → Zeek conn rows. Returns ISO string or None.

    The dashboard's date picker queries on @timestamp; previously we
    used `meta.timestamp` (processing time) which made historical
    date-range queries return nothing. With this derivation, picking
    "yesterday" or a custom range matches when the *attack* happened,
    not when the analysis ran.
    """
    candidates: list[str] = []

    # 1) IP first_seen — already ISO strings in ip_profiler output
    for p in (ip_profiles or []):
        fs = (p.get("first_seen") or "").strip()
        if fs:
            candidates.append(fs)
            if len(candidates) >= 50:    # 50 samples is plenty for a min()
                break

    # 2) Suricata alert timestamps if no IP data
    if not candidates:
        for a in (suricata_alerts_raw or [])[:50]:
            if isinstance(a, dict):
                t = (a.get("timestamp") or "").strip()
                if t:
                    candidates.append(t)

    # 3) Zeek conn timestamps as a last resort
    if not candidates:
        conn = (zeek_logs or {}).get("conn.log") or []
        for r in conn[:50]:
            if isinstance(r, dict):
                t = r.get("ts")
                if isinstance(t, (int, float)) and t > 1e9:
                    candidates.append(
                        datetime.fromtimestamp(float(t), timezone.utc).isoformat()
                    )
                elif isinstance(t, str) and t:
                    candidates.append(t)

    if not candidates:
        return None
    # Lexical sort works for ISO 8601 timestamps (they sort chronologically).
    return min(candidates)


# ───── Module-level convenience ─────

def get_writer(config: dict) -> Optional[OperationalESWriter]:
    """Return the process-wide singleton writer, building it on first
    call. None means ES is disabled — callers should skip the publish."""
    if OperationalESWriter._instance is None:
        OperationalESWriter._instance = OperationalESWriter.from_config(config)
    return OperationalESWriter._instance
