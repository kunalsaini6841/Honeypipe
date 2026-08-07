"""
es_ops.py
─────────
Read-side queries against the operational ES indices
(``honeypipe-ops-*``) for the dashboard's /api/ops/* endpoints.

Every query method takes a date range plus filter/search/pagination
arguments and returns a uniform shape:

    {
      "total":     int,        # total matching docs (may be capped at 10k)
      "page":      int,        # 1-based page number returned
      "page_size": int,
      "rows":      [...]       # the actual documents
    }

When ES is unreachable, every method raises ESUnavailable so the
api.py endpoint can return a clean 503 instead of an empty result.

Pagination uses ES's classic from+size up to 10,000 docs. Beyond that,
upgrade to search_after — out of scope for Phase C since each tab's
filtered view stays under that ceiling on a 30-day rolling window.
"""
from __future__ import annotations

import logging
from datetime import datetime, time, timezone, timedelta
from typing import Any, Optional

log = logging.getLogger(__name__)

try:
    from elasticsearch import Elasticsearch  # type: ignore
    _ES_OK = True
except ImportError:
    _ES_OK = False


_INDEX_PREFIX_OPS = "honeypipe-ops"
_MAX_PAGE_SIZE   = 500       # cap per-request docs so a single page can't blow the response
_DEFAULT_PAGE_SIZE = 100
_MAX_TOTAL_HITS  = 10_000    # ES default ceiling; search_after needed beyond this


class ESUnavailable(Exception):
    """Raised when the operational ES cluster is down / unreachable.
    The api.py endpoint converts this to HTTP 503 with a clear message."""


class ESOpsClient:
    """Singleton wrapper. One instance per process. Connection is lazy
    so importing this module is free when ES is offline."""

    _instance: Optional["ESOpsClient"] = None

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

    # ── Factory ──

    @classmethod
    def from_config(cls, config: dict) -> Optional["ESOpsClient"]:
        """Build from config.yaml's elasticsearch:{} block.
        Returns None when ES is disabled (empty host) or the SDK isn't
        installed."""
        if not _ES_OK:
            log.info("elasticsearch-py not installed — /api/ops/* disabled")
            return None
        es_cfg = (config.get("elasticsearch") or {}) if isinstance(config, dict) else {}
        host = (es_cfg.get("host") or "").strip()
        if not host:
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

    # ── Connection ──

    def _connect(self) -> "Elasticsearch":
        if self._client is not None:
            try:
                if self._client.ping():
                    return self._client
            except Exception:
                pass
            self._client = None
        if not _ES_OK:
            raise ESUnavailable("elasticsearch-py not installed")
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
                raise ESUnavailable(f"ES ping failed: {self.host}")
            self._client = client
            return client
        except Exception as e:
            raise ESUnavailable(f"ES connect failed ({self.host}): {e}")

    # ── Public query methods ──

    def query_jobs(self, *, from_ts: str, to_ts: str,
                   page: int = 1, page_size: int = _DEFAULT_PAGE_SIZE,
                   source: Optional[str] = None,
                   search: Optional[str] = None) -> dict:
        """Per-PCAP job summaries within the date range."""
        filters = self._jobs_range_filter(from_ts, to_ts)
        if source:
            filters.append({"term": {"source": source}})
        return self._search(
            index=f"{_INDEX_PREFIX_OPS}-jobs-*",
            filters=filters,
            search_text=search,
            search_fields=["job_id", "pcap"],
            sort=[{"completed_at": "desc"}],
            page=page,
            page_size=page_size,
        )

    def query_threat_ips(self, *, from_ts: str, to_ts: str,
                         page: int = 1, page_size: int = _DEFAULT_PAGE_SIZE,
                         risk_min: int = 0,
                         hide_noise: bool = True,
                         search: Optional[str] = None,
                         country: Optional[str] = None) -> dict:
        """IPs from the date range, optionally filtered by risk band
        / country / search / hide-noise toggle."""
        filters = self._range_filter(from_ts, to_ts)
        if risk_min > 0:
            filters.append({"range": {"risk_score": {"gte": int(risk_min)}}})
        if country:
            filters.append({"term": {"country": country}})

        must_not = []
        if hide_noise:
            # Mirror the dashboard's 🛡 Hide Noise IPs scope.
            # cloud_category in the noise set → drop.
            # OR scanner_subnet_* flag set → drop.
            # OR zero-signal probe (risk=0 AND alert_count=0 AND
            #     persistence.pcap_count <= 1) → drop.
            noise_cats = ["trusted_infra", "cloud", "cdn", "dns", "bot",
                          "scanner", "threat_intel", "monitor", "tor",
                          "public_sector"]
            must_not.append({"terms": {"cloud_category": noise_cats}})
            must_not.append({"term": {"scanner_subnet_24": True}})
            must_not.append({"term": {"scanner_subnet_16": True}})
            must_not.append({"term": {"scanner_subnet_8": True}})
            must_not.append({"bool": {"filter": [
                {"term": {"risk_score": 0}},
                {"term": {"alert_count": 0}},
                {"bool": {"should": [
                    {"range": {"persistence.pcap_count": {"lte": 1}}},
                    {"bool": {"must_not": {"exists": {"field": "persistence.pcap_count"}}}},
                ]}},
            ]}})

        return self._search(
            index=f"{_INDEX_PREFIX_OPS}-ips-*",
            filters=filters,
            must_not=must_not,
            search_text=search,
            search_fields=["ip", "behaviour_class", "country", "org.text"],
            sort=[{"risk_score": "desc"}, {"@timestamp": "desc"}],
            page=page,
            page_size=page_size,
        )

    def query_urls(self, *, from_ts: str, to_ts: str,
                   page: int = 1, page_size: int = _DEFAULT_PAGE_SIZE,
                   source: Optional[str] = None,
                   ip_host_only: bool = False,
                   search: Optional[str] = None) -> dict:
        filters = self._range_filter(from_ts, to_ts)
        if source:
            filters.append({"term": {"source": source}})
        if ip_host_only:
            filters.append({"exists": {"field": "host_ip"}})
        return self._search(
            index=f"{_INDEX_PREFIX_OPS}-urls-*",
            filters=filters,
            search_text=search,
            search_fields=["url.text", "host"],
            sort=[{"@timestamp": "desc"}],
            page=page,
            page_size=page_size,
        )

    def query_domains(self, *, from_ts: str, to_ts: str,
                      page: int = 1, page_size: int = _DEFAULT_PAGE_SIZE,
                      label: Optional[str] = None,
                      search: Optional[str] = None) -> dict:
        filters = self._range_filter(from_ts, to_ts)
        if label:
            filters.append({"term": {"label": label.upper()}})
        return self._search(
            index=f"{_INDEX_PREFIX_OPS}-domains-*",
            filters=filters,
            search_text=search,
            search_fields=["domain.text"],
            sort=[{"risk_score": "desc"}, {"@timestamp": "desc"}],
            page=page,
            page_size=page_size,
        )

    def query_alerts(self, *, from_ts: str, to_ts: str,
                     page: int = 1, page_size: int = _DEFAULT_PAGE_SIZE,
                     severity: Optional[int] = None,
                     search: Optional[str] = None) -> dict:
        filters = self._range_filter(from_ts, to_ts)
        if severity is not None:
            filters.append({"term": {"severity": int(severity)}})
        return self._search(
            index=f"{_INDEX_PREFIX_OPS}-alerts-*",
            filters=filters,
            search_text=search,
            search_fields=["signature.text", "category"],
            sort=[{"severity": "asc"}, {"@timestamp": "desc"}],
            page=page,
            page_size=page_size,
        )

    def query_zeek(self, *, from_ts: str, to_ts: str,
                   log_type: str = "conn",
                   page: int = 1, page_size: int = _DEFAULT_PAGE_SIZE,
                   search: Optional[str] = None) -> dict:
        """Zeek logs for the specified log_type (conn / http / dns / ssl / smtp / files)."""
        valid = {"conn", "http", "dns", "ssl", "smtp", "files"}
        if log_type not in valid:
            log_type = "conn"
        filters = self._range_filter(from_ts, to_ts)
        # files.log only — drop anonymous HTTP response bodies UNLESS
        # they have an IOC hit. The "named filename" filter is what
        # keeps the table from being 97 % unnamed body junk; the OR on
        # vt_detections/malware_family ensures attacker-delivered
        # malware shipped without a Content-Disposition header (very
        # common) still surfaces with its 🦠 IOC badge.
        if log_type == "files":
            filters.append({"bool": {
                "should": [
                    {"wildcard": {"filename": "?*"}},
                    {"range":    {"vt_detections": {"gt": 0}}},
                    {"exists":   {"field": "malware_family"}},
                ],
                "minimum_should_match": 1,
            }})
        return self._search(
            index=f"{_INDEX_PREFIX_OPS}-zeek-{log_type}-*",
            filters=filters,
            search_text=search,
            # Dynamic mapping → text fallback fields for ad-hoc search
            search_fields=["host", "uri.text", "query.text",
                           "filename.text", "user_agent.text"],
            sort=[{"@timestamp": "desc"}],
            page=page,
            page_size=page_size,
        )

    def query_summary(self, *, from_ts: str, to_ts: str) -> dict:
        """Aggregate stats across all sections within the date range.
        Returns shape compatible with the dashboard's top-of-page cards."""
        client = self._connect()
        # Jobs index gets the direct parent_case filter; everything else
        # is keyed off the same job_id list so capture-day vs
        # processing-day stays consistent across all three sections.
        jobs_filter  = self._jobs_range_filter(from_ts, to_ts)
        range_filter = self._range_filter(from_ts, to_ts)

        # One multi-search instead of N round-trips. Each entry returns
        # its own aggs response under a meaningful key.
        msearch_body = []
        # jobs aggregations
        msearch_body.append({"index": f"{_INDEX_PREFIX_OPS}-jobs-*"})
        msearch_body.append({
            "size": 0,
            "query": {"bool": {"filter": jobs_filter}},
            "aggs": {
                "total_ips":     {"sum": {"field": "total_ips"}},
                "high_risk":     {"sum": {"field": "high_risk_ips"}},
                "alerts_total":  {"sum": {"field": "suricata_alerts"}},
                "sev1":          {"sum": {"field": "severity_1"}},
                "sev2":          {"sum": {"field": "severity_2"}},
                "sev3":          {"sum": {"field": "severity_3"}},
                "urls_extracted":{"sum": {"field": "urls_extracted"}},
                "base64_blobs":  {"sum": {"field": "base64_blobs"}},
            },
        })
        # ips aggregations (top behaviour + countries)
        msearch_body.append({"index": f"{_INDEX_PREFIX_OPS}-ips-*"})
        msearch_body.append({
            "size": 0,
            "query": {"bool": {"filter": range_filter}},
            "aggs": {
                "by_behaviour": {"terms": {"field": "behaviour_class", "size": 10}},
                "by_country":   {"terms": {"field": "country", "size": 10}},
                "by_category":  {"terms": {"field": "cloud_category", "size": 10}},
            },
        })
        # domains aggregations
        msearch_body.append({"index": f"{_INDEX_PREFIX_OPS}-domains-*"})
        msearch_body.append({
            "size": 0,
            "query": {"bool": {"filter": range_filter}},
            "aggs": {
                "by_label": {"terms": {"field": "label", "size": 5}},
            },
        })

        try:
            resp = client.msearch(searches=msearch_body)
        except Exception as e:
            raise ESUnavailable(f"ES msearch failed: {e}")

        responses = resp.get("responses", [])
        out = {
            "from": from_ts, "to": to_ts,
            "jobs":    {"count": 0, "aggs": {}},
            "ips":     {"count": 0, "aggs": {}},
            "domains": {"count": 0, "aggs": {}},
        }
        for idx, section in enumerate(("jobs", "ips", "domains")):
            r = responses[idx] if idx < len(responses) else {}
            out[section]["count"] = (r.get("hits", {}).get("total", {}) or {}).get("value", 0)
            out[section]["aggs"]  = r.get("aggregations", {})
        return out

    # ── Generic search engine ──

    def _search(
        self,
        *,
        index: str,
        filters: list,
        search_text: Optional[str] = None,
        search_fields: Optional[list] = None,
        must_not: Optional[list] = None,
        sort: Optional[list] = None,
        page: int = 1,
        page_size: int = _DEFAULT_PAGE_SIZE,
    ) -> dict:
        client = self._connect()
        page      = max(1, int(page))
        page_size = min(_MAX_PAGE_SIZE, max(1, int(page_size)))
        offset    = (page - 1) * page_size

        query_bool: dict[str, Any] = {"filter": list(filters)}
        if search_text:
            query_bool["must"] = [{
                "multi_match": {
                    "query": search_text,
                    "fields": search_fields or ["*"],
                    "type": "best_fields",
                },
            }]
        if must_not:
            query_bool["must_not"] = must_not

        body = {
            "query":            {"bool": query_bool},
            "sort":             sort or [{"@timestamp": "desc"}],
            "from":             offset,
            "size":             page_size,
            "track_total_hits": _MAX_TOTAL_HITS,  # accurate up to ceiling
        }

        try:
            resp = client.search(index=index, body=body, ignore_unavailable=True)
        except Exception as e:
            raise ESUnavailable(f"ES search failed on {index}: {e}")

        hits  = resp.get("hits", {})
        total = (hits.get("total", {}) or {}).get("value", 0)
        rows  = [h.get("_source", {}) for h in hits.get("hits", []) or []]
        return {
            "total":     int(total),
            "page":      page,
            "page_size": page_size,
            "rows":      rows,
        }

    # ── Helpers ──

    @staticmethod
    def _expand_date_range_to_days(from_ts: str, to_ts: str) -> list[str]:
        """Expand an ISO timestamp range into the list of YYYY-MM-DD
        processing days it spans. Used to filter on ``parent_case`` —
        the field that records which calendar day the pipeline
        processed each PCAP on (independent of when the packets were
        captured)."""
        def _parse(ts: str) -> Optional[datetime]:
            if not ts:
                return None
            try:
                return datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except ValueError:
                return None
        d1 = _parse(from_ts)
        d2 = _parse(to_ts)
        if d1 is None or d2 is None or d1 > d2:
            return []
        days: list[str] = []
        cur = d1.date()
        end = d2.date()
        while cur <= end:
            days.append(cur.strftime("%Y-%m-%d"))
            cur = cur + timedelta(days=1)
        return days

    def _jobs_range_filter(self, from_ts: str, to_ts: str) -> list:
        """Filter the Jobs index by processing day. Jobs docs carry
        ``parent_case`` (YYYY-MM-DD) so a direct ``terms`` filter
        works."""
        days = self._expand_date_range_to_days(from_ts, to_ts)
        if not days:
            return [{"terms": {"parent_case": []}}]   # forces empty result
        return [{"terms": {"parent_case": days}}]

    def _range_filter(self, from_ts: str, to_ts: str) -> list:
        """Filter non-Jobs ops indices (ips/urls/domains/alerts/zeek-*)
        by processing day. Those docs don't carry ``parent_case``
        themselves, so we resolve the list of ``job_id``s that were
        processed on the requested days from the Jobs index, then
        return a ``terms: {job_id: [...]}`` clause that scopes the
        target index to exactly those jobs.

        Net effect: the dashboard's date picker now means "what was
        processed on this day" (matches the user's mental model),
        rather than "what was captured on this day" (which can be
        months earlier for honeypot replays)."""
        job_ids = self._resolve_job_ids(from_ts, to_ts)
        if not job_ids:
            return [{"terms": {"job_id": []}}]        # forces empty result
        return [{"terms": {"job_id": job_ids}}]

    def _resolve_job_ids(self, from_ts: str, to_ts: str) -> list[str]:
        """Return every ``job_id`` whose ``parent_case`` falls inside
        the date range. Paginates via ``search_after`` so we don't lose
        rows past ES's 10k window."""
        days = self._expand_date_range_to_days(from_ts, to_ts)
        if not days:
            return []
        try:
            client = self._connect()
        except ESUnavailable:
            return []
        job_ids: list[str] = []
        search_after: Optional[list] = None
        while True:
            body: dict[str, Any] = {
                "query": {"bool": {"filter": [
                    {"terms": {"parent_case": days}},
                ]}},
                "_source": ["job_id"],
                "size": 1000,
                "sort": [{"job_id": "asc"}],
            }
            if search_after:
                body["search_after"] = search_after
            try:
                resp = client.search(
                    index=f"{_INDEX_PREFIX_OPS}-jobs-*",
                    body=body,
                    ignore_unavailable=True,
                )
            except Exception as e:
                log.warning("Jobs lookup for processing-day filter failed: %s", e)
                break
            hits = resp.get("hits", {}).get("hits", []) or []
            if not hits:
                break
            for h in hits:
                jid = (h.get("_source") or {}).get("job_id")
                if jid:
                    job_ids.append(jid)
            if len(hits) < 1000:
                break
            search_after = hits[-1].get("sort")
        return job_ids


# ───── Module-level convenience ─────

def get_client(config: dict) -> Optional[ESOpsClient]:
    if ESOpsClient._instance is None:
        ESOpsClient._instance = ESOpsClient.from_config(config)
    return ESOpsClient._instance


def parse_date_range(from_arg: Optional[str],
                     to_arg: Optional[str]) -> tuple[str, str]:
    """Normalise the ?from=...&to=... query params into ISO timestamps.

    Accepted forms:
      • Empty / missing → "today" (midnight UTC → now)
      • YYYY-MM-DD     → that day, UTC (00:00:00 to 23:59:59)
      • Full ISO 8601  → passed through

    Returns (from_iso, to_iso) suitable for ES @timestamp range.
    """
    now = datetime.now(timezone.utc)

    def _normalise(s: Optional[str], default: datetime) -> datetime:
        if not s:
            return default
        s = s.strip()
        # YYYY-MM-DD shorthand (interpret as full UTC day)
        if len(s) == 10 and s[4] == "-" and s[7] == "-":
            try:
                return datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                return default
        # ISO 8601 (with or without Z)
        try:
            return datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return default

    midnight_today = datetime.combine(now.date(), time.min, tzinfo=timezone.utc)
    from_dt = _normalise(from_arg, midnight_today)
    # to-defaults: if user passed YYYY-MM-DD, treat to-arg as end-of-day;
    # otherwise default to "now"
    if to_arg and len(to_arg.strip()) == 10:
        end_of_that_day = (datetime.strptime(to_arg.strip(), "%Y-%m-%d")
                           .replace(tzinfo=timezone.utc) + timedelta(days=1)
                           - timedelta(seconds=1))
        to_dt = end_of_that_day
    else:
        to_dt = _normalise(to_arg, now)

    return (from_dt.isoformat(), to_dt.isoformat())
