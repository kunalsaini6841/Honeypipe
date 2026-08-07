"""
file_intel.py
─────────────
Enrich Zeek files.log hashes with threat-intel lookups against the
VirusTotal v3 API and (optionally) a local MISP instance.

Design goals
────────────
* **Cache forever for hits.** A malware hash that's `malicious` today
  is still malicious tomorrow. We persist every lookup result to a
  SQLite cache so the same hash is never queried twice across the
  whole pipeline lifetime.

* **Respect free-tier rate limits.** Public VT allows 4 requests per
  minute. We enforce this with a simple in-process token bucket so we
  never hammer the API.

* **Bounded work per PCAP.** Each call to
  :meth:`FileIntelEnricher.enrich_hashes` will only spend
  ``max_per_pcap`` *new* lookups on the wire. Anything beyond that
  goes back to the cache on the next run — the pipeline never blocks
  for minutes on a single PCAP just because it had many novel hashes.

* **Fail-soft.** No API key configured → no-op (returns ``{}``).
  Network error → log warning, skip. Pipeline never breaks because of
  a threat-intel hiccup.

Return shape (per matched hash)
───────────────────────────────
::

    {
        "malware_family":    "trojan.mirai/elf",   # may be empty
        "vt_detections":     32,                   # AV engines that flagged it
        "vt_total_engines":  68,
        "first_submission":  "2024-11-04T12:31:50+00:00",
        "source":            "vt" | "misp" | "cache",
    }
"""
from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib import request as urlreq
from urllib.error import HTTPError, URLError


# ── Process-global VT rate-limit + circuit-breaker ──────────────────
# A fresh FileIntelEnricher is built per PCAP (one per ReportWriter), so
# per-instance rate/breaker state would reset every PCAP: the 4/min limit
# would never bind across PCAPs, and a breaker tripped by a network
# outage would immediately re-arm on the next PCAP — making the pipeline
# pay a DNS/connect timeout on *every* file-bearing PCAP for the whole
# batch. (That is exactly what turned a 30-min batch into a 5-hour one
# when this box lost DNS.) Module-level state lives for the worker
# process — the correct scope for both.
_VT_LOCK = threading.Lock()
_VT_TOKENS: float | None = None
_VT_LAST_REFILL = 0.0
_VT_FAIL_STREAK = 0
_VT_BREAKER_OPEN = False


def _vt_try_consume(capacity: int, refill_s: float) -> bool:
    """Non-blocking token-bucket acquire. Returns ``False`` instead of
    sleeping when the bucket is empty — the caller then skips the lookup
    and leaves the hash for a later run. Blocking here (the old
    behaviour) stalled a whole pipeline worker for up to ``refill_s`` on
    the Nth novel hash of a PCAP, which is catastrophic in batch mode."""
    global _VT_TOKENS, _VT_LAST_REFILL
    with _VT_LOCK:
        now = time.monotonic()
        if _VT_TOKENS is None:
            _VT_TOKENS = float(capacity)
            _VT_LAST_REFILL = now
        if now - _VT_LAST_REFILL >= refill_s:
            _VT_TOKENS = float(capacity)
            _VT_LAST_REFILL = now
        if _VT_TOKENS >= 1.0:
            _VT_TOKENS -= 1.0
            return True
        return False


def _vt_breaker_open() -> bool:
    with _VT_LOCK:
        return _VT_BREAKER_OPEN


def _vt_record_success() -> None:
    global _VT_FAIL_STREAK
    with _VT_LOCK:
        _VT_FAIL_STREAK = 0


def _vt_record_failure(threshold: int) -> bool:
    """Increment the consecutive-failure streak and trip the breaker at
    *threshold*. Returns ``True`` only on the call that trips it (so the
    caller logs the "VT disabled" line exactly once)."""
    global _VT_FAIL_STREAK, _VT_BREAKER_OPEN
    with _VT_LOCK:
        if _VT_BREAKER_OPEN:
            return False
        _VT_FAIL_STREAK += 1
        if _VT_FAIL_STREAK >= threshold:
            _VT_BREAKER_OPEN = True
            return True
        return False


def _guess_hash_type(h: str) -> str:
    """Return 'md5' | 'sha1' | 'sha256' | 'unknown' based on length."""
    if not h:
        return ""
    n = len(h)
    if n == 32:
        return "md5"
    if n == 40:
        return "sha1"
    if n == 64:
        return "sha256"
    return "unknown"


class FileIntelEnricher:
    """Thread-safe enricher with a SQLite-backed cache and a VT/MISP
    fallback chain. One instance per ReportWriter; safe to call from
    multiple pipeline workers."""

    VT_API_BASE = "https://www.virustotal.com/api/v3"

    def __init__(self, config: dict, logger: logging.Logger,
                 output_dir: Path | None = None):
        self.cfg = config.get("file_intel", {}) or {}
        self.log = logger.getChild("FileIntel")

        # ── VirusTotal ──────────────────────────────────────────
        vt_cfg = self.cfg.get("virustotal", {}) or {}
        self.vt_key     = (vt_cfg.get("api_key") or "").strip()
        self.vt_enabled = bool(self.vt_key and vt_cfg.get("enabled", True))
        rate_per_min = int(vt_cfg.get("rate_per_minute", 4))
        self.vt_rate_tokens  = max(1, rate_per_min)
        self.vt_rate_refill_s = 60.0
        # Consecutive VT failures (DNS down, bad key, quota, 5xx) that
        # trip the process-wide circuit breaker. Keeps a sustained
        # outage from costing a connect/DNS timeout on every PCAP.
        self.vt_fail_threshold = max(1, int(vt_cfg.get("fail_threshold", 3)))

        # ── MISP ─────────────────────────────────────────────────
        misp_cfg = self.cfg.get("misp", {}) or {}
        self.misp_url     = (misp_cfg.get("url") or "").rstrip("/")
        self.misp_key     = (misp_cfg.get("api_key") or "").strip()
        self.misp_enabled = bool(
            self.misp_url and self.misp_key and misp_cfg.get("enabled", True)
        )

        # ── Cache ───────────────────────────────────────────────
        default_cache = (output_dir or Path("output")) / "file_intel.sqlite"
        cache_path = Path(self.cfg.get("cache_path") or default_cache)
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False so worker threads can share. We
        # guard every write with our own lock anyway.
        self._db = sqlite3.connect(str(cache_path), check_same_thread=False,
                                   isolation_level=None)
        self._db_lock = threading.Lock()
        self._init_schema()

        # Per-pipeline-run lookup budget. Anything beyond this falls
        # through to "no enrichment this run" and will be picked up
        # the next time a PCAP touches the same hash. Cache prevents
        # re-queuing once we have an answer.
        self.max_per_pcap = int(self.cfg.get("max_per_pcap", 5))

        if not self.enabled:
            self.log.info("File-intel enrichment disabled (no provider configured)")
        else:
            providers = []
            if self.vt_enabled:   providers.append("VirusTotal")
            if self.misp_enabled: providers.append("MISP")
            self.log.info("File-intel enabled · providers=%s · cache=%s · budget=%d/PCAP",
                          providers, cache_path, self.max_per_pcap)

    @property
    def enabled(self) -> bool:
        """True iff at least one provider is configured."""
        return self.vt_enabled or self.misp_enabled

    # ── public API ─────────────────────────────────────────────

    def enrich_hashes(self, hashes: list[str] | set[str]) -> dict[str, dict]:
        """Look up *hashes*; return ``{hash: enrichment}`` for every
        hash that returned a match (cached or fresh).

        Hashes not yet cached are queried until the per-PCAP budget is
        exhausted; the remainder is left for future runs (cache will
        keep growing and the per-pipeline budget shrinks the queue
        every PCAP). Already-cached hashes count as zero budget."""
        if not self.enabled or not hashes:
            return {}
        unique = sorted({(h or "").strip().lower() for h in hashes if h})
        unique = [h for h in unique if h]
        if not unique:
            return {}

        out: dict[str, dict] = {}
        misses: list[str] = []
        for h in unique:
            cached = self._get_cached(h)
            if cached is not None:
                # Only surface MATCHES to callers — cached "no-match"
                # records stay in the cache so we don't re-query, but
                # the report doesn't get noisy `vt_detections: 0` tags.
                if cached.get("vt_detections", 0) > 0 or cached.get("malware_family"):
                    out[h] = cached
            else:
                misses.append(h)

        budget = self.max_per_pcap
        for h in misses:
            if budget <= 0:
                self.log.debug("file-intel budget exhausted; %d hashes "
                               "queued for next run", len(misses) - misses.index(h))
                break
            result = self._lookup(h)
            # Always save SOMETHING for misses so we don't re-query them
            # next time. Hits are surfaced; explicit no-matches are
            # cached but not returned.
            if result is None:
                # Network error or unreachable — don't poison cache.
                # Skip; we'll retry next run.
                continue
            self._save(h, result)
            budget -= 1
            if result.get("vt_detections", 0) > 0 or result.get("malware_family"):
                out[h] = result
        return out

    # ── cache layer ────────────────────────────────────────────

    def _init_schema(self):
        with self._db_lock:
            self._db.execute("""
                CREATE TABLE IF NOT EXISTS file_intel (
                    hash             TEXT PRIMARY KEY,
                    hash_type        TEXT,
                    malware_family   TEXT,
                    vt_detections    INTEGER DEFAULT 0,
                    vt_total_engines INTEGER DEFAULT 0,
                    first_submission TEXT,
                    last_checked     TEXT,
                    source           TEXT
                )
            """)
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS file_intel_family ON "
                "file_intel(malware_family) WHERE malware_family != ''"
            )

    def _get_cached(self, h: str) -> Optional[dict]:
        with self._db_lock:
            row = self._db.execute(
                "SELECT malware_family, vt_detections, vt_total_engines, "
                "first_submission, source FROM file_intel WHERE hash = ?",
                (h,),
            ).fetchone()
        if row is None:
            return None
        return {
            "malware_family":   row[0] or "",
            "vt_detections":    int(row[1] or 0),
            "vt_total_engines": int(row[2] or 0),
            "first_submission": row[3] or "",
            "source":           row[4] or "cache",
        }

    def _save(self, h: str, intel: dict):
        with self._db_lock:
            self._db.execute("""
                INSERT OR REPLACE INTO file_intel
                  (hash, hash_type, malware_family, vt_detections,
                   vt_total_engines, first_submission, last_checked, source)
                VALUES (?,?,?,?,?,?,?,?)
            """, (
                h,
                _guess_hash_type(h),
                intel.get("malware_family") or "",
                int(intel.get("vt_detections") or 0),
                int(intel.get("vt_total_engines") or 0),
                intel.get("first_submission") or "",
                datetime.now(timezone.utc).isoformat(),
                intel.get("source") or "unknown",
            ))

    # ── lookup providers ──────────────────────────────────────

    def _lookup(self, h: str) -> Optional[dict]:
        """Try VT first (richest signal), then MISP. Returns None on
        transient failure (won't be cached). Returns an enrichment
        dict on success — including zero-detection "no match" cases
        so we don't re-query the hash next run.

        VT is skipped (returns None, falls through to MISP) when the
        circuit breaker is open or no rate-limit token is available —
        neither path blocks, so a down network or an empty token bucket
        costs nothing instead of stalling the pipeline worker."""
        if self.vt_enabled and not _vt_breaker_open():
            if _vt_try_consume(self.vt_rate_tokens, self.vt_rate_refill_s):
                r = self._vt_lookup(h)
                if r is not None:
                    return r
            # else: out of rate budget this run — leave the hash for a
            # later run rather than sleeping 60s on it.
        if self.misp_enabled:
            return self._misp_lookup(h)
        return None

    def _vt_lookup(self, h: str) -> Optional[dict]:
        url = f"{self.VT_API_BASE}/files/{h}"
        req = urlreq.Request(url, headers={"x-apikey": self.vt_key})
        try:
            # Short timeout: a hung connect/read must not pin a worker.
            with urlreq.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read())
        except HTTPError as e:
            if e.code == 404:
                # File not in VT corpus — reachable, so reset the streak
                # and cache as "no match" so we don't re-query.
                _vt_record_success()
                return {
                    "malware_family":   "",
                    "vt_detections":    0,
                    "vt_total_engines": 0,
                    "first_submission": "",
                    "source":           "vt",
                }
            # 401 (bad/unauthorized key), 429 (quota), 5xx — futile to
            # keep trying; count toward the breaker.
            if _vt_record_failure(self.vt_fail_threshold):
                self.log.warning(
                    "VirusTotal disabled for the rest of this run after %d "
                    "consecutive failures (last: HTTP %s). Uncached hashes "
                    "will enrich on a later run.", self.vt_fail_threshold, e.code)
            else:
                self.log.warning("VT HTTP %s for %s...: %s",
                                 e.code, h[:16], e.reason)
            return None
        except (URLError, json.JSONDecodeError, TimeoutError) as e:
            if _vt_record_failure(self.vt_fail_threshold):
                self.log.warning(
                    "VirusTotal unreachable — disabling VT for the rest of "
                    "this run after %d consecutive failures (network/DNS "
                    "down?). Uncached hashes will enrich on a later run.",
                    self.vt_fail_threshold)
            else:
                self.log.warning("VT lookup %s...: %s", h[:16], e)
            return None
        _vt_record_success()

        attrs = (data or {}).get("data", {}).get("attributes", {}) or {}
        stats = attrs.get("last_analysis_stats", {}) or {}
        family = (attrs.get("popular_threat_classification") or {}) \
                       .get("suggested_threat_label", "") or ""
        first_submission = ""
        ts = attrs.get("first_submission_date")
        if ts:
            try:
                first_submission = datetime.fromtimestamp(
                    int(ts), timezone.utc
                ).isoformat()
            except Exception:
                pass

        return {
            "malware_family":   family,
            "vt_detections":    int(stats.get("malicious", 0)),
            "vt_total_engines": sum(int(v or 0) for v in stats.values()),
            "first_submission": first_submission,
            "source":           "vt",
        }

    def _misp_lookup(self, h: str) -> Optional[dict]:
        url = f"{self.misp_url}/attributes/restSearch"
        body = json.dumps({
            "value": h,
            "type": ["md5", "sha1", "sha256"],
        }).encode("utf-8")
        req = urlreq.Request(
            url, data=body, method="POST",
            headers={
                "Authorization": self.misp_key,
                "Accept":        "application/json",
                "Content-Type":  "application/json",
            },
        )
        try:
            with urlreq.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read())
        except (HTTPError, URLError, json.JSONDecodeError, TimeoutError) as e:
            self.log.warning("MISP lookup %s...: %s", h[:16], e)
            return None

        attrs = ((data or {}).get("response") or {}).get("Attribute") or []
        if not attrs:
            # No match — cache as "checked, nothing found".
            return {
                "malware_family":   "",
                "vt_detections":    0,
                "vt_total_engines": 0,
                "first_submission": "",
                "source":           "misp",
            }
        # Pick the most descriptive matching event.
        attr   = attrs[0]
        event  = attr.get("Event") or {}
        family = event.get("info") or ""
        tags   = [t.get("name", "") for t in (event.get("Tag") or [])]
        if tags:
            family = (family + " · " if family else "") + ", ".join(tags[:3])
        return {
            "malware_family":   family.strip(),
            # MISP doesn't report an AV consensus — treat any match as
            # one positive signal so the badge logic still flags it.
            "vt_detections":    1,
            "vt_total_engines": 1,
            "first_submission": attr.get("first_seen", "") or "",
            "source":           "misp",
        }
