"""
index_db.py
───────────
Lightweight SQLite index over completed HoneyPipe jobs.

Three tables back the dashboard's aggregate endpoints so they can answer in
milliseconds instead of re-parsing every ``report.json`` on the disk:

  jobs        — one row per completed PCAP analysis (summary metadata)
  ip_rows     — one row per IP profile across all jobs (filtered exports)
  domain_rows — one row per classified domain across all jobs

The on-disk ``report.json`` files remain authoritative; this index is a
derived cache. Deleting ``output/index.sqlite`` is safe — the API's
backfill rebuilds it from disk on next start.

Concurrency
───────────
WAL mode + ``busy_timeout`` make brief contention between PCAP workers
safe. Each upsert is one transaction so a crashed write never half-applies
a job — either the whole row set is visible or nothing is.
"""
from __future__ import annotations

import logging
import sqlite3
import threading
import time
import random
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

log = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    job_id              TEXT PRIMARY KEY,
    pcap_path           TEXT,
    pcap_size_b         INTEGER DEFAULT 0,
    completed_at        TEXT,
    day                 TEXT,
    source              TEXT DEFAULT 'legacy',
    -- case_type distinguishes a single-PCAP analysis ("pcap") from a
    -- day-level aggregate that rolls up many PCAPs ("day"). Aggregates
    -- carry case_type='day' and parent_case=NULL; the per-PCAP children
    -- that fed the aggregate carry case_type='pcap' and parent_case=<day>.
    case_type           TEXT DEFAULT 'pcap',
    parent_case         TEXT,
    suricata_events     INTEGER DEFAULT 0,
    suricata_alerts     INTEGER DEFAULT 0,
    severity_1          INTEGER DEFAULT 0,
    severity_2          INTEGER DEFAULT 0,
    severity_3          INTEGER DEFAULT 0,
    total_ips           INTEGER DEFAULT 0,
    high_risk_ips       INTEGER DEFAULT 0,
    suspicious_ips      INTEGER DEFAULT 0,
    total_domains       INTEGER DEFAULT 0,
    malicious_domains   INTEGER DEFAULT 0,
    suspicious_domains  INTEGER DEFAULT 0,
    urls_extracted      INTEGER DEFAULT 0,
    base64_blobs        INTEGER DEFAULT 0,
    url_encoded_hits    INTEGER DEFAULT 0,
    -- For day-aggregate rows (case_type='day') this is the number of
    -- per-PCAP children that fed the aggregate. For per-PCAP rows it
    -- is conceptually 1 (or 0 if the upsert didn't set it).
    pcap_count          INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_jobs_day        ON jobs(day);
CREATE INDEX IF NOT EXISTS idx_jobs_completed  ON jobs(completed_at DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_source     ON jobs(source);
CREATE INDEX IF NOT EXISTS idx_jobs_case_type  ON jobs(case_type);
CREATE INDEX IF NOT EXISTS idx_jobs_parent     ON jobs(parent_case);

CREATE TABLE IF NOT EXISTS ip_rows (
    job_id              TEXT NOT NULL,
    ip                  TEXT NOT NULL,
    risk_score          INTEGER DEFAULT 0,
    behaviour_class     TEXT,
    direction           TEXT,
    country             TEXT,
    country_code        TEXT,
    city                TEXT,
    asn                 TEXT,
    org                 TEXT,
    connection_count    INTEGER DEFAULT 0,
    bytes_sent          INTEGER DEFAULT 0,
    bytes_recv          INTEGER DEFAULT 0,
    alert_count         INTEGER DEFAULT 0,
    protocols           TEXT,
    services            TEXT,
    ports_targeted      TEXT,
    first_seen          TEXT,
    last_seen           TEXT,
    suricata_signatures TEXT,
    PRIMARY KEY (job_id, ip)
);

CREATE INDEX IF NOT EXISTS idx_ip_rows_risk  ON ip_rows(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_ip_rows_class ON ip_rows(behaviour_class);
CREATE INDEX IF NOT EXISTS idx_ip_rows_job   ON ip_rows(job_id);
-- CRITICAL: idx_ip_rows_ip backs _recompute_ip_history's four
-- per-IP subqueries (latest_class / countries / asns / last_pcap_id).
-- Without it, each PCAP triggers ~4 full table scans of ip_rows per
-- IP — at 636K rows × 200 IPs/PCAP = ~500M comparisons per PCAP =
-- ~16 hours for 800 PCAPs instead of ~2.
CREATE INDEX IF NOT EXISTS idx_ip_rows_ip    ON ip_rows(ip);

CREATE TABLE IF NOT EXISTS domain_rows (
    job_id      TEXT NOT NULL,
    domain      TEXT NOT NULL,
    label       TEXT,
    risk_score  INTEGER DEFAULT 0,
    confidence  REAL    DEFAULT 0,
    flags       TEXT,
    PRIMARY KEY (job_id, domain)
);

CREATE INDEX IF NOT EXISTS idx_domain_rows_label ON domain_rows(label);
CREATE INDEX IF NOT EXISTS idx_domain_rows_risk  ON domain_rows(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_domain_rows_job   ON domain_rows(job_id);

-- ip_history: one row per unique IP across ALL processed PCAPs.
-- Materialized aggregate over ip_rows ⋈ jobs (case_type='pcap'),
-- maintained incrementally by upsert_job() and bulk-rebuilt by
-- backfill_ip_history(). The dashboard reads from here so a
-- repeat-offender lookup is O(1) and doesn't re-aggregate on every page.
CREATE TABLE IF NOT EXISTS ip_history (
    ip                 TEXT PRIMARY KEY,
    first_seen         TEXT NOT NULL,
    last_seen          TEXT NOT NULL,
    pcap_count         INTEGER NOT NULL DEFAULT 0,
    days_active        INTEGER NOT NULL DEFAULT 0,
    total_connections  INTEGER NOT NULL DEFAULT 0,
    total_alerts       INTEGER NOT NULL DEFAULT 0,
    total_bytes_sent   INTEGER NOT NULL DEFAULT 0,
    total_bytes_recv   INTEGER NOT NULL DEFAULT 0,
    max_risk_score     INTEGER NOT NULL DEFAULT 0,
    latest_class       TEXT,
    countries          TEXT,
    asns               TEXT,
    last_pcap_id       TEXT,
    updated_at         TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ip_hist_pcaps   ON ip_history(pcap_count DESC);
CREATE INDEX IF NOT EXISTS idx_ip_hist_risk    ON ip_history(max_risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_ip_hist_seen    ON ip_history(last_seen DESC);

-- ── ip_day ────────────────────────────────────────────────────────
-- Per-(day, IP, behaviour_class) rollup that backs the day-scoped IP
-- Profiles page. One row per (IP, behaviour) per day (day = the
-- parent_case the page groups live PCAPs under): an IP that showed
-- more than one behaviour that day appears once PER behaviour, with
-- that behaviour's counters. This is the "show duplicates by
-- behaviour" view the IP Profiles page wants — the Threat IPs page
-- keeps its own one-row-per-unique-IP dedup separately.
--
-- Server-side paging/sort/filter over this is an indexed LIMIT/OFFSET
-- read (a few ms) instead of the ~3s GROUP-BY-over-1.7M-rows the live
-- view would otherwise pay per page. Rebuilt in one set-based pass by
-- backfill_ip_day() (see also the all-time [[ip_history]] sibling,
-- which is keyed by IP only). Counters are summed across the day's
-- PCAPs for that behaviour; risk_score is that group's max and the
-- geo/direction come from its highest-risk sighting.
CREATE TABLE IF NOT EXISTS ip_day (
    day              TEXT NOT NULL,
    ip               TEXT NOT NULL,
    behaviour_class  TEXT NOT NULL DEFAULT '',
    risk_score       INTEGER NOT NULL DEFAULT 0,
    direction        TEXT,
    country          TEXT,
    country_code     TEXT,
    city             TEXT,
    asn              TEXT,
    org              TEXT,
    connection_count INTEGER NOT NULL DEFAULT 0,
    bytes_sent       INTEGER NOT NULL DEFAULT 0,
    bytes_recv       INTEGER NOT NULL DEFAULT 0,
    alert_count      INTEGER NOT NULL DEFAULT 0,
    pcap_count       INTEGER NOT NULL DEFAULT 0,
    protocols        TEXT,
    services         TEXT,
    first_seen       TEXT,
    last_seen        TEXT,
    PRIMARY KEY (day, ip, behaviour_class)
);

-- (day, risk DESC) backs the default sort + risk filter; the other
-- two cover the alternate sortable columns the table offers. All are
-- day-prefixed so a single day's slice never scans the whole table.
CREATE INDEX IF NOT EXISTS idx_ip_day_risk  ON ip_day(day, risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_ip_day_conn  ON ip_day(day, connection_count DESC);
CREATE INDEX IF NOT EXISTS idx_ip_day_alert ON ip_day(day, alert_count DESC);

-- ── ip_day_unique ─────────────────────────────────────────────────
-- One row per UNIQUE IP per day (behaviours collapsed to the
-- highest-risk one). Backs the Threat IPs page so its unique-IP set
-- is EXACTLY the unique IPs of the IP Profiles page (same ip_rows
-- source) — no more ES/disk divergence or signal_only gaps. Built
-- alongside ip_day; cloud_provider / cloud_category / scanner_subnet
-- / is_noise are stamped at build time (analyzer/cloud_ip_filter.py +
-- the same _flag_scanner_subnets rule es_writer uses) so the 🛡 Hide
-- Noise toggle is a pure server-side WHERE on is_noise — correct
-- totals + deep paging, no client-side re-aggregation.
CREATE TABLE IF NOT EXISTS ip_day_unique (
    day              TEXT NOT NULL,
    ip               TEXT NOT NULL,
    risk_score       INTEGER NOT NULL DEFAULT 0,
    behaviour_class  TEXT,
    direction        TEXT,
    country          TEXT,
    country_code     TEXT,
    city             TEXT,
    asn              TEXT,
    org              TEXT,
    connection_count INTEGER NOT NULL DEFAULT 0,
    bytes_sent       INTEGER NOT NULL DEFAULT 0,
    bytes_recv       INTEGER NOT NULL DEFAULT 0,
    alert_count      INTEGER NOT NULL DEFAULT 0,
    pcap_count       INTEGER NOT NULL DEFAULT 0,
    protocols        TEXT,
    services         TEXT,
    first_seen       TEXT,
    last_seen        TEXT,
    cloud_provider   TEXT NOT NULL DEFAULT '',
    cloud_category   TEXT NOT NULL DEFAULT '',
    scanner_subnet   INTEGER NOT NULL DEFAULT 0,
    is_noise         INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, ip)
);

CREATE INDEX IF NOT EXISTS idx_ipu_risk  ON ip_day_unique(day, risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_ipu_noise ON ip_day_unique(day, is_noise, risk_score DESC);
-- Backs the "🆕 vs last N days" (New only) filter: probe whether an IP
-- appeared on earlier days. ip-first so the cross-day lookup is an
-- index seek, not a scan.
CREATE INDEX IF NOT EXISTS idx_ipu_ip    ON ip_day_unique(ip);
"""


class IndexDB:
    """Thin wrapper around an SQLite file at ``<output_dir>/index.sqlite``.

    Thread-safe for the access pattern HoneyPipe uses: many concurrent
    readers (Flask request threads) plus occasional writes (one per PCAP
    completion + a single backfill pass at server start). Writes serialise
    on an internal lock; reads run lock-free under WAL.
    """

    DEFAULT_FILENAME = "index.sqlite"

    def __init__(self, db_path: Path):
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Serialises writes inside this process. SQLite's own busy_timeout
        # handles writes coming from a different process.
        self._write_lock = threading.Lock()
        self._init_schema()

    @classmethod
    def for_output(cls, output_dir: Path) -> "IndexDB":
        return cls(Path(output_dir) / cls.DEFAULT_FILENAME)

    # ───── Connection management ─────

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        # check_same_thread=False because Flask hands one IndexDB across
        # request threads. The internal write lock + WAL keeps it safe.
        # timeout: how long sqlite3.connect waits to acquire the database
        # lock at connection time. With 14 parallel PCAP workers all
        # upserting after their per-job analysis finishes, the lock
        # queue can build up. 60s comfortably covers worst-case bursts;
        # previously 10s was enough to drop 438 of 839 jobs in one run.
        conn = sqlite3.connect(
            str(self.path),
            timeout=60.0,
            check_same_thread=False,
        )
        try:
            conn.row_factory = sqlite3.Row
            # WAL: concurrent readers + single writer without DB-wide locks.
            # synchronous=NORMAL is the WAL-recommended setting; we lose
            # at most the last few committed rows on a hard kernel crash,
            # which is fine for a derived cache.
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            # busy_timeout — how long SQLite waits for the lock on
            # individual statements (vs `timeout` which only covers
            # connect-time). Raised from 5s → 60s because at 14 parallel
            # workers a single upsert can spend a few seconds queued,
            # and several queued workers can serialise into 30s+ waits.
            # The pipeline log was full of "database is locked" warnings
            # with 5s; 60s eliminates the contention drops entirely.
            conn.execute("PRAGMA busy_timeout=60000")
            # Use RAM: memory-map up to 1 GB of the DB so hot pages are
            # served from the page cache instead of pread() syscalls, and
            # let the WAL grow to ~80 MB before an (expensive) checkpoint
            # so bulk writes aren't stalled by a checkpoint every 4 MB.
            try:
                conn.execute("PRAGMA mmap_size=1073741824")      # 1 GiB
                conn.execute("PRAGMA wal_autocheckpoint=20000")  # ~80 MB
                conn.execute("PRAGMA cache_size=-262144")        # 256 MiB
            except sqlite3.OperationalError:
                pass
            yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as c:
            # Migration: ip_day was re-keyed from (day, ip) to
            # (day, ip, behaviour_class). It's a derived cache, so if an
            # older per-IP version exists, drop it before the create
            # below recreates it with the new key (backfill_ip_day()
            # repopulates). PRAGMA on a missing table returns [] (no-op).
            try:
                ipday_cols = c.execute("PRAGMA table_info(ip_day)").fetchall()
                if ipday_cols and "behaviour_class" not in {
                    r["name"] for r in ipday_cols if r["pk"]
                }:
                    c.execute("DROP TABLE ip_day")
            except sqlite3.OperationalError:
                pass
            c.executescript(_SCHEMA)
            # Migration: pre-existing installs created the jobs table
            # before the ``source`` column existed. CREATE TABLE IF NOT
            # EXISTS doesn't update an existing schema, so we patch in
            # the column explicitly. Rows present before migration get
            # ``source='legacy'`` automatically via the column default.
            cols = {row["name"] for row in c.execute("PRAGMA table_info(jobs)")}
            if "source" not in cols:
                c.execute(
                    "ALTER TABLE jobs ADD COLUMN source TEXT DEFAULT 'legacy'"
                )
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_jobs_source ON jobs(source)"
                )
            if "case_type" not in cols:
                c.execute(
                    "ALTER TABLE jobs ADD COLUMN case_type TEXT DEFAULT 'pcap'"
                )
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_jobs_case_type "
                    "ON jobs(case_type)"
                )
            if "parent_case" not in cols:
                c.execute(
                    "ALTER TABLE jobs ADD COLUMN parent_case TEXT"
                )
                c.execute(
                    "CREATE INDEX IF NOT EXISTS idx_jobs_parent "
                    "ON jobs(parent_case)"
                )
            if "pcap_count" not in cols:
                c.execute(
                    "ALTER TABLE jobs ADD COLUMN pcap_count INTEGER DEFAULT 0"
                )
            c.commit()

    # ───── Writes ─────

    def upsert_job(
        self,
        job_id: str,
        report: dict,
        ip_profiles: list,
        domain_results: list,
        source: str = "legacy",
        case_type: str = "pcap",
        parent_case: Optional[str] = None,
        recompute_history: bool = True,
    ) -> None:
        """Replace any existing rows for *job_id* with the values in *report*.

        *report* is the same dict :class:`ReportWriter` writes to disk —
        only ``meta`` and ``summary`` are read here, so summary-only inputs
        also work (used by the API backfill path).

        When *recompute_history* is False the per-job ip_history refresh
        is skipped. Bulk callers (the existing-PCAP batch in main.py, the
        API's disk backfill) set this and call :meth:`backfill_ip_history`
        once at the end instead — re-aggregating the same hot IPs on every
        one of N PCAPs is O(N·history) and was the dominant cost of a
        large batch. The live watcher leaves it True so the
        repeat-offender signal stays fresh per PCAP.

        Raises on schema/SQL errors so callers can decide whether to
        log-and-continue (pipeline) or surface the failure (backfill).
        """
        meta = report.get("meta", {}) or {}
        s    = report.get("summary", {}) or {}
        sev  = s.get("severity_counts", {}) or {}
        day  = (meta.get("timestamp") or "")[:10] or None

        ip_data  = [_row_for_ip(job_id, p)     for p in ip_profiles]
        dom_data = [_row_for_domain(job_id, d) for d in domain_results]

        # Delegate the actual SQL to _upsert_job_body, wrapped in a
        # retry-on-lock loop. With 14 parallel PCAP workers all upserting
        # at the end of their analysis, even busy_timeout=60s can
        # occasionally lose the race; previously a single lock failure
        # silently dropped the job (438 of 839 in one run). Now we
        # retry up to 5 attempts with exponential back-off + jitter.
        for attempt in range(5):
            try:
                self._upsert_job_body(
                    job_id, meta, s, sev, day, ip_data, dom_data,
                    source, case_type, parent_case, recompute_history,
                )
                return
            except sqlite3.OperationalError as e:
                msg = str(e).lower()
                if "locked" in msg and attempt < 4:
                    backoff = 0.05 * (2 ** attempt) + random.uniform(0, 0.05)
                    time.sleep(backoff)
                    continue
                raise

    def _upsert_job_body(
        self,
        job_id: str,
        meta: dict,
        s: dict,
        sev: dict,
        day: Optional[str],
        ip_data: list,
        dom_data: list,
        source: str,
        case_type: str,
        parent_case: Optional[str],
        recompute_history: bool = True,
    ) -> None:
        """Single attempt at the upsert transaction. Raises
        sqlite3.OperationalError("database is locked") on contention,
        which the upsert_job caller catches for retry. Other exceptions
        propagate unchanged."""
        with self._write_lock, self._conn() as c:
            try:
                c.execute("BEGIN IMMEDIATE")
                touched_ips = self._write_job_rows(
                    c, job_id, meta, s, sev, day, ip_data, dom_data,
                    source, case_type, parent_case,
                )
                # Refresh ip_history for the touched IPs. Also pick up
                # any IP whose ip_history rows still point at this
                # job_id (covers the re-run case where an IP was
                # removed from the new version). Bulk callers skip this
                # (recompute_history=False) and call backfill_ip_history()
                # once after the batch — see the upsert_job docstring.
                if recompute_history:
                    stale = c.execute(
                        "SELECT ip FROM ip_history WHERE last_pcap_id = ?",
                        (job_id,),
                    ).fetchall()
                    touched_ips = sorted(set(touched_ips) | {r[0] for r in stale})
                    if touched_ips:
                        self._recompute_ip_history(c, touched_ips)
                c.commit()
            except Exception:
                c.rollback()
                raise

    def _write_job_rows(self, c, job_id, meta, s, sev, day, ip_data,
                        dom_data, source, case_type, parent_case) -> list:
        """DELETE-then-INSERT the jobs / ip_rows / domain_rows for ONE job
        on cursor *c*. Does NOT manage the transaction or commit — the
        caller owns that, so this composes into both the single-job
        upsert and the one-transaction bulk loader. Returns the job's IP
        set (for ip_history recompute)."""
        # Replace-on-rerun: wipe the job's old rows so stale IP/domain
        # data never carries forward.
        c.execute("DELETE FROM ip_rows     WHERE job_id = ?", (job_id,))
        c.execute("DELETE FROM domain_rows WHERE job_id = ?", (job_id,))
        c.execute("DELETE FROM jobs        WHERE job_id = ?", (job_id,))
        pcap_count = _safe_int(
            s.get("pcap_count")
            or meta.get("pcap_count")
            or (1 if (case_type or "pcap") == "pcap" else 0)
        )
        c.execute(
            """INSERT INTO jobs (
                job_id, pcap_path, pcap_size_b, completed_at, day, source,
                case_type, parent_case, pcap_count,
                suricata_events, suricata_alerts,
                severity_1, severity_2, severity_3,
                total_ips, high_risk_ips, suspicious_ips,
                total_domains, malicious_domains, suspicious_domains,
                urls_extracted, base64_blobs, url_encoded_hits
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                job_id, meta.get("pcap"), _safe_int(meta.get("pcap_size_b")),
                meta.get("timestamp"), day, source or "legacy",
                case_type or "pcap", parent_case, pcap_count,
                _safe_int(s.get("suricata_events")),
                _safe_int(s.get("suricata_alerts")),
                _safe_int(sev.get("1")), _safe_int(sev.get("2")),
                _safe_int(sev.get("3")),
                _safe_int(s.get("total_ips_profiled")),
                _safe_int(s.get("high_risk_ips")),
                _safe_int(s.get("suspicious_ips")),
                _safe_int(s.get("total_domains")),
                _safe_int(s.get("malicious_domains")),
                _safe_int(s.get("suspicious_domains")),
                _safe_int(s.get("urls_extracted")),
                _safe_int(s.get("base64_blobs")),
                _safe_int(s.get("url_encoded_hits")),
            ),
        )
        touched_ips = sorted({row[1] for row in ip_data})  # row[1] = ip
        if ip_data:
            c.executemany(
                """INSERT INTO ip_rows (
                    job_id, ip, risk_score, behaviour_class, direction,
                    country, country_code, city, asn, org,
                    connection_count, bytes_sent, bytes_recv, alert_count,
                    protocols, services, ports_targeted,
                    first_seen, last_seen, suricata_signatures
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ip_data,
            )
        if dom_data:
            c.executemany(
                """INSERT INTO domain_rows (
                    job_id, domain, label, risk_score, confidence, flags
                ) VALUES (?, ?, ?, ?, ?, ?)""",
                dom_data,
            )
        return touched_ips

    def bulk_upsert_jobs(self, items, commit_every: int = 250) -> int:
        """Upsert many jobs with FAR fewer transactions than calling
        upsert_job N times. Each upsert_job is its own BEGIN IMMEDIATE +
        fsync + lock cycle; 800+ of those into a multi-GB DB took ~1 hour
        and contended with any other writer. Here we batch *commit_every*
        jobs per transaction (one writer, no ip_history recompute), which
        is minutes. items: iterable of (job_id, report, ip_profiles,
        domain_results, source, case_type, parent_case). Returns count.
        """
        n = 0
        with self._write_lock, self._conn() as c:
            pending = 0
            c.execute("BEGIN IMMEDIATE")
            try:
                for (job_id, report, ip_profiles, domain_results,
                     source, case_type, parent_case) in items:
                    meta = report.get("meta", {}) or {}
                    s    = report.get("summary", {}) or {}
                    sev  = s.get("severity_counts", {}) or {}
                    day  = (meta.get("timestamp") or "")[:10] or None
                    ip_data  = [_row_for_ip(job_id, p) for p in ip_profiles]
                    dom_data = [_row_for_domain(job_id, d) for d in domain_results]
                    self._write_job_rows(
                        c, job_id, meta, s, sev, day, ip_data, dom_data,
                        source, case_type, parent_case,
                    )
                    n += 1
                    pending += 1
                    # Periodic commit bounds the WAL and lets the (rare)
                    # concurrent reader see progress, without paying a
                    # per-job fsync.
                    if pending >= commit_every:
                        c.execute("COMMIT")
                        c.execute("BEGIN IMMEDIATE")
                        pending = 0
                c.execute("COMMIT")
            except Exception:
                c.rollback()
                raise
        return n

    def delete_job(self, job_id: str) -> None:
        with self._write_lock, self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                # Capture IPs in this job before we wipe its ip_rows so
                # we can recompute their persistent history afterwards
                # (some will drop pcap_count by 1; orphans will be
                # purged by _recompute_ip_history).
                touched_ips = [
                    r[0] for r in c.execute(
                        "SELECT DISTINCT ip FROM ip_rows WHERE job_id = ?",
                        (job_id,),
                    ).fetchall()
                ]
                c.execute("DELETE FROM ip_rows     WHERE job_id = ?", (job_id,))
                c.execute("DELETE FROM domain_rows WHERE job_id = ?", (job_id,))
                c.execute("DELETE FROM jobs        WHERE job_id = ?", (job_id,))
                if touched_ips:
                    self._recompute_ip_history(c, touched_ips)
                c.commit()
            except Exception:
                c.rollback()
                raise

    # ───── ip_history maintenance ─────

    def _recompute_ip_history(self, c, ips: list) -> None:
        """Recompute ip_history rows for the supplied IPs.

        Bulk aggregate-and-upsert in one SQL pass over the
        (ip_rows ⋈ jobs case_type='pcap') join. Day-aggregate rows
        are excluded to avoid double-counting; each per-PCAP child
        contributes once. Caller is expected to hold the write lock
        and run inside an active transaction — this method does NOT
        commit, so it composes cleanly with upsert_job / delete_job
        which own the transaction boundary.

        After upsert it DELETEs any ip_history row in *ips* that has
        no remaining ip_rows referencing it (orphan cleanup for the
        delete_job path).
        """
        if not ips:
            return
        placeholders = ",".join("?" * len(ips))

        # Re-aggregate. INSERT OR REPLACE lets us keep one row per IP
        # without a pre-delete; the PRIMARY KEY conflict triggers
        # replacement. Sub-SELECTs for latest_class / countries / asns
        # / last_pcap_id keep the main GROUP BY simple.
        c.execute(
            f"""
            INSERT OR REPLACE INTO ip_history (
                ip, first_seen, last_seen, pcap_count, days_active,
                total_connections, total_alerts,
                total_bytes_sent, total_bytes_recv,
                max_risk_score, latest_class, countries, asns,
                last_pcap_id, updated_at
            )
            SELECT
                ir.ip,
                MIN(j.completed_at),
                MAX(j.completed_at),
                COUNT(DISTINCT ir.job_id),
                COUNT(DISTINCT substr(j.completed_at, 1, 10)),
                COALESCE(SUM(ir.connection_count), 0),
                COALESCE(SUM(ir.alert_count),      0),
                COALESCE(SUM(ir.bytes_sent),       0),
                COALESCE(SUM(ir.bytes_recv),       0),
                COALESCE(MAX(ir.risk_score),       0),
                (SELECT ir2.behaviour_class
                   FROM ip_rows ir2 JOIN jobs j2 ON j2.job_id = ir2.job_id
                  WHERE ir2.ip = ir.ip AND j2.case_type='pcap'
                  ORDER BY ir2.risk_score DESC, j2.completed_at DESC
                  LIMIT 1),
                -- countries / asns are a DISTINCT set over the same
                -- pcap rows the outer GROUP BY already scans, so fold
                -- them inline instead of paying two correlated
                -- sub-SELECTs per IP (each was a separate index walk).
                GROUP_CONCAT(DISTINCT NULLIF(ir.country, '')),
                GROUP_CONCAT(DISTINCT NULLIF(ir.asn, '')),
                (SELECT j3.job_id
                   FROM ip_rows ir3 JOIN jobs j3 ON j3.job_id = ir3.job_id
                  WHERE ir3.ip = ir.ip AND j3.case_type='pcap'
                  ORDER BY j3.completed_at DESC
                  LIMIT 1),
                datetime('now')
            FROM ip_rows ir
            JOIN jobs j ON j.job_id = ir.job_id
            WHERE j.case_type = 'pcap'
              AND ir.ip IN ({placeholders})
            GROUP BY ir.ip
            """,
            ips,
        )

        # Orphan cleanup — any of the supplied IPs that no longer
        # appear in any pcap-typed job get dropped from history.
        #
        # Correlated NOT EXISTS, NOT an uncorrelated `NOT IN (SELECT
        # DISTINCT ...)`. The latter forces SQLite to materialise every
        # distinct pcap IP (the full ip_rows⋈jobs join) on each call —
        # ~8s per PCAP once ip_rows passed a few million rows, and it
        # runs on every upsert. NOT EXISTS probes idx_ip_rows_ip once
        # per candidate IP instead: milliseconds regardless of table
        # size. Same result set.
        c.execute(
            f"""
            DELETE FROM ip_history
             WHERE ip IN ({placeholders})
               AND NOT EXISTS (
                   SELECT 1
                     FROM ip_rows ir JOIN jobs j ON j.job_id = ir.job_id
                    WHERE ir.ip = ip_history.ip
                      AND j.case_type = 'pcap'
               )
            """,
            ips,
        )

    def backfill_ip_history(self) -> int:
        """Bulk-rebuild the entire ip_history table from ip_rows.

        Idempotent. Use on first deployment of the Phase-1 feature, or
        after a manual ``DROP TABLE ip_history``. Returns the number
        of rows written.
        """
        with self._write_lock, self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                c.execute("DELETE FROM ip_history")
                # One set-based rebuild instead of per-IP recompute in
                # 500-IP chunks. The old loop re-ran the whole aggregate
                # (plus its per-IP correlated sub-SELECTs) once per chunk,
                # so a 1.5M-IP table cost thousands of passes; this is a
                # single GROUP BY over ip_rows joined to one window-ranked
                # CTE for the two "pick a representative row" fields.
                #
                #   g  — the additive per-IP aggregate. countries/asns are
                #        a DISTINCT set over the same rows, so they fold in
                #        directly (no sub-SELECT).
                #   t  — latest_class (the highest-risk row, ties broken by
                #        recency) and last_pcap_id (the most recent row).
                #        Two ROW_NUMBER()s collapsed with MAX(CASE …) so
                #        both come from one scan.
                c.execute(
                    """
                    INSERT OR REPLACE INTO ip_history (
                        ip, first_seen, last_seen, pcap_count, days_active,
                        total_connections, total_alerts,
                        total_bytes_sent, total_bytes_recv,
                        max_risk_score, latest_class, countries, asns,
                        last_pcap_id, updated_at
                    )
                    SELECT
                        g.ip, g.first_seen, g.last_seen, g.pcap_count,
                        g.days_active, g.total_connections, g.total_alerts,
                        g.total_bytes_sent, g.total_bytes_recv,
                        g.max_risk_score, t.latest_class, g.countries,
                        g.asns, t.last_pcap_id, datetime('now')
                    FROM (
                        SELECT
                            ir.ip                                      AS ip,
                            MIN(j.completed_at)                        AS first_seen,
                            MAX(j.completed_at)                        AS last_seen,
                            COUNT(DISTINCT ir.job_id)                  AS pcap_count,
                            COUNT(DISTINCT substr(j.completed_at,1,10)) AS days_active,
                            COALESCE(SUM(ir.connection_count), 0)      AS total_connections,
                            COALESCE(SUM(ir.alert_count),      0)      AS total_alerts,
                            COALESCE(SUM(ir.bytes_sent),       0)      AS total_bytes_sent,
                            COALESCE(SUM(ir.bytes_recv),       0)      AS total_bytes_recv,
                            COALESCE(MAX(ir.risk_score),       0)      AS max_risk_score,
                            GROUP_CONCAT(DISTINCT NULLIF(ir.country,'')) AS countries,
                            GROUP_CONCAT(DISTINCT NULLIF(ir.asn,''))     AS asns
                        FROM ip_rows ir
                        JOIN jobs j ON j.job_id = ir.job_id
                        WHERE j.case_type = 'pcap'
                        GROUP BY ir.ip
                    ) g
                    LEFT JOIN (
                        SELECT
                            ip,
                            MAX(CASE WHEN rk_class  = 1 THEN behaviour_class END) AS latest_class,
                            MAX(CASE WHEN rk_latest = 1 THEN job_id          END) AS last_pcap_id
                        FROM (
                            SELECT
                                ir.ip              AS ip,
                                ir.behaviour_class AS behaviour_class,
                                ir.job_id          AS job_id,
                                ROW_NUMBER() OVER (
                                    PARTITION BY ir.ip
                                    ORDER BY ir.risk_score DESC, j.completed_at DESC
                                ) AS rk_class,
                                ROW_NUMBER() OVER (
                                    PARTITION BY ir.ip
                                    ORDER BY j.completed_at DESC, ir.job_id DESC
                                ) AS rk_latest
                            FROM ip_rows ir
                            JOIN jobs j ON j.job_id = ir.job_id
                            WHERE j.case_type = 'pcap'
                        )
                        GROUP BY ip
                    ) t ON t.ip = g.ip
                    """
                )
                n = c.execute("SELECT COUNT(*) FROM ip_history").fetchone()[0]
                c.commit()
                log.info("ip_history backfill complete: %d IPs", n)
                return n
            except Exception:
                c.rollback()
                raise

    # ───── ip_day maintenance (day-scoped IP Profiles rollup) ─────

    # Sortable columns the IP Profiles page exposes → physical column.
    # Whitelisted so the sort param can never inject SQL.
    _IP_DAY_SORT_COLS = {
        "risk_score":       "risk_score",
        "connection_count": "connection_count",
        "alert_count":      "alert_count",
        "bytes_sent":       "bytes_sent",
        "bytes_recv":       "bytes_recv",
        "pcap_count":       "pcap_count",
        "ip":               "ip",
        "country":          "country",
        "behaviour_class":  "behaviour_class",
        "last_seen":        "last_seen",
    }

    @staticmethod
    def _ip_day_insert_sql(scope: str) -> str:
        """Set-based (day, ip, behaviour_class) rollup partitioned by
        parent_case (the day the IP Profiles page groups live PCAPs
        under). *scope* is the ip_rows⋈jobs WHERE fragment that bounds
        the rebuild — either the whole table or a single
        ``j.parent_case = ?`` day.

        One row per (IP, behaviour) per day — so an IP that acted as,
        say, both a Port Scanner and a Botnet C2 that day yields two
        rows, each with that behaviour's summed counters. Single
        GROUP-BY pass: behaviour_class is a grouping key (COALESCE'd to
        '' so it never NULLs the primary key); counters are summed; and
        the remaining descriptive columns (geo / direction / seen
        times) ride along from the group's highest-risk sighting via
        SQLite's "bare column" rule — with exactly ONE min()/max()
        aggregate (MAX(risk_score)) every bare column takes its value
        from that max-risk row. No window function or self-join, so a
        busy-day rebuild stays at a few seconds. (SUM()/COUNT() are not
        min/max, so they don't disturb the rule.)"""
        return f"""
            INSERT OR REPLACE INTO ip_day (
                day, ip, behaviour_class, risk_score, direction,
                country, country_code, city, asn, org,
                connection_count, bytes_sent, bytes_recv, alert_count,
                pcap_count, protocols, services, first_seen, last_seen
            )
            SELECT
                j.parent_case,
                ir.ip,
                COALESCE(ir.behaviour_class, ''),
                MAX(ir.risk_score),
                ir.direction, ir.country, ir.country_code, ir.city,
                ir.asn, ir.org,
                COALESCE(SUM(ir.connection_count), 0),
                COALESCE(SUM(ir.bytes_sent), 0),
                COALESCE(SUM(ir.bytes_recv), 0),
                COALESCE(SUM(ir.alert_count), 0),
                COUNT(DISTINCT ir.job_id),
                ir.protocols, ir.services, ir.first_seen, ir.last_seen
            FROM ip_rows ir JOIN jobs j ON j.job_id = ir.job_id
            WHERE j.case_type = 'pcap' AND {scope}
            GROUP BY j.parent_case, ir.ip, COALESCE(ir.behaviour_class, '')
        """

    @staticmethod
    def _ip_day_unique_insert_sql(scope: str) -> str:
        """Per-(day, IP) rollup — behaviours collapsed to the highest-risk
        one (bare-column MAX(risk_score) rule, same as ip_day). Feeds the
        Threat IPs page so its unique-IP set matches IP Profiles exactly.
        cloud/scanner/is_noise columns are left at their defaults here and
        filled by _stamp_unique_noise()."""
        return f"""
            INSERT OR REPLACE INTO ip_day_unique (
                day, ip, risk_score, behaviour_class, direction,
                country, country_code, city, asn, org,
                connection_count, bytes_sent, bytes_recv, alert_count,
                pcap_count, protocols, services, first_seen, last_seen
            )
            SELECT
                j.parent_case, ir.ip, MAX(ir.risk_score),
                ir.behaviour_class, ir.direction, ir.country,
                ir.country_code, ir.city, ir.asn, ir.org,
                COALESCE(SUM(ir.connection_count), 0),
                COALESCE(SUM(ir.bytes_sent), 0),
                COALESCE(SUM(ir.bytes_recv), 0),
                COALESCE(SUM(ir.alert_count), 0),
                COUNT(DISTINCT ir.job_id),
                ir.protocols, ir.services, ir.first_seen, ir.last_seen
            FROM ip_rows ir JOIN jobs j ON j.job_id = ir.job_id
            WHERE j.case_type = 'pcap' AND {scope}
            GROUP BY j.parent_case, ir.ip
        """

    # Cloud categories the 🛡 Hide Noise toggle drops (mirrors es_ops).
    # attack_hosting is intentionally NOT here — those stay visible.
    _NOISE_CATEGORIES = frozenset({
        "trusted_infra", "cloud", "cdn", "dns", "bot", "scanner",
        "threat_intel", "monitor", "tor", "public_sector",
    })

    def _stamp_unique_noise(self, c, days: list) -> None:
        """Fill cloud_provider/cloud_category/scanner_subnet/is_noise on
        ip_day_unique for the given *days*, reusing the canonical
        CloudIPFilter + es_writer._flag_scanner_subnets rules so the Hide
        Noise toggle behaves identically to the dashboard's tuned rule.
        is_noise = cloud category in the noise set OR a scanner-subnet
        member OR zero-signal (risk=0 AND 0 alerts). "No signal = noise"
        — no PCAP-count exemption, matching the dashboard's final rule
        (a probe with no risk and no alert is noise no matter how many
        PCAPs/days it reappears in)."""
        if not days:
            return
        try:
            from analyzer.cloud_ip_filter import CloudIPFilter
            from analyzer.es_writer import _flag_scanner_subnets
        except Exception as e:                                   # noqa: BLE001
            log.warning("noise-stamp deps unavailable (%s) — ip_day_unique "
                        "left unstamped (Hide Noise will under-filter)", e)
            return
        cloud = CloudIPFilter.get()
        for day in days:
            rows = c.execute(
                "SELECT ip, risk_score, alert_count, pcap_count "
                "FROM ip_day_unique WHERE day = ?", (day,),
            ).fetchall()
            if not rows:
                continue
            # Scanner-subnet membership over the whole day's IP set.
            s24, s16, s8 = _flag_scanner_subnets(
                [{"ip": r["ip"], "risk_score": r["risk_score"]} for r in rows]
            )
            scanners = s24 | s16 | s8
            updates = []
            for r in rows:
                ip = r["ip"]
                hit = cloud.lookup(ip) if ip else None
                cat = (hit or {}).get("category", "") if hit else ""
                prov = (hit or {}).get("provider", "") if hit else ""
                is_scanner = 1 if ip in scanners else 0
                # "No signal = noise" — risk 0 AND no alerts. No PCAP-count
                # exemption (matches the dashboard's tuned rule).
                zero_signal = (
                    int(r["risk_score"] or 0) == 0
                    and int(r["alert_count"] or 0) == 0
                )
                is_noise = 1 if (
                    cat in self._NOISE_CATEGORIES or is_scanner or zero_signal
                ) else 0
                updates.append((prov, cat, is_scanner, is_noise, day, ip))
            c.executemany(
                "UPDATE ip_day_unique SET cloud_provider=?, cloud_category=?, "
                "scanner_subnet=?, is_noise=? WHERE day=? AND ip=?",
                updates,
            )

    def backfill_ip_day(self) -> int:
        """Bulk-rebuild the entire ip_day table from ip_rows in one pass.
        Idempotent. Run after a batch (see main.py) so the day-scoped IP
        Profiles page serves any day with an indexed read instead of a
        ~3s GROUP-BY. Returns the row count written."""
        scope = "j.parent_case IS NOT NULL AND j.parent_case != ''"
        with self._write_lock, self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                c.execute("DELETE FROM ip_day")
                c.execute(self._ip_day_insert_sql(scope))
                # Sibling per-unique-IP rollup for the Threat IPs page.
                c.execute("DELETE FROM ip_day_unique")
                c.execute(self._ip_day_unique_insert_sql(scope))
                days = [r[0] for r in c.execute(
                    "SELECT DISTINCT day FROM ip_day_unique"
                ).fetchall()]
                self._stamp_unique_noise(c, days)
                n = c.execute("SELECT COUNT(*) FROM ip_day").fetchone()[0]
                u = c.execute("SELECT COUNT(*) FROM ip_day_unique").fetchone()[0]
                c.commit()
                log.info("ip_day backfill complete: %d (day,ip) rows, "
                         "%d unique-IP rows (%d days stamped)", n, u, len(days))
                return n
            except Exception:
                c.rollback()
                raise

    def rebuild_ip_day_for(self, day: str) -> int:
        """Rebuild ip_day for a single *day* (parent_case). Used to lazily
        materialise a day the bulk backfill hasn't covered yet. Scoped to
        one day's rows, so it costs a few seconds at most even on the
        busiest days."""
        scope = "j.parent_case = ?"
        with self._write_lock, self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                c.execute("DELETE FROM ip_day WHERE day = ?", (day,))
                # Single GROUP-BY pass → {scope} appears once → one bind.
                c.execute(self._ip_day_insert_sql(scope), (day,))
                c.execute("DELETE FROM ip_day_unique WHERE day = ?", (day,))
                c.execute(self._ip_day_unique_insert_sql(scope), (day,))
                self._stamp_unique_noise(c, [day])
                n = c.execute(
                    "SELECT COUNT(*) FROM ip_day WHERE day = ?", (day,)
                ).fetchone()[0]
                c.commit()
                return n
            except Exception:
                c.rollback()
                raise

    def ensure_ip_day(self, day: str) -> bool:
        """Build ip_day for *day* if it has no rows yet. Returns True when a
        build ran. Cheap existence probe; full freshness for already-built
        days is restored by backfill_ip_day() after each pipeline run."""
        with self._conn() as c:
            if c.execute(
                "SELECT 1 FROM ip_day WHERE day = ? LIMIT 1", (day,)
            ).fetchone():
                return False
        self.rebuild_ip_day_for(day)
        return True

    def ip_day_is_empty(self) -> bool:
        """True when the ip_day rollup has no rows at all — used on API
        startup to trigger a one-time full build on first deploy of the
        feature (or after a manual DROP)."""
        with self._conn() as c:
            return c.execute("SELECT 1 FROM ip_day LIMIT 1").fetchone() is None

    def ip_day_has(self, day: str) -> bool:
        """True when *day* already has ip_day rows. Cheap index probe used
        by the API to decide whether to serve immediately or kick off a
        background build — a single busy-day build is ~14s, far too slow
        to run inside a request, so the endpoint never builds inline."""
        with self._conn() as c:
            return c.execute(
                "SELECT 1 FROM ip_day WHERE day = ? LIMIT 1", (day,)
            ).fetchone() is not None

    def ip_day_count(self, day: str) -> int:
        """Total ip_day rollup rows for *day* — the SAME number the IP
        Profiles page shows as its unfiltered total (one row per
        IP+behaviour, deduped across PCAPs). Used by /aggregate so the
        Overview 'IPs profiled' card matches the IP Profiles tab instead
        of the raw per-PCAP row count."""
        with self._conn() as c:
            return int(c.execute(
                "SELECT COUNT(*) FROM ip_day WHERE day = ?", (day,)
            ).fetchone()[0])

    def ip_day_unique_is_empty(self) -> bool:
        """True when the ip_day_unique (Threat IPs) rollup has no rows at
        all. Checked separately from ip_day on API startup so a DB where
        ip_day was built by an earlier build (before ip_day_unique
        existed) still gets ip_day_unique populated."""
        with self._conn() as c:
            return c.execute(
                "SELECT 1 FROM ip_day_unique LIMIT 1"
            ).fetchone() is None

    def ip_day_unique_has(self, day: str) -> bool:
        """True when *day* has ip_day_unique rows. The Threat IPs endpoint
        probes THIS (not ip_day) so a day present in ip_day but missing
        from ip_day_unique still triggers a rebuild — rebuild_ip_day_for
        repopulates both, so the state self-heals."""
        with self._conn() as c:
            return c.execute(
                "SELECT 1 FROM ip_day_unique WHERE day = ? LIMIT 1", (day,)
            ).fetchone() is not None

    def query_ip_day(
        self, day: str, *, page: int = 0, page_size: int = 200,
        sort: str = "risk_score", direction: str = "desc",
        risk_min: int = 0, behaviour_class: Optional[str] = None,
        search: Optional[str] = None, signal_only: bool = False,
    ) -> dict:
        """One page of the day's IP rollup with server-side filter + sort.

        Returns ``{day, page, page_size, total, rows}``. ``total`` is the
        filtered match count so the UI can render the pager + "N of M".
        All ordering goes through the whitelisted column map, so the
        public sort param can't inject SQL.
        """
        col     = self._IP_DAY_SORT_COLS.get(sort, "risk_score")
        dir_sql = "ASC" if str(direction).lower() == "asc" else "DESC"
        page      = max(0, int(page))
        page_size = max(1, min(1000, int(page_size)))

        where = ["day = ?"]
        params: list = [day]
        if risk_min and int(risk_min) > 0:
            where.append("risk_score >= ?")
            params.append(int(risk_min))
        if behaviour_class:
            where.append("LOWER(behaviour_class) LIKE ?")
            params.append(f"%{behaviour_class.lower()}%")
        if search:
            s = str(search).strip()
            where.append("(ip LIKE ? OR LOWER(behaviour_class) LIKE ?)")
            params.append(f"%{s}%")
            params.append(f"%{s.lower()}%")
        if signal_only:
            where.append("(risk_score > 0 OR alert_count > 0)")
        wsql = " AND ".join(where)

        # Stable secondary key on ip so paging is deterministic when the
        # primary sort column ties (common for risk_score / counts).
        order = f"{col} {dir_sql}" if col == "ip" else f"{col} {dir_sql}, ip ASC"

        with self._conn() as c:
            total = c.execute(
                f"SELECT COUNT(*) FROM ip_day WHERE {wsql}", params
            ).fetchone()[0]
            rows = c.execute(
                f"SELECT * FROM ip_day WHERE {wsql} "
                f"ORDER BY {order} LIMIT ? OFFSET ?",
                (*params, page_size, page * page_size),
            ).fetchall()
        return {
            "day": day, "page": page, "page_size": page_size,
            "total": total, "rows": [dict(r) for r in rows],
        }

    def query_threat_ips(
        self, day: str, *, page: int = 0, page_size: int = 200,
        sort: str = "risk_score", direction: str = "desc",
        risk_min: int = 0, hide_noise: bool = True,
        hide_country: Optional[str] = None, search: Optional[str] = None,
        new_only_days: int = 0,
    ) -> dict:
        """One page of the day's UNIQUE IPs (ip_day_unique) for the Threat
        IPs page. Same source as IP Profiles, so the unique-IP sets match.

        Filters are all server-side WHERE clauses (correct totals + deep
        paging): risk_min, hide_noise (is_noise=0), hide_country (drop a
        country, e.g. India), search across ip/behaviour/country, and
        new_only_days>0 — the "🆕 vs last N days" filter that drops any IP
        which also appeared on the N most-recent PROCESSING days before
        *day*, surfacing only newly-seen IPs.
        """
        col     = self._IP_DAY_SORT_COLS.get(sort, "risk_score")
        dir_sql = "ASC" if str(direction).lower() == "asc" else "DESC"
        page      = max(0, int(page))
        page_size = max(1, min(1000, int(page_size)))

        where = ["day = ?"]
        params: list = [day]
        if risk_min and int(risk_min) > 0:
            where.append("risk_score >= ?")
            params.append(int(risk_min))
        if hide_noise:
            where.append("is_noise = 0")
        if hide_country:
            where.append("LOWER(IFNULL(country,'')) != ?")
            params.append(str(hide_country).strip().lower())
        if search:
            s = str(search).strip()
            where.append("(ip LIKE ? OR LOWER(IFNULL(behaviour_class,'')) "
                         "LIKE ? OR LOWER(IFNULL(country,'')) LIKE ?)")
            params += [f"%{s}%", f"%{s.lower()}%", f"%{s.lower()}%"]
        order = f"{col} {dir_sql}" if col == "ip" else f"{col} {dir_sql}, ip ASC"

        with self._conn() as c:
            # "New only" — exclude IPs that also appeared on any of the N
            # most-recent processing days before this one. idx_ipu_ip makes
            # the NOT EXISTS an index seek per surviving candidate row.
            if new_only_days and int(new_only_days) > 0:
                past = [r[0] for r in c.execute(
                    "SELECT DISTINCT day FROM ip_day_unique WHERE day < ? "
                    "ORDER BY day DESC LIMIT ?", (day, int(new_only_days)),
                ).fetchall()]
                if past:
                    ph = ",".join("?" * len(past))
                    where.append(
                        f"NOT EXISTS (SELECT 1 FROM ip_day_unique p "
                        f"WHERE p.ip = ip_day_unique.ip AND p.day IN ({ph}))"
                    )
                    params.extend(past)
            wsql = " AND ".join(where)
            total = c.execute(
                f"SELECT COUNT(*) FROM ip_day_unique WHERE {wsql}", params
            ).fetchone()[0]
            rows = c.execute(
                f"SELECT * FROM ip_day_unique WHERE {wsql} "
                f"ORDER BY {order} LIMIT ? OFFSET ?",
                (*params, page_size, page * page_size),
            ).fetchall()
        return {
            "day": day, "page": page, "page_size": page_size,
            "total": total, "rows": [dict(r) for r in rows],
        }

    def get_ip_history(self, ip: str) -> Optional[dict]:
        """Return the persistent profile for *ip*, or None if unseen."""
        with self._conn() as c:
            row = c.execute(
                "SELECT * FROM ip_history WHERE ip = ?", (ip,)
            ).fetchone()
        return _ip_history_row_to_dict(row) if row else None

    def get_ip_history_bulk(self, ips: list) -> dict:
        """Bulk lookup: ``{ip: history_dict}`` for IPs present in the
        history table. Missing IPs are simply absent from the result.

        Used by the API to enrich a per-PCAP IP-profile list in one
        round-trip instead of N. Chunks the IN clause to stay under
        SQLite's parameter cap.
        """
        if not ips:
            return {}
        out: dict = {}
        ips = list({i for i in ips if i})  # de-dup, drop empty
        with self._conn() as c:
            for i in range(0, len(ips), 500):
                chunk = ips[i:i + 500]
                placeholders = ",".join("?" * len(chunk))
                for r in c.execute(
                    f"SELECT * FROM ip_history WHERE ip IN ({placeholders})",
                    chunk,
                ).fetchall():
                    out[r["ip"]] = _ip_history_row_to_dict(r)
        return out

    def iter_repeat_offenders(
        self,
        min_pcaps: int = 6,
        limit: int = 200,
    ) -> list[dict]:
        """Top persistent attackers: IPs seen across ≥ *min_pcaps*
        distinct PCAPs, ordered by pcap_count desc then max_risk_score
        desc. Default threshold of 6 matches the Phase-1 design note —
        an IP that hit you in 6+ different captures is a real
        repeat offender."""
        with self._conn() as c:
            rows = c.execute(
                """SELECT * FROM ip_history
                    WHERE pcap_count >= ?
                    ORDER BY pcap_count DESC, max_risk_score DESC
                    LIMIT ?""",
                (int(min_pcaps), int(limit)),
            ).fetchall()
        return [_ip_history_row_to_dict(r) for r in rows]

    # ───── Reads ─────

    def has_job(self, job_id: str) -> bool:
        with self._conn() as c:
            row = c.execute(
                "SELECT 1 FROM jobs WHERE job_id = ? LIMIT 1", (job_id,)
            ).fetchone()
            return row is not None

    def known_job_ids(self) -> set[str]:
        with self._conn() as c:
            return {r["job_id"] for r in c.execute("SELECT job_id FROM jobs")}

    def list_jobs(self) -> list[dict]:
        """Return one dict per indexed job, newest first, with the same
        ``summary`` shape the dashboard expects from ``report.json``."""
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM jobs ORDER BY completed_at DESC, job_id DESC"
            ).fetchall()
        return [_job_row_to_dict(r) for r in rows]

    def list_top_level_cases(self) -> list[dict]:
        """Cases the dashboard should show in the case-folder view:
        manual single-PCAP cases, day aggregates, and legacy reports —
        anything where ``parent_case`` is NULL. The per-PCAP children
        that fed a day aggregate are intentionally hidden here; reach
        them via :meth:`list_children`.
        """
        with self._conn() as c:
            rows = c.execute(
                """SELECT * FROM jobs
                   WHERE parent_case IS NULL OR parent_case = ''
                   ORDER BY completed_at DESC, job_id DESC"""
            ).fetchall()
        return [_job_row_to_dict(r) for r in rows]

    def list_children(self, parent_case: str) -> list[dict]:
        """Per-PCAP rows that roll up into *parent_case* (a day aggregate)."""
        with self._conn() as c:
            rows = c.execute(
                """SELECT * FROM jobs
                   WHERE parent_case = ?
                   ORDER BY completed_at ASC, job_id ASC""",
                (parent_case,),
            ).fetchall()
        return [_job_row_to_dict(r) for r in rows]

    def aggregate_summary(self) -> dict:
        """Single-query aggregate matching the legacy ``/api/summary``
        contract. The dashboard collapses MALICIOUS into SUSPICIOUS so we
        present that view here too — total ``malicious_domains`` is
        always reported as 0 and the malicious count is folded into
        ``suspicious_domains``."""
        with self._conn() as c:
            row = c.execute(
                """SELECT
                    COUNT(*)                              AS jobs_processed,
                    COALESCE(SUM(total_ips), 0)           AS total_ips,
                    COALESCE(SUM(total_domains), 0)       AS total_domains,
                    COALESCE(SUM(malicious_domains), 0)   AS raw_mal,
                    COALESCE(SUM(suspicious_domains), 0)  AS raw_susp,
                    COALESCE(SUM(suricata_alerts), 0)     AS suricata_alerts,
                    COALESCE(SUM(base64_blobs), 0)        AS base64_blobs,
                    COALESCE(SUM(urls_extracted), 0)      AS urls_extracted
                FROM jobs"""
            ).fetchone()
            behaviour = c.execute(
                """SELECT behaviour_class, COUNT(*) AS n
                   FROM ip_rows
                   WHERE behaviour_class IS NOT NULL AND behaviour_class != ''
                   GROUP BY behaviour_class"""
            ).fetchall()
            top_ips = c.execute(
                """SELECT ip, risk_score, behaviour_class, country, job_id
                   FROM ip_rows
                   WHERE risk_score >= 90
                   ORDER BY risk_score DESC LIMIT 100"""
            ).fetchall()
        return {
            "jobs_processed":     row["jobs_processed"],
            "total_ips":          row["total_ips"],
            "total_domains":      row["total_domains"],
            "malicious_domains":  0,
            "suspicious_domains": row["raw_mal"] + row["raw_susp"],
            "suricata_alerts":    row["suricata_alerts"],
            "base64_blobs":       row["base64_blobs"],
            "urls_extracted":     row["urls_extracted"],
            "behaviour_breakdown": {r["behaviour_class"]: r["n"] for r in behaviour},
            "top_threat_ips": [
                {
                    "ip":         r["ip"],
                    "risk_score": r["risk_score"],
                    "behaviour":  r["behaviour_class"],
                    "country":    r["country"] or "",
                    "job_id":     r["job_id"],
                }
                for r in top_ips
            ],
        }

    def days_with_jobs(self) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                """SELECT day, COUNT(*) AS n FROM jobs
                   WHERE day IS NOT NULL AND day != ''
                   GROUP BY day ORDER BY day DESC"""
            ).fetchall()
        return [{"date": r["day"], "jobs": r["n"]} for r in rows]

    def jobs_for_day(self, day: str) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM jobs WHERE day = ? ORDER BY completed_at",
                (day,),
            ).fetchall()
        return [_job_row_to_dict(r) for r in rows]

    def daily_aggregate(self, day: str) -> dict:
        """Aggregate stats for every job whose timestamp falls on *day*.
        Mirrors the legacy ``/api/reports/daily`` payload but answered
        from SQL in O(rows-touched)."""
        with self._conn() as c:
            tot = c.execute(
                """SELECT
                    COUNT(*)                              AS job_count,
                    COALESCE(SUM(suricata_events), 0)     AS suricata_events,
                    COALESCE(SUM(suricata_alerts), 0)     AS suricata_alerts,
                    COALESCE(SUM(total_ips), 0)           AS total_ips_profiled,
                    COALESCE(SUM(high_risk_ips), 0)       AS high_risk_ips,
                    COALESCE(SUM(suspicious_ips), 0)      AS suspicious_ips,
                    COALESCE(SUM(total_domains), 0)       AS total_domains,
                    COALESCE(SUM(malicious_domains), 0)   AS raw_mal,
                    COALESCE(SUM(suspicious_domains), 0)  AS raw_susp,
                    COALESCE(SUM(urls_extracted), 0)      AS urls_extracted,
                    COALESCE(SUM(base64_blobs), 0)        AS base64_blobs
                FROM jobs WHERE day = ?""",
                (day,),
            ).fetchone()
            jobs_included = [
                r["job_id"]
                for r in c.execute(
                    "SELECT job_id FROM jobs WHERE day = ? ORDER BY completed_at",
                    (day,),
                )
            ]
            behaviour = c.execute(
                """SELECT ip_rows.behaviour_class AS bc, COUNT(*) AS n
                   FROM ip_rows JOIN jobs ON jobs.job_id = ip_rows.job_id
                   WHERE jobs.day = ?
                     AND ip_rows.behaviour_class IS NOT NULL
                     AND ip_rows.behaviour_class != ''
                   GROUP BY ip_rows.behaviour_class""",
                (day,),
            ).fetchall()
            top_ips = c.execute(
                """SELECT ip_rows.*, jobs.day
                   FROM ip_rows JOIN jobs ON jobs.job_id = ip_rows.job_id
                   WHERE jobs.day = ? AND ip_rows.risk_score >= 65
                   ORDER BY ip_rows.risk_score DESC LIMIT 200""",
                (day,),
            ).fetchall()
            top_doms = c.execute(
                """SELECT domain_rows.*, jobs.day
                   FROM domain_rows JOIN jobs ON jobs.job_id = domain_rows.job_id
                   WHERE jobs.day = ?
                     AND domain_rows.label IN ('MALICIOUS', 'SUSPICIOUS')
                   ORDER BY domain_rows.risk_score DESC LIMIT 200""",
                (day,),
            ).fetchall()
        return {
            "job_count":     tot["job_count"],
            "jobs_included": jobs_included,
            "totals": {
                "suricata_events":    tot["suricata_events"],
                "suricata_alerts":    tot["suricata_alerts"],
                "total_ips_profiled": tot["total_ips_profiled"],
                "high_risk_ips":      tot["high_risk_ips"],
                "suspicious_ips":     tot["suspicious_ips"],
                "total_domains":      tot["total_domains"],
                "malicious_domains":  0,
                "suspicious_domains": tot["raw_mal"] + tot["raw_susp"],
                "urls_extracted":     tot["urls_extracted"],
                "base64_blobs":       tot["base64_blobs"],
            },
            "behaviour_breakdown": {r["bc"]: r["n"] for r in behaviour},
            "top_ips":     [_ip_row_to_dict(r) for r in top_ips],
            "top_domains": [_domain_row_to_dict(r, collapse=True)
                            for r in top_doms],
        }

    def iter_ips(
        self,
        *,
        day: Optional[str] = None,
        min_risk: int = 0,
        behaviour: Optional[str] = None,
    ) -> Iterator[dict]:
        """Yield IP rows matching the filters, ordered by risk_score desc.
        Cursor-based — safe to feed straight into a streaming CSV response."""
        sql = (
            "SELECT ip_rows.*, jobs.day "
            "FROM ip_rows JOIN jobs ON jobs.job_id = ip_rows.job_id "
            "WHERE 1=1"
        )
        params: list = []
        if day:
            sql += " AND jobs.day = ?"
            params.append(day)
        if min_risk:
            sql += " AND ip_rows.risk_score >= ?"
            params.append(int(min_risk))
        if behaviour:
            sql += " AND LOWER(ip_rows.behaviour_class) LIKE ?"
            params.append(f"%{behaviour.lower()}%")
        sql += " ORDER BY ip_rows.risk_score DESC"
        with self._conn() as c:
            for r in c.execute(sql, params):
                yield _ip_row_to_dict(r)

    def iter_domains(
        self,
        *,
        day: Optional[str] = None,
        min_risk: int = 0,
        label: Optional[str] = None,
    ) -> Iterator[dict]:
        """Yield domain rows matching the filters, ordered by risk_score desc.

        ``label`` is matched against the **post-collapse** view: requesting
        ``SUSPICIOUS`` matches both raw MALICIOUS and SUSPICIOUS rows, and
        the yielded label is rewritten to SUSPICIOUS so the dashboard sees
        a consistent two-class world.
        """
        sql = (
            "SELECT domain_rows.*, jobs.day "
            "FROM domain_rows JOIN jobs ON jobs.job_id = domain_rows.job_id "
            "WHERE 1=1"
        )
        params: list = []
        if day:
            sql += " AND jobs.day = ?"
            params.append(day)
        if min_risk:
            sql += " AND domain_rows.risk_score >= ?"
            params.append(int(min_risk))
        if label:
            up = label.upper()
            if up == "SUSPICIOUS":
                sql += " AND domain_rows.label IN ('SUSPICIOUS', 'MALICIOUS')"
            elif up == "MALICIOUS":
                # Post-collapse the dashboard never sends this; keep the
                # legacy contract — empty result.
                sql += " AND 1=0"
            else:
                sql += " AND domain_rows.label = ?"
                params.append(up)
        sql += " ORDER BY domain_rows.risk_score DESC"
        with self._conn() as c:
            for r in c.execute(sql, params):
                yield _domain_row_to_dict(r, collapse=True)


# ───── Row builders ─────

def _safe_int(v) -> int:
    try:
        return int(v) if v is not None else 0
    except (TypeError, ValueError):
        return 0


def _row_for_ip(job_id: str, p: dict) -> tuple:
    sigs = " | ".join(sorted({
        s.get("signature", "UNKNOWN")
        for s in p.get("suricata_alerts", []) or []
        if isinstance(s, dict)
    }))
    return (
        job_id,
        p.get("ip", "") or "",
        _safe_int(p.get("risk_score")),
        p.get("behaviour_class") or "",
        p.get("direction") or "",
        p.get("country") or "",
        p.get("country_code") or "",
        p.get("city") or "",
        p.get("asn") or "",
        p.get("org") or "",
        _safe_int(p.get("connection_count")),
        _safe_int(p.get("bytes_sent")),
        _safe_int(p.get("bytes_recv")),
        _safe_int(p.get("alert_count")),
        " | ".join(p.get("protocols", []) or []),
        " | ".join(p.get("services", []) or []),
        " ".join(str(x) for x in (p.get("ports_targeted", []) or [])),
        p.get("first_seen") or "",
        p.get("last_seen") or "",
        sigs,
    )


def _row_for_domain(job_id: str, d: dict) -> tuple:
    return (
        job_id,
        d.get("domain", "") or "",
        d.get("label") or "",
        _safe_int(d.get("risk_score")),
        float(d.get("confidence") or 0.0),
        " | ".join(d.get("flags", []) or []),
    )


def _job_row_to_dict(r: sqlite3.Row) -> dict:
    """Shape matches what the legacy `/api/jobs` endpoint emitted:
    a top-level dict with ``summary`` nested under it.

    ``source`` is one of ``manual`` / ``live`` / ``legacy`` and indicates
    which bucket the case folder lives under (output/manual/<id>,
    output/live/<id>, or output/<id> for pre-bucketing reports).
    """
    sev = {
        "1": r["severity_1"],
        "2": r["severity_2"],
        "3": r["severity_3"],
    }
    # Tolerate the case where the row was selected before the migration
    # added the source column — sqlite3.Row raises IndexError on missing
    # keys.
    try:
        source = r["source"] or "legacy"
    except (IndexError, KeyError):
        source = "legacy"
    try:
        case_type = r["case_type"] or "pcap"
    except (IndexError, KeyError):
        case_type = "pcap"
    try:
        parent_case = r["parent_case"] or None
    except (IndexError, KeyError):
        parent_case = None
    try:
        pcap_count = r["pcap_count"] or 0
    except (IndexError, KeyError):
        pcap_count = 0
    return {
        "job_id":       r["job_id"],
        "pcap":         r["pcap_path"] or "",
        "completed_at": r["completed_at"] or "",
        "day":          r["day"] or "",
        "source":       source,
        "case_type":    case_type,
        "parent_case":  parent_case,
        "pcap_count":   pcap_count,
        "summary": {
            "suricata_events":    r["suricata_events"],
            "suricata_alerts":    r["suricata_alerts"],
            "severity_counts":    sev,
            "total_ips_profiled": r["total_ips"],
            "high_risk_ips":      r["high_risk_ips"],
            "suspicious_ips":     r["suspicious_ips"],
            "total_domains":      r["total_domains"],
            # Two-class collapse mirrors _apply_two_class_view in api.py:
            # malicious + suspicious are reported under suspicious_domains
            # at the API boundary.
            "malicious_domains":  0,
            "suspicious_domains": r["malicious_domains"] + r["suspicious_domains"],
            "urls_extracted":     r["urls_extracted"],
            "base64_blobs":       r["base64_blobs"],
            "url_encoded_hits":   r["url_encoded_hits"],
            "pcap_count":         pcap_count,
        },
    }


def _ip_row_to_dict(r: sqlite3.Row) -> dict:
    return {
        "job_id":           r["job_id"],
        "ip":               r["ip"],
        "risk_score":       r["risk_score"],
        "behaviour_class":  r["behaviour_class"] or "",
        "direction":        r["direction"] or "",
        "country":          r["country"] or "",
        "country_code":     r["country_code"] or "",
        "city":             r["city"] or "",
        "asn":              r["asn"] or "",
        "org":              r["org"] or "",
        "connection_count": r["connection_count"],
        "bytes_sent":       r["bytes_sent"],
        "bytes_recv":       r["bytes_recv"],
        "alert_count":      r["alert_count"],
        "protocols":        _split_pipe(r["protocols"]),
        "services":         _split_pipe(r["services"]),
        "ports_targeted":   _split_ports(r["ports_targeted"]),
        "first_seen":       r["first_seen"] or "",
        "last_seen":        r["last_seen"] or "",
        # Already the joined string — kept for the CSV export contract,
        # which the legacy endpoint emitted as a pipe-joined column.
        "suricata_alerts":  r["suricata_signatures"] or "",
    }


def _ip_history_row_to_dict(r: sqlite3.Row) -> dict:
    """Shape the ip_history row into the JSON contract the dashboard
    expects: lists for ``countries`` / ``asns`` instead of pipe-joined
    strings, and the original numeric counters as-is."""
    return {
        "ip":                r["ip"],
        "first_seen":        r["first_seen"] or "",
        "last_seen":         r["last_seen"] or "",
        "pcap_count":        r["pcap_count"],
        "days_active":       r["days_active"],
        "total_connections": r["total_connections"],
        "total_alerts":      r["total_alerts"],
        "total_bytes_sent":  r["total_bytes_sent"],
        "total_bytes_recv":  r["total_bytes_recv"],
        "max_risk_score":    r["max_risk_score"],
        "latest_class":      r["latest_class"] or "",
        "countries":         [s for s in (r["countries"] or "").split(",") if s],
        "asns":              [s for s in (r["asns"] or "").split(",") if s],
        "last_pcap_id":      r["last_pcap_id"] or "",
    }


def _domain_row_to_dict(r: sqlite3.Row, *, collapse: bool) -> dict:
    label = r["label"] or ""
    if collapse and label == "MALICIOUS":
        label = "SUSPICIOUS"
    return {
        "job_id":     r["job_id"],
        "domain":     r["domain"],
        "label":      label,
        "risk_score": r["risk_score"],
        "confidence": r["confidence"],
        "flags":      _split_pipe(r["flags"]),
    }


def _split_pipe(s: Optional[str]) -> list[str]:
    if not s:
        return []
    return [p.strip() for p in s.split("|") if p.strip()]


def _split_ports(s: Optional[str]) -> list[int]:
    if not s:
        return []
    out: list[int] = []
    for tok in s.split():
        try:
            out.append(int(tok))
        except ValueError:
            continue
    return out
