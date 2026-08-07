"""
api.py  —  HoneyPipe REST API + dashboard host
──────────────────────────────────────────────
Serves pipeline output and the HTML dashboard.

Run:
    pip install flask flask-cors
    python api.py

Open http://127.0.0.1:5000/ in a browser.

Endpoints:
    GET  /                                 dashboard (HTML UI)
    GET  /api/jobs                         list all completed jobs
    GET  /api/jobs/<job_id>                full report for one job
         ?fields=summary,ip_profiles       (optional projection)
    GET  /api/jobs/<job_id>/ips            ip_profiles only
    GET  /api/jobs/<job_id>/domains        domain_intel only
    GET  /api/summary                      aggregate stats across all jobs
    GET  /api/ml/predict?domain=X          classify one domain
    GET  /api/ml/report                    training metrics (if available)
    GET  /api/live                         SSE stream — new job events
    GET  /api/health                       health check

    # Downloads & exports
    GET  /api/jobs/<job_id>/download       full job folder as zip
    GET  /api/jobs/<job_id>/file/<name>    single artifact (report.json, .txt,
                                           ip_profiles.csv, domain_intel.csv)
    GET  /api/export/ips.csv               IPs across all jobs (filter params)
         ?min_risk=&class=&date=YYYY-MM-DD
    GET  /api/export/domains.csv           domains across all jobs
         ?label=&min_risk=&date=
    GET  /api/reports/days                 list of YYYY-MM-DD that have jobs
    GET  /api/reports/daily                JSON aggregate for a day
         ?date=YYYY-MM-DD                  (defaults to today)
    GET  /api/reports/daily.zip            ZIP of every job folder from a day
         ?date=YYYY-MM-DD
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import re
import shutil
import tempfile
import threading
import time
import zipfile
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from flask import (
    Flask, Response, abort, jsonify, render_template, request, send_file,
)
from flask_cors import CORS
from werkzeug.exceptions import HTTPException


class InsufficientStorage(HTTPException):
    """Werkzeug doesn't ship a default exception class for 507 the way it
    does for 400/404/500, so flask's ``abort(507)`` and
    ``@errorhandler(507)`` both fail with "not a recognized HTTP error
    code". Defining the subclass once here lets us raise / handle it
    naturally throughout the app."""
    code = 507
    description = "Insufficient storage"

from analyzer.case_aggregator import (
    is_aggregate_stale,
    list_live_day_dirs,
    write_day_aggregate,
)
from analyzer.cloud_ip_filter import CloudIPFilter
from analyzer.domain_classifier import DomainClassifier
from analyzer.index_db import IndexDB
# Phase C — operational ES query layer. Imports are guarded inside
# the module so this stays free when elasticsearch-py isn't installed.
from analyzer.es_ops import (
    get_client as _ops_get_client,
    parse_date_range as _ops_parse_date_range,
    ESUnavailable as _ops_ESUnavailable,
)
from config import load_config

app = Flask(__name__, template_folder="templates")
# Reload dashboard.html from disk whenever it changes. Flask's default
# (without DEBUG=True) caches the compiled Jinja template in memory for
# the process lifetime — which means a fresh dashboard.html on disk is
# invisible to the running server until restart. We don't want that
# footgun: any operator editing the template should see their change
# on the next browser refresh, no service-restart required.
app.config["TEMPLATES_AUTO_RELOAD"] = True
# Per-request upload cap. The legacy default was 50 GB, which lets a
# single misbehaving client fill the disk in one request. 5 GB covers
# any realistic individual PCAP; operators with genuine larger files
# can raise it via HONEYPIPE_MAX_UPLOAD_GB without code changes. Disk
# space is *also* checked at upload time below so a legitimate large
# upload can't run the partition out of space.
try:
    _MAX_UPLOAD_GB = max(0.1, float(os.environ.get("HONEYPIPE_MAX_UPLOAD_GB", "5")))
except ValueError:
    _MAX_UPLOAD_GB = 5.0
app.config["MAX_CONTENT_LENGTH"] = int(_MAX_UPLOAD_GB * 1024 * 1024 * 1024)
# Headroom multiplier on top of the declared content length when
# pre-checking free disk space. 1.5× covers temp-file copies and
# leaves a small operating buffer.
_DISK_HEADROOM_FACTOR = 1.5
CORS(app)  # allow the dashboard to be opened from file:// or other origins

# ── Logging ──────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] %(name)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("HoneyPipeAPI")

# ── Config ───────────────────────────────────────────────────────
OUTPUT_DIR: Path = Path(os.environ.get("HONEYPIPE_OUTPUT", "./output"))
# /api/upload drops files here. main.py runs a watchdog observer on
# UPLOAD_DIR with source="manual", so analysis lands under
# output/manual/<case>/. The live watch directory (PCAP_data/, observed
# with source="live") is intentionally separate so the case's bucket
# falls out of the file's physical location.
UPLOAD_DIR: Path = Path(os.environ.get("HONEYPIPE_UPLOAD", "./PCAP_uploads"))
# Known output buckets — anything else under OUTPUT_DIR/ that isn't one
# of these is treated as the legacy single-folder layout.
_OUTPUT_BUCKETS: tuple[str, ...] = ("manual", "live")
# Marker file recording every PCAP submitted via /api/upload. Used to
# tag jobs in the dashboard's "Case Folders" view as Uploaded vs
# Watched. Lives next to the watch dir so it survives restarts.
UPLOAD_REGISTRY: Path = UPLOAD_DIR / ".uploads.json"
ALLOWED_PCAP_EXTS = {".pcap", ".pcapng", ".cap"}
ML_REPORT_CANDIDATES = [
    Path("DNS_MODEL_TRANING/models/ml_report.json"),
    Path("DNS_MODEL_TRAINING/models/ml_report.json"),
    Path("models/ml_report.json"),
]
POLL_INTERVAL = 3  # seconds between SSE polls


def _read_upload_registry() -> dict:
    """Return ``{pcap_basename: {uploaded_at, original_name, job_id?}}``.

    ``job_id`` is set the first time a case folder for that upload is
    observed in :func:`list_jobs`. Once bound, the entry only ever
    matches that exact case folder — so if the same filename is dropped
    manually later, it gets the *Watched* tag (which is what we want).
    """
    if not UPLOAD_REGISTRY.exists():
        return {}
    try:
        return json.loads(UPLOAD_REGISTRY.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _write_upload_registry(reg: dict) -> None:
    try:
        UPLOAD_REGISTRY.parent.mkdir(parents=True, exist_ok=True)
        UPLOAD_REGISTRY.write_text(
            json.dumps(reg, indent=2), encoding="utf-8"
        )
    except OSError as e:
        log.warning("Could not update upload registry: %s", e)


def _record_upload(saved_name: str, original_name: str) -> None:
    reg = _read_upload_registry()
    reg[saved_name] = {
        "uploaded_at":   datetime.now(timezone.utc).isoformat(),
        "original_name": original_name,
        "job_id":        None,   # bound on first /api/jobs hit after analysis
    }
    _write_upload_registry(reg)


# main.py names case folders <pcap_stem>_<YYYYMMDD_HHMMSS> — pull the
# timestamp out so we can compare it against the upload registration.
_JOB_TS_RE = re.compile(r"_(\d{8}_\d{6})$")


def _parse_job_timestamp(job_id: str) -> datetime | None:
    m = _JOB_TS_RE.search(job_id or "")
    if not m:
        return None
    try:
        # main.py uses local-naive timestamps via datetime.now().strftime(),
        # so attach the local tz here for a fair comparison with uploaded_at.
        return datetime.strptime(m.group(1), "%Y%m%d_%H%M%S").astimezone()
    except ValueError:
        return None


def _parse_iso_dt(s: str) -> datetime | None:
    if not s:
        return None
    try:
        # Python's fromisoformat handles the "+00:00" / no-tz forms we emit.
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


# How long after uploaded_at can a fresh case folder still claim this
# upload? The pipeline normally creates the case within seconds; 1 hour
# is generous enough for slow boxes / very large PCAPs while ruling out
# stale entries from previous days/weeks.
_UPLOAD_BIND_WINDOW = timedelta(hours=1)


def _snapshot_watch_dir() -> set[str]:
    """Filenames already in UPLOAD_DIR at server startup.

    Anything in this set is *always* tagged ``watched`` in /api/jobs,
    regardless of what the upload registry says — files that were
    uploaded in a previous session and persisted into PCAP_data have
    become part of the steady-state watch set after the pipeline
    restart, so they should appear as Watched.
    """
    if not UPLOAD_DIR.exists():
        return set()
    snapshot: set[str] = set()
    for p in UPLOAD_DIR.iterdir():
        if not p.is_file():
            continue
        if p.name.startswith("."):  # skip the .uploads.json registry itself
            continue
        snapshot.add(p.name)
    return snapshot


# Resolved once at import time. New uploads land *after* this snapshot is
# taken so they're not in it — the registry's bind logic still tags them
# correctly.
_STARTUP_WATCH_FILES: set[str] = _snapshot_watch_dir()

# Lazy-loaded singletons
_CLASSIFIER: DomainClassifier | None = None
_INDEX: IndexDB | None = None
_INDEX_LOCK = threading.Lock()
_BACKFILL_STARTED = False


def _classifier() -> DomainClassifier:
    """Return a cached DomainClassifier (loads the pickle once)."""
    global _CLASSIFIER
    if _CLASSIFIER is None:
        cfg = load_config("config.yaml")
        _CLASSIFIER = DomainClassifier(cfg, log)
    return _CLASSIFIER


def _index() -> IndexDB:
    """Return the cached IndexDB instance, building it on first access.

    First access also kicks off the background backfill so reports
    written before the index existed get picked up automatically.
    """
    global _INDEX, _BACKFILL_STARTED
    with _INDEX_LOCK:
        if _INDEX is None:
            _INDEX = IndexDB.for_output(OUTPUT_DIR)
        if not _BACKFILL_STARTED:
            _BACKFILL_STARTED = True
            # When launched by run_all.py alongside the pipeline batch, the
            # batch OWNS the index build (bulk-index + ip_history + ip_day).
            # Running this startup backfill concurrently would grab the
            # index.sqlite write lock and make the batch's writes fail
            # ("database is locked"). The env var lets run_all start the API
            # first (so the dashboard opens immediately) without colliding.
            if os.environ.get("HONEYPIPE_SKIP_STARTUP_BACKFILL") == "1":
                log.info("Startup index backfill skipped "
                         "(HONEYPIPE_SKIP_STARTUP_BACKFILL=1) — pipeline batch "
                         "owns the index build; API serves reads only.")
            else:
                threading.Thread(
                    target=_backfill_index, daemon=True,
                    name="index-backfill",
                ).start()
    return _INDEX


# ── VirusTotal IP reputation (on-demand, cached, rate-limited) ────
# Lazily-built singleton so importing analyzer.ip_vt + opening the cache
# DB is free until the Threat IPs page's "VT Lookup" button first fires.
_IP_VT = None
_IP_VT_LOCK = threading.Lock()


def _ip_vt():
    global _IP_VT
    with _IP_VT_LOCK:
        if _IP_VT is None:
            from analyzer.ip_vt import IpVT
            _IP_VT = IpVT(load_config("config.yaml"), log, OUTPUT_DIR)
    return _IP_VT


@app.post("/api/vt/ip-scan")
def vt_ip_scan():
    """On-demand VirusTotal IP reputation for the Threat IPs page.

    Body: {"ips": ["1.2.3.4", ...]} — typically the *benign* IPs in the
    current view. Returns the CACHED scores immediately and queues any
    uncached IP for a background lookup throttled to the free-tier rate
    (4/min, 500/day). The client polls this same endpoint to pick up
    scores as the background worker fills the cache. Each IP is queried
    at most once, ever (persistent SQLite cache).
    """
    body = request.get_json(silent=True) or {}
    ips = [str(i).strip() for i in (body.get("ips") or []) if str(i).strip()]
    ips = ips[:5000]   # safety cap per call
    vt = _ip_vt()
    if not vt.enabled:
        return jsonify({"enabled": False, "scores": {}, "pending": 0})
    pending = vt.enqueue(ips)
    return jsonify({"enabled": True, "scores": vt.get_cached(ips),
                    "pending": pending})


def _backfill_index() -> None:
    """Scan OUTPUT_DIR for jobs missing from the index and add them.

    Walks all three buckets (manual / live / legacy) and stamps each
    indexed row with the right ``source`` so dashboard filtering works.
    Runs in a daemon thread so a startup with thousands of jobs doesn't
    block the first HTTP request. Each job is processed in its own
    transaction; a failure on one never aborts the rest.
    """
    if not OUTPUT_DIR.exists():
        return
    try:
        db = _INDEX
        if db is None:
            return
        known = db.known_job_ids()
        added = skipped = 0

        # Build a (case_dir, source, case_type, parent_case) work list
        # across every supported layout. The walk mirrors _jobs() so the
        # index stays consistent with the disk-derived listing.
        candidates: list[tuple[Path, str, str, str | None]] = []
        for entry in OUTPUT_DIR.iterdir():
            if not entry.is_dir():
                continue
            if entry.name == "manual":
                for case in entry.iterdir():
                    if case.is_dir():
                        candidates.append((case, "manual", "pcap", None))
            elif entry.name == "live":
                for day_or_case in entry.iterdir():
                    if not day_or_case.is_dir():
                        continue
                    pcaps_dir = day_or_case / "pcaps"
                    if pcaps_dir.is_dir():
                        # Day folder: index every per-PCAP child under it.
                        # The day aggregate itself is added after the
                        # children are indexed (so the aggregate file can
                        # be (re)built from up-to-date inputs).
                        for child in pcaps_dir.iterdir():
                            if child.is_dir():
                                candidates.append(
                                    (child, "live", "pcap", day_or_case.name)
                                )
                    else:
                        # Transitional per-PCAP directly under live/.
                        candidates.append(
                            (day_or_case, "live", "pcap", None)
                        )
            else:
                candidates.append((entry, "legacy", "pcap", None))

        for job_dir, source, case_type, parent_case in candidates:
            jid = job_dir.name
            if jid in known:
                continue
            report_path = job_dir / "report.json"
            if not report_path.exists():
                skipped += 1
                continue
            try:
                with open(report_path, encoding="utf-8") as f:
                    report = json.load(f)
            except (OSError, json.JSONDecodeError) as e:
                log.warning("Backfill: cannot read %s: %s", report_path, e)
                skipped += 1
                continue

            # Backfill missing summary.json so the listing path stays
            # cheap for older jobs too.
            sum_path = job_dir / "summary.json"
            if not sum_path.exists():
                try:
                    slim = {
                        "meta":    report.get("meta", {}),
                        "summary": report.get("summary", {}),
                    }
                    tmp = sum_path.with_suffix(".json.tmp")
                    with open(tmp, "w", encoding="utf-8") as f:
                        json.dump(slim, f, indent=2, default=str)
                    os.replace(tmp, sum_path)
                except OSError as e:
                    log.warning("Backfill: cannot write %s: %s", sum_path, e)

            try:
                db.upsert_job(
                    jid, report,
                    report.get("ip_profiles", []) or [],
                    report.get("domain_intel", []) or [],
                    source=source,
                    case_type=case_type,
                    parent_case=parent_case,
                    # Defer ip_history — one bulk rebuild below is far
                    # cheaper than re-aggregating per upserted job when
                    # the index is being rebuilt from disk.
                    recompute_history=False,
                )
                added += 1
            except Exception as e:
                log.warning("Backfill: index upsert failed for %s: %s", jid, e)
                skipped += 1
        if added or skipped:
            log.info("Index backfill complete: %d added, %d skipped",
                     added, skipped)
        # Newly-indexed jobs deferred their ip_history maintenance above;
        # rebuild the persistent-profile table once now. Skipped when
        # nothing was added (the common warm-start case) so a normal
        # restart stays fast.
        if added:
            try:
                n = db.backfill_ip_history()
                log.info("ip_history rebuilt after backfill: %d IPs", n)
            except Exception as e:
                log.warning("ip_history backfill failed (non-fatal): %s", e)
            # ip_day powers the IP Profiles page's server-side paging.
            try:
                n = db.backfill_ip_day()
                log.info("ip_day rebuilt after backfill: %d rows", n)
            except Exception as e:
                log.warning("ip_day backfill failed (non-fatal): %s", e)

        # First-deploy / post-reset safety: build the ip_day rollup once
        # if it is empty but the index already has data (the common case
        # on a warm DB where added==0). Runs in this daemon thread so it
        # never blocks request serving; the IP Profiles page shows
        # "indexing" until it lands.
        try:
            if (db.ip_day_is_empty() or db.ip_day_unique_is_empty()) \
                    and db.known_job_ids():
                log.info("ip_day/ip_day_unique empty — building rollups in "
                         "background …")
                n = db.backfill_ip_day()
                log.info("ip_day initial build complete: %d rows", n)
        except Exception as e:
            log.warning("ip_day initial build failed (non-fatal): %s", e)

        # Per-PCAP rows are now in the index; rebuild any day aggregates
        # whose ``report.json`` is missing or older than the most recent
        # per-PCAP report under that day.
        _rebuild_stale_day_aggregates()
    except Exception as e:
        log.warning("Index backfill aborted: %s", e, exc_info=True)


def _rebuild_stale_day_aggregates() -> None:
    """Walk every output/live/<day>/ that has per-PCAP children and
    rebuild the day aggregate if its report.json is missing or stale.

    Called from the backfill thread at API server start; also reachable
    via the explicit /api/cases/<day>/rebuild endpoint."""
    rebuilt = 0
    for day in list_live_day_dirs(OUTPUT_DIR):
        try:
            if is_aggregate_stale(day, OUTPUT_DIR):
                if write_day_aggregate(day, OUTPUT_DIR):
                    rebuilt += 1
        except Exception as e:
            log.warning("Day aggregate rebuild failed for %s: %s", day, e)
    if rebuilt:
        log.info("Rebuilt %d stale day aggregate(s)", rebuilt)


# ── Helpers ──────────────────────────────────────────────────────

# ── _jobs() TTL cache ────────────────────────────────────────────────
# _scan_jobs() walks the ENTIRE output/ tree and stats every report.json
# (thousands of files). Every /api/day/<DATE>/* endpoint calls it via
# _day_jobs(), and the "past N days" filters call _day_jobs() once PER
# lookback day — so a single dashboard load could trigger dozens of full
# disk walks. Forensic endpoints never touch disk, which is a big part of
# why they feel instant and Operational stalls. A short TTL collapses all
# those repeated walks within one UI load into a single scan, while still
# picking up newly-processed PCAPs within a few seconds.
# _scan_jobs() walks the ENTIRE output/ tree (tens of thousands of
# report.json files — ~13k+ and growing). That walk is expensive, and
# while a batch is running the filesystem is busy AND the tree is growing,
# so each walk takes several seconds. 19 endpoints call _jobs() (including
# /api/health and the Operational aggregate), and the UI polls them
# concurrently. The old design released the cache lock BEFORE scanning, so
# every request landing in a cold-cache window launched its OWN full walk —
# a thundering herd that pegged the CPU (GIL) and starved even trivial
# endpoints, making the API appear "down" mid-batch and Operational show no
# data (Forensic is pure-ES so it was unaffected).
#
# Fix: single-flight + stale-while-revalidate.
#   • At most ONE _scan_jobs() runs at any time (_jobs_refresh_lock).
#   • A stale cache is served INSTANTLY while one background thread refreshes
#     it — no request ever blocks on the walk except the very first (cold)
#     call, which has nothing to serve.
_JOBS_CACHE_TTL_S = 30.0
_jobs_cache_lock = threading.Lock()       # guards the cache fields below
_jobs_refresh_lock = threading.Lock()     # single-flight: only one scan at a time
_jobs_cache_val: list[dict] | None = None
_jobs_cache_ts: float = 0.0


def _refresh_jobs_cache() -> list[dict]:
    """Run one _scan_jobs() and publish it. Caller must hold
    _jobs_refresh_lock (so only one scan runs at a time)."""
    global _jobs_cache_val, _jobs_cache_ts
    fresh = _scan_jobs()
    with _jobs_cache_lock:
        _jobs_cache_val = fresh
        _jobs_cache_ts = time.monotonic()
    return fresh


def _spawn_jobs_refresh() -> None:
    """Kick off a single background refresh if one isn't already running.
    Non-blocking: if another thread holds the refresh lock, do nothing."""
    if not _jobs_refresh_lock.acquire(blocking=False):
        return  # a refresh is already in flight
    def _worker():
        try:
            _refresh_jobs_cache()
        except Exception:                                       # noqa: BLE001
            log.exception("background jobs-cache refresh failed")
        finally:
            _jobs_refresh_lock.release()
    threading.Thread(target=_worker, name="jobs-cache-refresh",
                     daemon=True).start()


def _jobs() -> list[dict]:
    """Cached, single-flight, stale-while-revalidate view of _scan_jobs().

    Never launches more than one concurrent filesystem walk, and only the
    first (cold) call ever blocks on the walk."""
    with _jobs_cache_lock:
        val = _jobs_cache_val
        age = time.monotonic() - _jobs_cache_ts
    if val is not None:
        # We have data. If it's stale, refresh in the background but return
        # the stale snapshot immediately so no request hangs on the walk.
        if age >= _JOBS_CACHE_TTL_S:
            _spawn_jobs_refresh()
        return val
    # Cold cache (first call ever): block, but single-flight so concurrent
    # cold callers don't each launch a walk — they wait, then read the cache.
    with _jobs_refresh_lock:
        with _jobs_cache_lock:
            if _jobs_cache_val is not None:
                return _jobs_cache_val          # filled while we waited
        return _refresh_jobs_cache()


def _scan_jobs() -> list[dict]:
    """Return metadata for every completed job (has report.json).

    Walks the four physical layouts in use today:

      * output/manual/<case>/                  → source="manual", case_type="pcap"
      * output/live/<YYYY-MM-DD>/              → source="live",   case_type="day"
      * output/live/<YYYY-MM-DD>/pcaps/<case>/ → source="live",   case_type="pcap",
                                                  parent_case=<day>
      * output/<case>/                         → source="legacy", case_type="pcap"

    Each entry carries enough metadata for ``/api/jobs`` and the case
    folder UI to render the row; the index is the system of record for
    aggregate queries.
    """
    jobs: list[dict] = []
    if not OUTPUT_DIR.exists():
        return jobs

    def _meta(case_dir: Path, source: str, *,
              case_type: str = "pcap",
              parent_case: str | None = None) -> dict | None:
        report_path = case_dir / "report.json"
        if not report_path.exists():
            return None
        try:
            stat = report_path.stat()
        except OSError as e:
            log.warning("Could not stat %s: %s", report_path, e)
            return None
        return {
            "job_id":       case_dir.name,
            "source":       source,
            "case_type":    case_type,
            "parent_case":  parent_case,
            "completed_at": datetime.fromtimestamp(stat.st_mtime).isoformat(),
            "size_bytes":   stat.st_size,
            "path":         str(report_path),
        }

    for entry in OUTPUT_DIR.iterdir():
        if not entry.is_dir():
            continue
        if entry.name == "manual":
            for case in entry.iterdir():
                if not case.is_dir():
                    continue
                m = _meta(case, source="manual")
                if m:
                    jobs.append(m)
        elif entry.name == "live":
            # Each subdirectory is either a day folder (new layout) or a
            # pre-bucketing per-PCAP case folder (transitional layout).
            for day_or_case in entry.iterdir():
                if not day_or_case.is_dir():
                    continue
                pcaps_dir = day_or_case / "pcaps"
                if pcaps_dir.is_dir():
                    # Day folder. Emit the day aggregate (if any) and
                    # every per-PCAP child as separate rows so the
                    # dashboard can list and drill into them.
                    m = _meta(day_or_case, source="live", case_type="day")
                    if m:
                        jobs.append(m)
                    for child in pcaps_dir.iterdir():
                        if not child.is_dir():
                            continue
                        cm = _meta(child, source="live", case_type="pcap",
                                   parent_case=day_or_case.name)
                        if cm:
                            jobs.append(cm)
                else:
                    # Transitional / legacy per-PCAP under live/
                    m = _meta(day_or_case, source="live")
                    if m:
                        jobs.append(m)
        else:
            m = _meta(entry, source="legacy")
            if m:
                jobs.append(m)

    jobs.sort(key=lambda j: j.get("completed_at", ""), reverse=True)
    return jobs


def _resolve_case_dir(job_id: str) -> Path | None:
    """Locate the case folder for *job_id* across every supported layout.

    Search order (cheapest first):
      1. output/manual/<job_id>/                  — single-upload case
      2. output/live/<job_id>/                    — day aggregate (job_id
                                                    looks like YYYY-MM-DD)
      3. output/<job_id>/                         — legacy flat layout
      4. output/live/*/pcaps/<job_id>/            — per-PCAP child of a day

    Path-traversal-safe: every candidate is resolved and verified to
    live under OUTPUT_DIR before being returned.
    """
    root = OUTPUT_DIR.resolve()

    def _ok(p: Path) -> Path | None:
        try:
            resolved = p.resolve()
        except OSError:
            return None
        if not (resolved == root or root in resolved.parents):
            return None
        return resolved if resolved.is_dir() else None

    for c in (root / "manual" / job_id,
              root / "live"   / job_id,
              root / job_id):
        ok = _ok(c)
        if ok is not None:
            return ok

    # Per-PCAP child of a day case — scan live/*/pcaps/<job_id>/.
    live_dir = root / "live"
    if live_dir.is_dir():
        for day_dir in live_dir.iterdir():
            if not day_dir.is_dir():
                continue
            ok = _ok(day_dir / "pcaps" / job_id)
            if ok is not None:
                return ok
    return None


def _apply_two_class_view(report: dict) -> dict:
    """
    Collapse MALICIOUS into SUSPICIOUS everywhere in *report*.

    The underlying DomainClassifier is a 3-class model (TRUSTED, SUSPICIOUS,
    MALICIOUS) and the on-disk report.json preserves all three labels.  The
    dashboard only surfaces two classes; this transformer merges MALICIOUS →
    SUSPICIOUS at the API boundary so the raw reports stay untouched and the
    decision is reversible (delete this helper to revert).

    The transform is intentionally shallow-copy-on-write: the input dict
    tree is never mutated.
    """
    out = dict(report)

    # domain_intel: relabel MALICIOUS rows as SUSPICIOUS
    if "domain_intel" in out:
        out["domain_intel"] = [
            {**d, "label": "SUSPICIOUS"} if d.get("label") == "MALICIOUS" else d
            for d in out["domain_intel"]
        ]

    # summary: fold the MALICIOUS count into SUSPICIOUS
    if "summary" in out:
        s = dict(out["summary"])
        mal = s.pop("malicious_domains", 0)
        s["suspicious_domains"] = s.get("suspicious_domains", 0) + mal
        s["malicious_domains"]  = 0
        out["summary"] = s

    # top_threats: relabel + prepend malicious list onto suspicious list
    if "top_threats" in out:
        tt = dict(out["top_threats"])
        mal_list = tt.pop("malicious_domains", []) or []
        susp_list = tt.get("suspicious_domains", []) or []
        relabeled = [{**d, "label": "SUSPICIOUS"} for d in mal_list]
        tt["suspicious_domains"] = relabeled + susp_list
        tt["malicious_domains"]  = []
        out["top_threats"] = tt

    # ip_profiles: stamp cloud_provider + persistence on rows so the
    # dashboard can show "Hide Noise IPs" and "Repeat Offenders".
    # Persistence comes from analyzer/index_db.py's ip_history table
    # (TDP Phase-1 — single source of truth for "have we seen this
    # IP before?").
    if "ip_profiles" in out and isinstance(out["ip_profiles"], list):
        cloud = CloudIPFilter.get()
        out["ip_profiles"] = [
            _stamp_cloud(p, cloud) for p in out["ip_profiles"]
        ]
        _stamp_persistence(out["ip_profiles"])

    return out


def _stamp_cloud(profile: dict, cloud: CloudIPFilter) -> dict:
    """Return a copy of *profile* with cloud_provider / cloud_cidr /
    cloud_category filled in. No-op if the profile already carries
    those fields (new reports)."""
    if (
        "cloud_provider" in profile
        and "cloud_cidr" in profile
        and "cloud_category" in profile
    ):
        return profile
    hit = cloud.lookup(profile.get("ip", ""))
    return {
        **profile,
        "cloud_provider": hit["provider"] if hit else "",
        "cloud_cidr":     hit["cidr"]     if hit else "",
        "cloud_category": hit["category"] if hit else "",
    }


def _stamp_vt(rows: list) -> None:
    """Stamp cached VirusTotal IP scores (vt_malicious / vt_suspicious /
    vt_total) onto threat-IP rows from the on-demand ip_vt cache, so the
    Threat IPs page's VT Score column populates for any IP already looked
    up — on any page, with no re-click. Uncached IPs are left unstamped
    (the column shows '—' until the 🦠 VT Lookup button fetches them).
    Never raises into the request.
    """
    if not rows:
        return
    try:
        scores = _ip_vt().get_cached([r.get("ip", "") for r in rows if r.get("ip")])
    except Exception as e:                                       # noqa: BLE001
        log.debug("VT stamp lookup failed: %s", e)
        return
    for r in rows:
        s = scores.get(r.get("ip", ""))
        if s:
            r["vt_malicious"]  = s.get("malicious")
            r["vt_suspicious"] = s.get("suspicious")
            r["vt_total"]      = s.get("total")


def _stamp_persistence(rows: list) -> None:
    """Mutates *rows* in place, attaching a ``persistence`` dict to
    each IP profile from the ip_history table:

        {
          "pcap_count":     int,   # how many distinct PCAPs we've seen this IP in
          "days_active":    int,   # how many distinct UTC days
          "first_seen":     str,   # ISO8601 of earliest sighting
          "last_seen":      str,
          "max_risk_score": int,   # peak score across history
          "is_repeat":      bool,  # True iff pcap_count >= 6 (Phase-1 threshold)
        }

    IPs absent from ip_history (brand-new) get a default object with
    pcap_count=1, is_repeat=False — so the dashboard never has to
    check for None and the persistence column always renders.

    Single bulk DB round-trip via get_ip_history_bulk.
    """
    if not rows:
        return
    ips = [r.get("ip", "") for r in rows if r.get("ip")]
    hist = _index().get_ip_history_bulk(ips)
    for r in rows:
        h = hist.get(r.get("ip", ""))
        if h:
            r["persistence"] = {
                "pcap_count":     h["pcap_count"],
                "days_active":    h["days_active"],
                "first_seen":     h["first_seen"],
                "last_seen":      h["last_seen"],
                "max_risk_score": h["max_risk_score"],
                "is_repeat":      h["pcap_count"] >= 6,
            }
        else:
            # Brand-new IP — not yet in ip_history (e.g. mid-PCAP race)
            r["persistence"] = {
                "pcap_count":     1,
                "days_active":    1,
                "first_seen":     r.get("first_seen", ""),
                "last_seen":      r.get("last_seen", ""),
                "max_risk_score": int(r.get("risk_score") or 0),
                "is_repeat":      False,
            }


class _ReportLRU:
    """Thread-safe LRU cache for parsed report.json files, bounded by an
    approximate memory budget (estimated from the on-disk JSON size).

    The legacy implementation was a plain dict with FIFO eviction at a
    128-entry cap and no locking. Two real problems with that:

    1. ``threaded=True`` Flask runs request handlers concurrently and the
       eviction-then-insert sequence raced under contention.
    2. With large reports (hundreds of MB on busy honeypots) a
       128-entry cache could pin many GB in RAM.

    This implementation uses an OrderedDict + lock for proper LRU
    semantics and bounds total cached size in bytes, not entry count.
    """

    def __init__(self, max_bytes: int):
        self._max_bytes = max(1, max_bytes)
        self._lock = threading.Lock()
        # key -> (report_dict, size_bytes)
        self._data: "OrderedDict[tuple[str, int], tuple[dict, int]]" = OrderedDict()
        self._total_bytes = 0

    def get(self, key) -> dict | None:
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            self._data.move_to_end(key)
            return entry[0]

    def put(self, key, value: dict, size_bytes: int) -> None:
        with self._lock:
            existing = self._data.pop(key, None)
            if existing is not None:
                self._total_bytes -= existing[1]
            self._data[key] = (value, size_bytes)
            self._total_bytes += size_bytes
            # Evict from the front (oldest) until we fit. Always keep at
            # least one entry — a single oversized report still gets
            # cached so a flood of requests for it doesn't re-parse on
            # every hit.
            while self._total_bytes > self._max_bytes and len(self._data) > 1:
                _, evicted = self._data.popitem(last=False)
                self._total_bytes -= evicted[1]


# Approximate cache budget. 256 MB covers a healthy working set of
# normal-sized reports without letting one pathological honeypot pin
# multiple GB of RAM.
try:
    _REPORT_CACHE_MAX_BYTES = max(
        16 * 1024 * 1024,
        int(os.environ.get("HONEYPIPE_REPORT_CACHE_MB", "256")) * 1024 * 1024,
    )
except ValueError:
    _REPORT_CACHE_MAX_BYTES = 256 * 1024 * 1024
_REPORT_CACHE = _ReportLRU(_REPORT_CACHE_MAX_BYTES)


def _load_report(job_id: str) -> dict:
    """Load the on-disk report and apply the 2-class UI transform.

    Cached on (job_id, mtime_ns). A freshly-written report.json invalidates
    the old entry because its mtime changes. Reports are immutable per job,
    so once loaded they never need to be re-parsed.
    """
    case_dir = _resolve_case_dir(job_id)
    if case_dir is None:
        abort(404, description=f"Job '{job_id}' not found")
    path = case_dir / "report.json"
    if not path.exists():
        abort(404, description=f"Job '{job_id}' not found")
    try:
        st = path.stat()
        mtime_ns = st.st_mtime_ns
        size_bytes = st.st_size
    except OSError as e:
        abort(500, description=f"Could not stat report for '{job_id}': {e}")

    key = (job_id, mtime_ns)
    hit = _REPORT_CACHE.get(key)
    if hit is not None:
        return hit

    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        abort(500, description=f"Could not read report for '{job_id}': {e}")

    transformed = _apply_two_class_view(raw)
    # Use the on-disk JSON byte count as a memory-size proxy. The parsed
    # Python object is several times larger but the ratio is stable
    # enough that this gives sensible eviction behaviour.
    _REPORT_CACHE.put(key, transformed, size_bytes)
    return transformed


def _apply_two_class_view_summary(slim: dict) -> dict:
    """Two-class collapse for the slim summary.json payload.

    Mirrors :func:`_apply_two_class_view` but only touches the summary
    block — there's no top_threats / domain_intel / etc. in summary.json.
    """
    out = dict(slim)
    s = out.get("summary")
    if isinstance(s, dict):
        s = dict(s)
        mal = s.pop("malicious_domains", 0) or 0
        s["suspicious_domains"] = (s.get("suspicious_domains", 0) or 0) + mal
        s["malicious_domains"]  = 0
        out["summary"] = s
    return out


def _load_summary(job_id: str) -> dict:
    """Return ``{meta, summary}`` for *job_id* without paying the cost of
    parsing the full report.json.

    Reads ``summary.json`` when available (written by ReportWriter alongside
    report.json); falls back to a full report load when an older job
    predates the summary file. Always applies the 2-class UI collapse.
    """
    job_dir = _resolve_case_dir(job_id)
    if job_dir is None:
        # Falls through to the full-report path below, which aborts 404.
        return {"meta": _load_report(job_id).get("meta", {}),
                "summary": _load_report(job_id).get("summary", {})}
    sum_path = job_dir / "summary.json"
    if sum_path.exists():
        try:
            with open(sum_path, encoding="utf-8") as f:
                slim = json.load(f)
            return _apply_two_class_view_summary(slim)
        except (OSError, json.JSONDecodeError) as e:
            log.warning("Could not read %s: %s — falling back to report.json",
                        sum_path, e)
    # Fall-back path: parse the full report (cached) and project just
    # meta + summary so callers never see the heavy fields.
    full = _load_report(job_id)
    return {
        "meta":    full.get("meta", {}),
        "summary": full.get("summary", {}),
    }


# ── Routes ───────────────────────────────────────────────────────

@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.get("/api/health")
def health():
    return jsonify({
        "status":     "ok",
        "output_dir": str(OUTPUT_DIR.resolve()),
        "jobs_found": len(_jobs()),
        "timestamp":  datetime.now(timezone.utc).isoformat(),
    })


# ── Active-learning feedback for the domain classifier ────────────
# Lazy-init the store so importing analyzer.ml_feedback is free at
# module load and we don't open the SQLite file unless the endpoint
# actually fires.
_ML_FEEDBACK_STORE = None
def _ml_feedback_store():
    global _ML_FEEDBACK_STORE
    if _ML_FEEDBACK_STORE is None:
        from analyzer.ml_feedback import MLFeedbackStore
        _ML_FEEDBACK_STORE = MLFeedbackStore({}, log, output_dir=OUTPUT_DIR)
    return _ML_FEEDBACK_STORE


@app.post("/api/ml/feedback")
def ml_feedback_submit():
    """Analyst correction for a domain classification.

    Body (JSON):
        domain          (required) — the domain string
        label           (required) — TRUSTED | SUSPICIOUS | MALICIOUS
        analyst         (optional) — free-form analyst ID; "anon" by default
        original_label  (optional) — what the model predicted
        original_score  (optional) — the model's risk_score at the time

    A 👍 click sends ``label = original_label`` (confirmation); a 👎 sends
    the corrected label. The store derives ``confirmed`` from the two and
    upserts on (domain, analyst) so re-clicking just rewrites the row.
    """
    body = request.get_json(force=True, silent=True) or {}
    try:
        row = _ml_feedback_store().submit(
            domain=body.get("domain"),
            label=body.get("label"),
            analyst=body.get("analyst") or "anon",
            original_label=body.get("original_label"),
            original_score=body.get("original_score"),
        )
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True, "row": row})


@app.get("/api/ml/feedback")
def ml_feedback_list():
    """Recent feedback rows (newest first). Used by the dashboard's
    feedback widget. Optional ?domain=foo.com filter returns only rows
    for that exact lower-cased domain."""
    d = (request.args.get("domain") or "").strip().lower()
    store = _ml_feedback_store()
    if d:
        return jsonify({"domain": d, "rows": store.get_for_domain(d)})
    try:
        limit = max(1, min(1000, int(request.args.get("limit", 200))))
    except ValueError:
        limit = 200
    return jsonify({"rows": store.list_recent(limit=limit)})


@app.get("/api/ml/stats")
def ml_feedback_stats():
    """Single-call convergence summary — how often the model's prediction
    matched the analyst's correction. Drives the dashboard's "model
    accuracy from analyst feedback" tile."""
    return jsonify(_ml_feedback_store().stats())


@app.post("/api/upload")
def upload_pcap():
    """Accept a user-uploaded PCAP and drop it into the watch directory.

    The pipeline's watchdog observer on UPLOAD_DIR picks the file up
    automatically and writes a timestamped case folder under OUTPUT_DIR.
    The upload is recorded in UPLOAD_REGISTRY so /api/jobs can tag the
    resulting case folder as ``source: "uploaded"`` for the dashboard.

    Form field: ``file`` (multipart/form-data)
    Returns   : {"status": "queued", "saved_as": "<filename>",
                 "watch_dir": "<absolute path>", "size_bytes": <int>,
                 "original_name": "<as-uploaded>"}
    """
    if "file" not in request.files:
        abort(400, description="No 'file' field in multipart upload")

    f = request.files["file"]
    if not f or not f.filename:
        abort(400, description="Empty upload")

    # Strip directory components defensively even though Werkzeug
    # normally already does this — never trust client paths.
    raw_name = Path(f.filename).name
    ext = Path(raw_name).suffix.lower()
    if ext not in ALLOWED_PCAP_EXTS:
        abort(400, description=(
            f"Unsupported extension '{ext}'. "
            f"Allowed: {', '.join(sorted(ALLOWED_PCAP_EXTS))}"
        ))

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

    # Refuse the upload up-front when the partition can't accommodate it
    # plus a small operating headroom. content_length is the client-
    # declared size (Werkzeug already enforced MAX_CONTENT_LENGTH against
    # it), so this is the right number to pre-check disk space against.
    declared = request.content_length or 0
    if declared:
        try:
            free_bytes = shutil.disk_usage(str(UPLOAD_DIR.resolve())).free
        except OSError as e:
            log.warning("Could not check disk space on %s: %s",
                        UPLOAD_DIR, e)
            free_bytes = None
        if free_bytes is not None:
            needed = int(declared * _DISK_HEADROOM_FACTOR)
            if free_bytes < needed:
                # 507 Insufficient Storage is the right RFC code here —
                # the request is well-formed, the server just can't
                # commit the resources to satisfy it.
                raise InsufficientStorage(description=(
                    f"Insufficient disk space for upload "
                    f"(need ~{needed/1e9:.1f} GB with headroom, "
                    f"have {free_bytes/1e9:.1f} GB free)"
                ))

    # Always prefix the saved filename with a millisecond-precision
    # date_timestamp. Two effects:
    #   1. Every upload is guaranteed a unique filename, so re-uploading
    #      the same file (or two users uploading concurrently) always
    #      produces distinct case folders.
    #   2. The case folder main.py creates inherits this prefix, so it
    #      sorts chronologically and clearly carries the upload date.
    # The original filename is preserved as the suffix and stored in
    # the upload registry so the dashboard can show it as well.
    stem = Path(raw_name).stem
    ts   = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]   # millisec
    target = UPLOAD_DIR / f"{ts}_{stem}{ext}"

    # Guard against the (vanishingly unlikely) case where two uploads
    # collide on the same millisecond — append a counter and try again.
    counter = 1
    while target.exists():
        target = UPLOAD_DIR / f"{ts}_{counter:02d}_{stem}{ext}"
        counter += 1

    try:
        f.save(str(target))
    except OSError as e:
        log.error("Failed to save upload %s: %s", raw_name, e, exc_info=True)
        abort(500, description=f"Could not save file: {e}")

    _record_upload(target.name, raw_name)
    size = target.stat().st_size if target.exists() else 0
    log.info(
        "Upload accepted: %s (%.1f MB) saved as %s → case folder will "
        "be created under %s/<%s>_<run_timestamp>/",
        raw_name, size / 1e6, target.name,
        OUTPUT_DIR.resolve(), Path(target.name).stem,
    )

    return jsonify({
        "status":        "queued",
        "saved_as":      target.name,
        "watch_dir":     str(UPLOAD_DIR.resolve()),
        "size_bytes":    size,
        "original_name": raw_name,
    })


@app.get("/api/uploads")
def list_uploads():
    """Return the upload registry so the dashboard can populate the
    Case Folders source column without per-job lookups."""
    return jsonify(_read_upload_registry())


# ── Day-aggregate bulk endpoint ──────────────────────────────────
# The dashboard's "Operational" date picker shows one processing day
# at a time and needs IPs + domains + alerts + zeek + raw_intel
# aggregated across every job in that day's output/live/<DAY>/ folder.
#
# The naive client implementation fired N × 3 separate requests
# (/api/jobs/<id>?fields=... three times per job) which at 100 jobs
# meant ~300 HTTP round-trips per Apply click — single-digit-second
# loads at best. This endpoint reads every relevant report.json in
# parallel via _load_report (already cached on (job_id, mtime_ns)) and
# returns one unified payload, collapsing 300 trips into 1.
_DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# ── Day helpers ──────────────────────────────────────────────────
def _day_jobs(day: str) -> list[dict]:
    """The day's jobs, oldest-first. Oldest-first matters for the
    disk dedup loop (smallest persistence.pcap_count wins). For the
    ES path the order is irrelevant since we aggregate server-side."""
    return sorted(
        [j for j in _jobs()
         if j.get("parent_case") == day and j.get("case_type") != "day"],
        key=lambda j: j.get("completed_at") or "",
    )


def _empty_aggregate_response(day: str) -> dict:
    return {
        "date": day, "jobs": [],
        "domain_intel": [], "suricata_alerts": [],
        "raw_intel": {"urls": [], "base64s": []},
        "top_threat_ips": [], "behaviour_breakdown": {},
        "zeek_counts": {"conn.log": 0, "dns.log": 0, "http.log": 0,
                        "ssl.log": 0, "smtp.log": 0, "files.log": 0},
        "summary": {"jobs_processed": 0, "unique_ips": 0, "total_ips": 0},
    }


# ── Elasticsearch-backed day helpers ────────────────────────────
# These mirror the disk helpers' output shape but pull from the
# honeypipe-ops-* indices that es_writer publishes to. They filter
# by `job_id IN (day's job_ids)` so the capture-day vs processing-day
# axis mismatch doesn't apply — we don't ask ES "what was captured
# on May 25", we ask "give me docs from these specific PCAPs".

_OPS_IPS_INDEX     = "honeypipe-ops-ips-*"
_OPS_DOMAINS_IDX   = "honeypipe-ops-domains-*"
_OPS_ALERTS_IDX    = "honeypipe-ops-alerts-*"
_OPS_URLS_IDX      = "honeypipe-ops-urls-*"
_OPS_ZEEK_PREFIX   = "honeypipe-ops-zeek-"


def _es_terms_query(job_ids: list[str]) -> dict:
    return {"bool": {"filter": [{"terms": {"job_id": job_ids}}]}}


def _es_scan_all(es, index: str, query: dict,
                 source_fields: list[str] | None = None,
                 sort: list | None = None,
                 page_size: int = 10000,
                 max_docs: int | None = None) -> list[dict]:
    """Walk documents matching *query* via the ES search_after
    pagination API. Returns a flat list of `_source` dicts (with the
    optional *source_fields* projection applied so each doc is small).

    Use this when you need precise, complete results across the whole
    day's data — `size=10000` on a single search silently caps you
    even when the index holds millions of docs.

    *max_docs* bounds how many docs are collected: pass it (with a
    meaningful *sort*, e.g. ts desc or severity desc) when the caller
    only needs the top-N and the full set could be enormous (a single
    busy day can hold >100k alerts / millions of zeek-conn rows — pulling
    all of them into one JSON response is what makes the Operational tabs
    hang). ``None`` means unbounded (the original behaviour).

    `sort=[{"_doc": "asc"}]` is the fastest deterministic order ES
    can produce: no field reads, no scoring. Caller can override
    when an external ordering matters (e.g. alerts by ts desc).
    """
    if sort is None:
        sort = [{"_doc": "asc"}]
    out: list[dict] = []
    search_after = None
    while True:
        size = page_size
        if max_docs is not None:
            size = min(page_size, max_docs - len(out))
            if size <= 0:
                break
        body: dict = {"query": query, "size": size, "sort": sort}
        if source_fields is not None:
            body["_source"] = source_fields
        if search_after is not None:
            body["search_after"] = search_after
        resp = es.search(index=index, body=body, ignore_unavailable=True)
        hits = resp.get("hits", {}).get("hits", [])
        if not hits:
            break
        for h in hits:
            out.append(h.get("_source") or {})
        if max_docs is not None and len(out) >= max_docs:
            break
        if len(hits) < size:
            break
        last_sort = hits[-1].get("sort")
        if not last_sort:
            break
        search_after = last_sort
    return out


def _ips_seen_in_past_days(es, day: str, n_days: int) -> set[str]:
    """Return the set of distinct IPs that appeared in the N processing
    days immediately before *day* (excluding *day* itself).

    Used by the "🆕 New only" dashboard filter — IPs returned here are
    treated as "already known" and removed from today's results, so the
    UI surfaces only IPs that weren't seen in the chosen lookback window.

    Implementation: gather the past N days' job_ids from the SQLite
    index, then run a paginated composite aggregation in ES on the
    `ip` field with `terms: {job_id: [past_jids]}`. Each bucket key
    is one unique IP — no docs returned, just the field. Fast even on
    millions of source rows because the agg only emits bucket keys.
    """
    from datetime import datetime, timedelta
    if n_days <= 0:
        return set()
    try:
        target = datetime.strptime(day, "%Y-%m-%d")
    except Exception:
        return set()

    past_days = [
        (target - timedelta(days=i)).strftime("%Y-%m-%d")
        for i in range(1, n_days + 1)
    ]
    past_jids: list[str] = []
    for d in past_days:
        past_jids.extend(j["job_id"] for j in _day_jobs(d))
    if not past_jids:
        return set()

    seen: set[str] = set()
    after_key = None
    PAGE = 10000
    while True:
        composite = {
            "size": PAGE,
            "sources": [{"ip": {"terms": {"field": "ip"}}}],
        }
        if after_key:
            composite["after"] = after_key
        body = {
            "size": 0,
            "query": {"bool": {"filter": [{"terms": {"job_id": past_jids}}]}},
            "aggs": {"by_ip": {"composite": composite}},
        }
        resp = es.search(index=_OPS_IPS_INDEX, body=body,
                         ignore_unavailable=True)
        agg = resp.get("aggregations", {}).get("by_ip", {})
        buckets = agg.get("buckets", [])
        if not buckets:
            break
        for b in buckets:
            ip = b.get("key", {}).get("ip")
            if ip:
                seen.add(ip)
        after_key = agg.get("after_key")
        if not after_key:
            break
    return seen


def _domains_seen_in_past_days(es, day: str, n_days: int) -> set[str]:
    """Return the set of distinct domains (lowercased) that appeared in the
    N processing days immediately before *day* (excluding *day* itself).

    Mirrors :func:`_ips_seen_in_past_days` but aggregates the ops-domains
    index on the keyword ``domain`` field. Powers the Domain Intelligence
    page's "🆕 New only" filter — domains returned here are treated as
    "already known" and dropped from today's domain list. Keys are
    lowercased to match the dashboard's case-insensitive domain dedup.
    """
    from datetime import datetime, timedelta
    if n_days <= 0:
        return set()
    try:
        target = datetime.strptime(day, "%Y-%m-%d")
    except Exception:
        return set()

    past_days = [
        (target - timedelta(days=i)).strftime("%Y-%m-%d")
        for i in range(1, n_days + 1)
    ]
    past_jids: list[str] = []
    for d in past_days:
        past_jids.extend(j["job_id"] for j in _day_jobs(d))
    if not past_jids:
        return set()

    seen: set[str] = set()
    after_key = None
    PAGE = 10000
    while True:
        composite = {
            "size": PAGE,
            "sources": [{"domain": {"terms": {"field": "domain"}}}],
        }
        if after_key:
            composite["after"] = after_key
        body = {
            "size": 0,
            "query": {"bool": {"filter": [{"terms": {"job_id": past_jids}}]}},
            "aggs": {"by_domain": {"composite": composite}},
        }
        resp = es.search(index=_OPS_DOMAINS_IDX, body=body,
                         ignore_unavailable=True)
        agg = resp.get("aggregations", {}).get("by_domain", {})
        buckets = agg.get("buckets", [])
        if not buckets:
            break
        for b in buckets:
            dom = b.get("key", {}).get("domain")
            if dom:
                seen.add(dom.strip().lower())
        after_key = agg.get("after_key")
        if not after_key:
            break
    return seen


def _urls_seen_in_past_days(es, day: str, n_days: int) -> set[str]:
    """Return the set of distinct URLs (normalised) that appeared in the
    N processing days immediately before *day* (excluding *day* itself).

    Mirrors :func:`_domains_seen_in_past_days` but aggregates the ops-urls
    index on the keyword ``url`` field. Powers the URLs Extracted page's
    "🆕 New only" filter. Keys are normalised the same way the dashboard
    dedupes URLs — trimmed, lowercased, trailing slashes stripped — so the
    client-side comparison lines up exactly.
    """
    from datetime import datetime, timedelta
    if n_days <= 0:
        return set()
    try:
        target = datetime.strptime(day, "%Y-%m-%d")
    except Exception:
        return set()

    past_days = [
        (target - timedelta(days=i)).strftime("%Y-%m-%d")
        for i in range(1, n_days + 1)
    ]
    past_jids: list[str] = []
    for d in past_days:
        past_jids.extend(j["job_id"] for j in _day_jobs(d))
    if not past_jids:
        return set()

    seen: set[str] = set()
    after_key = None
    PAGE = 10000
    while True:
        composite = {
            "size": PAGE,
            "sources": [{"url": {"terms": {"field": "url"}}}],
        }
        if after_key:
            composite["after"] = after_key
        body = {
            "size": 0,
            "query": {"bool": {"filter": [{"terms": {"job_id": past_jids}}]}},
            "aggs": {"by_url": {"composite": composite}},
        }
        resp = es.search(index=_OPS_URLS_IDX, body=body,
                         ignore_unavailable=True)
        agg = resp.get("aggregations", {}).get("by_url", {})
        buckets = agg.get("buckets", [])
        if not buckets:
            break
        for b in buckets:
            u = b.get("key", {}).get("url")
            if u:
                seen.add(u.strip().lower().rstrip("/"))
        after_key = agg.get("after_key")
        if not after_key:
            break
    return seen


def _parse_diff_days() -> int:
    """Parse the optional ?diff_days=N query parameter (clamped to 0..90)."""
    raw = (request.args.get("diff_days") or "0").strip()
    try:
        n = int(raw)
    except ValueError:
        return 0
    return max(0, min(n, 90))


def _aggregate_from_es(es, day, day_jobs) -> dict:
    """Build the /aggregate response from Elasticsearch. Raises on any
    ES failure so the caller can fall back to disk."""
    job_ids = [j["job_id"] for j in day_jobs]
    jid_to_pcap = {
        j["job_id"]: Path(j.get("pcap") or j["job_id"]).name for j in day_jobs
    }
    q = _es_terms_query(job_ids)

    # 1) IPs: top-100 deduped + unique-count + behaviour breakdown in one query.
    # `track_total_hits: true` makes `hits.total.value` precise (not
    # capped at 10k) so we can use it as the raw per-PCAP row count
    # that the IP Profiles tab actually displays.
    ips_body = {
        "size": 0,
        "track_total_hits": True,
        "query": q,
        "aggs": {
            "unique_ips": {
                "cardinality": {"field": "ip", "precision_threshold": 40000}
            },
            "by_behaviour": {
                "terms": {"field": "behaviour_class", "size": 30,
                          "missing": "Unknown"}
            },
            "high_risk_unique": {
                "filter": {"range": {"risk_score": {"gte": 65}}},
                "aggs": {"u": {"cardinality": {"field": "ip"}}},
            },
            # Unique-IP counts per threat tier for the Overview's
            # "Threat IP distribution" donut. Filtered-cardinality (same
            # technique as high_risk_unique) so the counts reflect the
            # FULL day, not the capped top_ips list.
            "band_critical": {
                "filter": {"range": {"risk_score": {"gte": 90}}},
                "aggs": {"u": {"cardinality": {"field": "ip"}}},
            },
            "band_high": {
                "filter": {"range": {"risk_score": {"gte": 65, "lt": 90}}},
                "aggs": {"u": {"cardinality": {"field": "ip"}}},
            },
            "band_medium": {
                "filter": {"range": {"risk_score": {"gte": 40, "lt": 65}}},
                "aggs": {"u": {"cardinality": {"field": "ip"}}},
            },
            # 500 buckets (was 100): on busy days the top-100 by risk
            # are dominated by cloud-hosted IPs. The dashboard's Hide
            # Noise filter then drops most of them, leaving the strip
            # nearly empty. Pulling 500 gives the client enough non-
            # noise material to populate the strip after filtering.
            "top_ips": {
                "terms": {"field": "ip", "size": 500,
                          "order": {"max_risk": "desc"}},
                "aggs": {
                    "max_risk": {"max": {"field": "risk_score"}},
                    "best": {"top_hits": {
                        "size": 1,
                        "sort": [{"risk_score": "desc"}],
                    }},
                },
            },
        },
    }
    ips_resp = es.search(index=_OPS_IPS_INDEX, body=ips_body,
                         ignore_unavailable=True)
    aggs = ips_resp.get("aggregations", {})
    unique_ips = int(aggs.get("unique_ips", {}).get("value", 0))
    # Raw per-PCAP row count — same shape the IP Profiles tab shows.
    raw_ip_rows = int(ips_resp.get("hits", {}).get("total", {}).get("value", 0))
    high_risk  = int(aggs.get("high_risk_unique", {}).get("u", {}).get("value", 0))
    risk_bands = {
        "critical": int(aggs.get("band_critical", {}).get("u", {}).get("value", 0)),
        "high":     int(aggs.get("band_high", {}).get("u", {}).get("value", 0)),
        "medium":   int(aggs.get("band_medium", {}).get("u", {}).get("value", 0)),
    }
    behaviour_breakdown = {
        b["key"]: b["doc_count"]
        for b in aggs.get("by_behaviour", {}).get("buckets", [])
    }
    top_threat_ips = []
    for b in aggs.get("top_ips", {}).get("buckets", []):
        hits = b["best"]["hits"]["hits"]
        if not hits:
            continue
        src = dict(hits[0]["_source"])
        src["_job"] = src.get("job_id")
        src["_pcap"] = jid_to_pcap.get(src.get("job_id"), "")
        top_threat_ips.append(src)

    # 2) Domains — small, return all.
    dom_resp = es.search(index=_OPS_DOMAINS_IDX,
                         body={"size": 10000, "query": q},
                         ignore_unavailable=True)
    out_domains = []
    for h in dom_resp.get("hits", {}).get("hits", []):
        src = dict(h["_source"])
        src["_job"]  = src.get("job_id")
        src["_pcap"] = jid_to_pcap.get(src.get("job_id"), "")
        out_domains.append(src)

    # 3) Alerts — paginate via search_after to get the FULL set.
    # The previous `size=10000` cap was silently dropping alerts on
    # busy days. Field-trim each doc to keep the wire small.
    #
    # The Suricata-alerts table renderer reads `timestamp` (not `ts`)
    # and shows `src` / `dst` as combined "ip:port" strings, so we
    # adapt the ES doc shape here. This matches what the legacy
    # /api/ops/alerts adapter did so _rowAlert renders unchanged.
    alert_fields = ["ts", "@timestamp", "severity", "signature",
                    "category", "src", "src_port", "dst", "dst_port",
                    "proto", "job_id"]
    # Cap the alert list shipped to the Overview. A busy day holds >100k
    # alerts; no analyst scrolls them on the Overview, and shipping them
    # all is a second source of the Operational hang. We keep the most
    # recent ALERT_DISPLAY_CAP (sorted ts desc) for the table and report
    # the TRUE total separately so the count/badge stays accurate.
    ALERT_DISPLAY_CAP = 5000
    try:
        alert_total = es.count(index=_OPS_ALERTS_IDX, body={"query": q},
                               ignore_unavailable=True).get("count", 0)
    except Exception:
        alert_total = None
    alert_docs = _es_scan_all(es, _OPS_ALERTS_IDX, q,
                              source_fields=alert_fields,
                              sort=[{"ts": "desc"}],
                              max_docs=ALERT_DISPLAY_CAP)
    out_alerts = []
    for raw in alert_docs:
        sp, dp = raw.get("src_port"), raw.get("dst_port")
        src_ip, dst_ip = raw.get("src", ""), raw.get("dst", "")
        src_combined = f"{src_ip}:{sp}" if sp not in (None, "") else src_ip
        dst_combined = f"{dst_ip}:{dp}" if dp not in (None, "") else dst_ip
        out_alerts.append({
            "timestamp": raw.get("ts") or raw.get("@timestamp"),
            "severity":  raw.get("severity"),
            "signature": raw.get("signature"),
            "category":  raw.get("category"),
            "src":       src_combined,
            "dst":       dst_combined,
            "proto":     raw.get("proto"),
            "_job":      raw.get("job_id"),
            "_pcap":     jid_to_pcap.get(raw.get("job_id"), ""),
        })

    # 4) URLs.
    url_resp = es.search(index=_OPS_URLS_IDX,
                         body={"size": 10000, "query": q},
                         ignore_unavailable=True)
    out_urls = []
    for h in url_resp.get("hits", {}).get("hits", []):
        src = dict(h["_source"])
        src["_job"]  = src.get("job_id")
        src["_pcap"] = jid_to_pcap.get(src.get("job_id"), "")
        out_urls.append(src)

    # 5) Zeek counts (one count per log type — cheap).
    zeek_counts = {"conn.log": 0, "dns.log": 0, "http.log": 0,
                   "ssl.log": 0, "smtp.log": 0, "files.log": 0}
    for log_name in zeek_counts:
        log_type = log_name.split(".")[0]
        try:
            cnt = es.count(index=f"{_OPS_ZEEK_PREFIX}{log_type}-*",
                           body={"query": q}, ignore_unavailable=True)
            zeek_counts[log_name] = int(cnt.get("count", 0))
        except Exception:
            zeek_counts[log_name] = 0

    # Dedup domains the same way the client does in
    # _dedupeDomainsFromJobs: lowercase + trim, label promoted to
    # SUSPICIOUS if any row for that domain is SUSPICIOUS, first-seen
    # label wins otherwise. Keeps the dashboard's domain counts in
    # sync with what the Domain tab actually renders.
    _dom_label_by_name: dict[str, str] = {}
    for d in out_domains:
        name = (d.get("domain") or "").strip().lower()
        if not name:
            continue
        new_label = (d.get("label") or "").upper()
        cur = _dom_label_by_name.get(name)
        if cur is None:
            _dom_label_by_name[name] = new_label
        elif new_label == "SUSPICIOUS":
            _dom_label_by_name[name] = "SUSPICIOUS"
    unique_domains_n   = len(_dom_label_by_name)
    suspicious_domains = sum(1 for v in _dom_label_by_name.values() if v == "SUSPICIOUS")
    malicious_domains  = sum(1 for v in _dom_label_by_name.values() if v == "MALICIOUS")

    # Dedup URLs the same way the client does (lowercase, trimmed,
    # trailing slashes stripped) so the "Unique URLs" card matches
    # the URLs Extracted page header count.
    _url_keys = set()
    for u in out_urls:
        k = (u.get("url") or "").strip().lower().rstrip("/")
        if k:
            _url_keys.add(k)
    unique_urls_n = len(_url_keys)

    # 6) Summary block — same shape the dashboard expects.
    summary = {
        "jobs_processed":     len(day_jobs),
        "total_ips_profiled": unique_ips,
        "high_risk_ips":      high_risk,
        # Domains: client dedupes by lowercase-trim, so the badge +
        # card use deduped counts to match the Domain tab.
        "total_domains":      unique_domains_n,
        "suspicious_domains": suspicious_domains,
        "malicious_domains":  malicious_domains,
        "suricata_alerts":    alert_total if alert_total is not None else len(out_alerts),
        "suricata_alerts_shown": len(out_alerts),
        "base64_blobs":       0,   # urls index doesn't track these
        # URLs: same — client dedupes, so the dashboard count matches.
        "urls_extracted":     unique_urls_n,
        "unique_ips":         unique_ips,
        # The IP Profiles tab renders raw per-PCAP rows (one per
        # IP-PCAP pair). The dashboard's "IPs profiled" card and the
        # sidebar badge should match that count, so total_ips here
        # is the raw row count — NOT the deduped cardinality.
        "total_ips":          raw_ip_rows,
        "total_ip_rows":      raw_ip_rows,
    }

    return {
        "date":                day,
        "jobs":                day_jobs,
        "domain_intel":        out_domains,
        "suricata_alerts":     out_alerts,
        "raw_intel":           {"urls": out_urls, "base64s": []},
        "top_threat_ips":      top_threat_ips,
        "behaviour_breakdown": behaviour_breakdown,
        "risk_bands":          risk_bands,
        "zeek_counts":         zeek_counts,
        "summary":             summary,
        "_source":             "elasticsearch",
    }


def _aggregate_from_disk(day, day_jobs) -> dict:
    """Original disk-backed /aggregate implementation. Used when ES is
    unreachable. Reads every report.json for the day in parallel."""
    def _read(job):
        try:
            return (job, _load_report(job["job_id"]))
        except Exception as e:
            log.warning("day_aggregate disk: %s failed: %s", job.get("job_id"), e)
            return None

    with ThreadPoolExecutor(max_workers=16) as exe:
        results = list(exe.map(_read, day_jobs))

    # On a 111-PCAP day the raw IP list runs to ~200k rows (~150MB of
    # JSON) — too big to push to the browser on every Apply click. The
    # *dashboard* never needs the raw rows; it only needs:
    #   • aggregate counts (summary)
    #   • the top-N de-duped IPs (for the Top-Threats strip)
    #   • the per-class IP count (for the Behaviour breakdown)
    # So we stream-dedup as we walk results and emit ONLY the aggregates
    # plus the small sections (domains, alerts, urls). Raw IPs and the
    # full Zeek section are served by separate lazy endpoints below.
    out_domains  : list = []
    out_alerts   : list = []
    out_urls     : list = []
    out_base64s  : list = []
    behaviour_breakdown: dict[str, int] = {}
    zeek_counts:        dict[str, int] = {"conn.log": 0, "dns.log": 0,
                                          "http.log": 0, "ssl.log": 0,
                                          "smtp.log": 0, "files.log": 0}
    # Dedup-by-IP, highest risk_score wins. Same fields _rowIP / threat
    # strip / behaviour breakdown actually read.
    ip_dedup: dict[str, dict] = {}

    for tup in results:
        if tup is None:
            continue
        job, report = tup
        jid  = job["job_id"]
        pcap = Path(job.get("pcap") or jid).name

        for ip in (report.get("ip_profiles") or []):
            k = ip.get("ip")
            if not k:
                continue
            entry = ip_dedup.get(k)
            risk  = int(ip.get("risk_score") or 0)
            if entry is None:
                ip_dedup[k] = {
                    **ip, "_job": jid, "_pcap": pcap,
                    "_pcaps": [pcap],
                    "connection_count": int(ip.get("connection_count") or 0),
                    "bytes_sent":       int(ip.get("bytes_sent") or 0),
                    "bytes_recv":       int(ip.get("bytes_recv") or 0),
                    "alert_count":      int(ip.get("alert_count") or 0),
                }
            else:
                # Always accumulate counts + sources, but only swap the
                # base row if this PCAP saw the IP at a higher risk.
                entry["_pcaps"].append(pcap)
                entry["connection_count"] += int(ip.get("connection_count") or 0)
                entry["bytes_sent"]       += int(ip.get("bytes_sent") or 0)
                entry["bytes_recv"]       += int(ip.get("bytes_recv") or 0)
                entry["alert_count"]      += int(ip.get("alert_count") or 0)
                if risk > int(entry.get("risk_score") or 0):
                    saved = {"_pcaps": entry["_pcaps"],
                             "connection_count": entry["connection_count"],
                             "bytes_sent":       entry["bytes_sent"],
                             "bytes_recv":       entry["bytes_recv"],
                             "alert_count":      entry["alert_count"]}
                    entry.update(ip)
                    entry.update(saved)
                    entry["_job"]  = jid
                    entry["_pcap"] = pcap
            cls = ip.get("behaviour_class") or "Unknown"
            behaviour_breakdown[cls] = behaviour_breakdown.get(cls, 0) + 1

        for d in (report.get("domain_intel") or []):
            out_domains.append({**d, "_job": jid, "_pcap": pcap})
        for a in (report.get("suricata_alerts") or []):
            out_alerts.append({**a, "_job": jid, "_pcap": pcap})

        zk = report.get("zeek") or {}
        for log_name in zeek_counts:
            zeek_counts[log_name] += len(zk.get(log_name) or [])

        ri = report.get("raw_intel") or {}
        for u in (ri.get("urls") or []):
            if isinstance(u, str):
                out_urls.append({"url": u, "source": "unknown",
                                 "_pcap": pcap, "_job": jid})
            else:
                out_urls.append({**u, "_pcap": pcap, "_job": jid})
        for b in (ri.get("base64s") or []):
            if isinstance(b, dict):
                out_base64s.append({**b, "_pcap": pcap, "_job": jid})
            else:
                out_base64s.append({"data": b, "_pcap": pcap, "_job": jid})

    # Top-100 high-risk IPs for the dashboard's Top-Threats strip.
    top_threat_ips = sorted(
        ip_dedup.values(),
        key=lambda p: int(p.get("risk_score") or 0),
        reverse=True,
    )[:100]

    # `_jobs()` rows often lack the `summary` block (it's enriched
    # lazily in /api/jobs via _load_summary). The reports we already
    # parsed above carry the canonical summary at report["summary"],
    # so use those directly instead of trusting the index row.
    sum_fields = ("total_ips_profiled", "high_risk_ips", "total_domains",
                  "suspicious_domains", "malicious_domains",
                  "suricata_alerts", "base64_blobs", "urls_extracted")
    summary = {f: 0 for f in sum_fields}
    summary["jobs_processed"] = len(day_jobs)
    for tup in results:
        if tup is None:
            continue
        _job, report = tup
        s = (report.get("summary") or {}) if isinstance(report, dict) else {}
        for f in sum_fields:
            summary[f] += int(s.get(f, 0) or 0)
    # `unique_ips` matches the de-duped IPs tab. Also alias it as
    # `total_ips` so renderMetrics in the dashboard (which reads
    # `d.total_ips`) gets the right value without a field rename.
    summary["unique_ips"] = len(ip_dedup)
    summary["total_ips"]  = summary["unique_ips"]

    return {
        "date":                day,
        "jobs":                day_jobs,
        "domain_intel":        out_domains,
        "suricata_alerts":     out_alerts,
        "raw_intel":           {"urls": out_urls, "base64s": out_base64s},
        "top_threat_ips":      top_threat_ips,
        "behaviour_breakdown": behaviour_breakdown,
        "zeek_counts":         zeek_counts,
        "summary":             summary,
        "_source":             "disk",
    }


@app.get("/api/day/<day>/aggregate")
def day_aggregate(day: str):
    """Return every operational section for one processing-day.

    Mirrors the Forensic tab's source-selection: tries Elasticsearch
    first (honeypipe-ops-* indices, filtered by job_id terms — no
    date axis), falls back to reading report.json files from disk
    when ES is unreachable or any query fails.
    """
    if not _DAY_RE.match(day):
        abort(400, description="day must be YYYY-MM-DD")
    day_jobs = _day_jobs(day)
    if not day_jobs:
        return jsonify(_empty_aggregate_response(day))

    es = _es_client()
    payload = None
    if es is not None:
        try:
            payload = _aggregate_from_es(es, day, day_jobs)
        except Exception as e:
            log.warning("day_aggregate ES failed (%s) — falling back to disk", e)
    if payload is None:
        payload = _aggregate_from_disk(day, day_jobs)

    # Make the Overview "IPs profiled" card match the IP Profiles tab:
    # expose the deduped ip_day rollup count (the page's unfiltered
    # total — one row per IP+behaviour) instead of the raw per-PCAP row
    # count. Absent when the day's rollup hasn't been built yet, in which
    # case the client falls back to total_ips.
    try:
        db = _index()
        if db.ip_day_has(day):
            payload.setdefault("summary", {})["ip_profile_count"] = db.ip_day_count(day)
    except Exception as e:                                       # noqa: BLE001
        log.debug("ip_day_count(%s) failed: %s", day, e)

    return jsonify(payload)


@app.get("/api/day/<day>/past-ips")
def day_past_ips(day: str):
    """Return the unique IP set seen in the N processing days
    immediately before *day* (excluding *day* itself).

    Used by the Threat IPs page's "🆕 New only" client-side filter.
    The payload is just `{ips: [...]}` — no docs, no fields, no
    metadata. Built from a single ES composite aggregation on the
    `ip` field.

    Query params:
      days=N   how many days back to look (1..90, default 7).
    """
    if not _DAY_RE.match(day):
        abort(400, description="day must be YYYY-MM-DD")
    try:
        n = int(request.args.get("days", "7"))
    except ValueError:
        n = 7
    n = max(1, min(n, 90))

    es = _es_client()
    if es is None:
        # Disk fallback would mean walking N × ~hundreds of report.json
        # files just to build the IP set — too slow. Return empty;
        # the client will log "filter disabled this load".
        return jsonify({"date": day, "days": n, "ips": [], "_source": "disk"})

    try:
        ips = sorted(_ips_seen_in_past_days(es, day, n))
    except Exception as e:
        log.warning("past-ips ES failed (%s) — returning empty", e)
        return jsonify({"date": day, "days": n, "ips": [], "_source": "error"})

    return jsonify({"date": day, "days": n, "ips": ips,
                    "_source": "elasticsearch"})


@app.get("/api/day/<day>/past-domains")
def day_past_domains(day: str):
    """Return the unique domain set seen in the N processing days
    immediately before *day* (excluding *day* itself).

    Used by the Domain Intelligence page's "🆕 New only" client-side
    filter. Payload is just `{domains: [...]}` (lowercased). Mirrors
    /api/day/<day>/past-ips.

    Query params:
      days=N   how many days back to look (1..90, default 7).
    """
    if not _DAY_RE.match(day):
        abort(400, description="day must be YYYY-MM-DD")
    try:
        n = int(request.args.get("days", "7"))
    except ValueError:
        n = 7
    n = max(1, min(n, 90))

    es = _es_client()
    if es is None:
        return jsonify({"date": day, "days": n, "domains": [], "_source": "disk"})

    try:
        domains = sorted(_domains_seen_in_past_days(es, day, n))
    except Exception as e:
        log.warning("past-domains ES failed (%s) — returning empty", e)
        return jsonify({"date": day, "days": n, "domains": [], "_source": "error"})

    return jsonify({"date": day, "days": n, "domains": domains,
                    "_source": "elasticsearch"})


@app.get("/api/day/<day>/past-urls")
def day_past_urls(day: str):
    """Return the unique URL set seen in the N processing days
    immediately before *day* (excluding *day* itself).

    Used by the URLs Extracted page's "🆕 New only" client-side filter.
    Payload is just `{urls: [...]}` (normalised: lowercased, trailing
    slashes stripped). Mirrors /api/day/<day>/past-domains.

    Query params:
      days=N   how many days back to look (1..90, default 7).
    """
    if not _DAY_RE.match(day):
        abort(400, description="day must be YYYY-MM-DD")
    try:
        n = int(request.args.get("days", "7"))
    except ValueError:
        n = 7
    n = max(1, min(n, 90))

    es = _es_client()
    if es is None:
        return jsonify({"date": day, "days": n, "urls": [], "_source": "disk"})

    try:
        urls = sorted(_urls_seen_in_past_days(es, day, n))
    except Exception as e:
        log.warning("past-urls ES failed (%s) — returning empty", e)
        return jsonify({"date": day, "days": n, "urls": [], "_source": "error"})

    return jsonify({"date": day, "days": n, "urls": urls,
                    "_source": "elasticsearch"})


@app.get("/api/case/<path:job_id>/card-stats")
def case_card_stats(job_id: str):
    """Extra per-case counts the Case Folders cards show lazily:
      • threat_ips_denoised — distinct IPs after the Hide-Noise filter
      • zeek_total          — total Zeek log rows (all 6 log types)
      • urls                — extracted-URL count (from the case summary)

    For a day case the figures span all child PCAPs; for a single-PCAP
    case just that job. Computed from Elasticsearch — returns nulls when
    ES is unavailable so the card falls back to its own summary.
    """
    job = next((j for j in _jobs() if j.get("job_id") == job_id), None)
    if job is None:
        abort(404, description="unknown case")
    jobs = _day_jobs(job_id) if job.get("case_type") == "day" else [job]
    job_ids = [j["job_id"] for j in jobs] or [job_id]
    urls = (job.get("summary") or {}).get("urls_extracted")

    es = _es_client()
    if es is None:
        return jsonify({"job_id": job_id, "threat_ips_denoised": None,
                        "zeek_total": None, "urls": urls, "_source": "disk"})

    out = {"job_id": job_id, "urls": urls, "_source": "elasticsearch"}
    try:
        out["threat_ips_denoised"] = _denoised_threat_ip_count(es, job_ids)
    except Exception as e:
        log.warning("card-stats threat count failed (%s)", e)
        out["threat_ips_denoised"] = None
    try:
        q = _es_terms_query(job_ids)
        total = 0
        for lt in ("conn", "dns", "http", "ssl", "smtp", "files"):
            c = es.count(index=f"{_OPS_ZEEK_PREFIX}{lt}-*",
                         body={"query": q}, ignore_unavailable=True)
            total += int(c.get("count", 0))
        out["zeek_total"] = total
    except Exception as e:
        log.warning("card-stats zeek count failed (%s)", e)
        out["zeek_total"] = None
    return jsonify(out)


# ── Heavy lazy endpoints: served only when the IPs / Zeek tabs are
# actually navigated to. The bulk /aggregate endpoint above skips
# these to keep the dashboard payload small.

@app.get("/api/day/<day>/ips")
def day_ips(day: str):
    """Return every de-duped IP profile for the day. One entry per IP,
    PCAP sources aggregated into `_pcaps`, counts summed. Tries ES
    first, falls back to disk.

    Query params:
      signal_only=1    — drop zero-signal IPs (risk=0 AND alerts=0).
                         Default off — the IP Profiles tab wants the
                         full dataset; the Threat IPs page does noise
                         filtering client-side. Use this opt-in flag
                         when you specifically want the small payload.

    The "🆕 New only" filter that drops IPs already seen in past N
    days is now a Threat-IPs-page client-side concern. See the
    /api/day/<day>/past-ips endpoint for the IP-set source.
    """
    if not _DAY_RE.match(day):
        abort(400, description="day must be YYYY-MM-DD")
    day_jobs = _day_jobs(day)
    if not day_jobs:
        return jsonify({"date": day, "ip_profiles": []})

    es = _es_client()
    if es is not None:
        try:
            return jsonify(_ips_from_es(es, day, day_jobs))
        except Exception as e:
            log.warning("day_ips ES failed (%s) — falling back to disk", e)
    return jsonify(_ips_from_disk(day, day_jobs))


# ── ip_day background builder ───────────────────────────────────────
# A single busy-day ip_day rebuild is ~14s — far too slow to run inside
# a request. When the IP Profiles page asks for a day that isn't rolled
# up yet (or forces a refresh), the rebuild is pushed onto a daemon
# thread and the client is told `building: true`; the dashboard shows an
# "indexing…" note and auto-retries until the rows land. Guarantees the
# endpoint itself always answers in well under the 3s budget.
_IP_DAY_BUILDS: set = set()
_IP_DAY_BUILDS_LOCK = threading.Lock()


def _trigger_ip_day_build(db, day: str) -> None:
    with _IP_DAY_BUILDS_LOCK:
        if day in _IP_DAY_BUILDS:
            return
        _IP_DAY_BUILDS.add(day)

    def _run():
        try:
            n = db.rebuild_ip_day_for(day)
            log.info("ip_day rebuilt for %s: %d rows", day, n)
        except Exception as e:                                   # noqa: BLE001
            log.warning("ip_day background build for %s failed: %s", day, e)
        finally:
            with _IP_DAY_BUILDS_LOCK:
                _IP_DAY_BUILDS.discard(day)

    threading.Thread(target=_run, daemon=True).start()


def _ip_day_building(day: str) -> bool:
    with _IP_DAY_BUILDS_LOCK:
        return day in _IP_DAY_BUILDS


@app.get("/api/day/<day>/ips/page")
def day_ips_page(day: str):
    """Server-paged IP Profiles for a day — backed by the ip_day rollup
    (analyzer/index_db.py) so a day's full 200K–750K IPs page in
    milliseconds instead of shipping the whole set to the browser.

    Query params:
      page         0-based page index (default 0)
      page_size    rows per page (default 200, max 1000)
      sort         risk_score|connection_count|alert_count|bytes_sent|
                   bytes_recv|pcap_count|ip|country|behaviour_class|last_seen
      dir          asc|desc (default desc)
      risk_min     minimum risk_score (default 0 = all)
      class        behaviour-class substring filter
      search       IP / behaviour substring
      signal_only  1 → drop zero-signal IPs (risk=0 AND alerts=0)

    Returns ``{day, page, page_size, total, rows}``. Each row is stamped
    with cloud_provider/category + a persistence block, exactly like the
    other IP endpoints, so the Hide-Noise tag and repeat-offender badge
    keep working on the visible page.
    """
    if not _DAY_RE.match(day):
        abort(400, description="day must be YYYY-MM-DD")
    try:
        page      = max(0, int(request.args.get("page", 0)))
        page_size = max(1, min(1000, int(request.args.get("page_size", 200))))
        risk_min  = max(0, int(request.args.get("risk_min", 0)))
    except ValueError:
        abort(400, description="page, page_size, risk_min must be integers")
    sort        = request.args.get("sort", "risk_score")
    direction   = request.args.get("dir", "desc")
    behaviour   = request.args.get("class") or None
    search      = request.args.get("search") or None
    signal_only = request.args.get("signal_only", "0") in ("1", "true", "yes")
    rebuild     = request.args.get("rebuild",     "0") in ("1", "true", "yes")

    db = _index()
    # Never build inline (a busy day is ~14s). If the day isn't rolled up
    # yet, or the caller forced a refresh (rebuild=1, the ↻ button), kick
    # the build onto a daemon thread; the client polls via `building`.
    has = db.ip_day_has(day)
    if rebuild or not has:
        _trigger_ip_day_build(db, day)
    if not has:
        # Nothing to serve yet — tell the UI we're indexing this day.
        return jsonify({
            "day": day, "page": page, "page_size": page_size,
            "total": 0, "rows": [], "building": True,
        })

    try:
        result = db.query_ip_day(
            day, page=page, page_size=page_size, sort=sort,
            direction=direction, risk_min=risk_min,
            behaviour_class=behaviour, search=search,
            signal_only=signal_only,
        )
    except Exception as e:                                       # noqa: BLE001
        log.warning("query_ip_day(%s) failed: %s", day, e)
        abort(500, description="IP page query failed")
    # A forced refresh serves the current (possibly stale) rows now and
    # flags that fresh ones are landing, so the UI can auto-refresh.
    result["building"] = _ip_day_building(day)

    # Stamp cloud + persistence on just this page's rows (≤page_size),
    # the same enrichment loadThreatIPs / day_ips apply.
    rows  = result.get("rows", [])
    cloud = CloudIPFilter.get()
    for r in rows:
        hit = cloud.lookup(r.get("ip", ""))
        r["cloud_provider"] = hit["provider"] if hit else ""
        r["cloud_cidr"]     = hit["cidr"]     if hit else ""
        r["cloud_category"] = hit["category"] if hit else ""
    _stamp_persistence(rows)
    return jsonify(result)


@app.get("/api/day/<day>/threat-ips/page")
def day_threat_ips_page(day: str):
    """Server-paged UNIQUE-IP Threat IPs for a day, backed by the SAME
    ip_day_unique rollup as IP Profiles — so every unique IP shown in IP
    Profiles is reachable here (no more signal_only / ES-vs-disk gaps).

    Query params: page, page_size, sort, dir, risk_min, search, plus
      hide_noise   1 (default) → drop cloud/scanner/zero-signal noise
                   (the 🛡 toggle); 0 → show everything
      hide_country drop one country (the 🇮🇳 Hide India toggle passes 'India')
      rebuild      1 → force a background rebuild of the day

    cloud_category is already stored in the rollup; persistence is
    stamped per page. Returns {…, rows, total, country_breakdown,
    building}.
    """
    if not _DAY_RE.match(day):
        abort(400, description="day must be YYYY-MM-DD")
    try:
        page      = max(0, int(request.args.get("page", 0)))
        page_size = max(1, min(1000, int(request.args.get("page_size", 200))))
        risk_min  = max(0, int(request.args.get("risk_min", 0)))
        new_only_days = max(0, min(int(request.args.get("new_only_days", 0)), 90))
    except ValueError:
        abort(400, description="page, page_size, risk_min, new_only_days must be integers")
    sort         = request.args.get("sort", "risk_score")
    direction    = request.args.get("dir", "desc")
    hide_noise   = request.args.get("hide_noise", "1") in ("1", "true", "yes")
    hide_country = request.args.get("hide_country") or None
    search       = request.args.get("search") or None
    rebuild      = request.args.get("rebuild", "0") in ("1", "true", "yes")

    db = _index()
    # Probe ip_day_UNIQUE specifically: a day can exist in ip_day but be
    # missing from ip_day_unique if ip_day was built by an earlier
    # version. rebuild_ip_day_for repopulates both, so this self-heals.
    has = db.ip_day_unique_has(day)
    if rebuild or not has:
        _trigger_ip_day_build(db, day)
    if not has:
        return jsonify({
            "day": day, "page": page, "page_size": page_size,
            "total": 0, "rows": [], "country_breakdown": [], "building": True,
        })

    try:
        result = db.query_threat_ips(
            day, page=page, page_size=page_size, sort=sort, direction=direction,
            risk_min=risk_min, hide_noise=hide_noise, hide_country=hide_country,
            search=search, new_only_days=new_only_days,
        )
    except Exception as e:                                       # noqa: BLE001
        log.warning("query_threat_ips(%s) failed: %s", day, e)
        abort(500, description="threat IP page query failed")
    result["building"] = _ip_day_building(day)
    _stamp_persistence(result.get("rows", []))   # cloud already in rollup
    _stamp_vt(result.get("rows", []))            # cached VirusTotal IP scores
    return jsonify(result)


@app.get("/api/day/<day>/threat-ips.csv")
def day_threat_ips_csv(day: str):
    """CSV of the day's Threat IPs honouring the SAME filters as
    /threat-ips/page (risk_min, hide_noise, hide_country, search,
    new_only_days, sort, dir). The 'Download CSV' button on the Threat IPs
    page used /api/export/ips.csv, which reads RAW ip_rows and ignores the
    Hide-Noise / search / "vs last N days" filters — so it dumped every IP.
    This streams the deduped ip_day_unique rows (same source as the page),
    page by page, so the download matches the on-screen filtered view."""
    if not _DAY_RE.match(day):
        abort(400, description="day must be YYYY-MM-DD")
    try:
        risk_min      = max(0, int(request.args.get("risk_min", 0)))
        new_only_days = max(0, min(int(request.args.get("new_only_days", 0)), 90))
    except ValueError:
        abort(400, description="risk_min, new_only_days must be integers")
    sort         = request.args.get("sort", "risk_score")
    direction    = request.args.get("dir", "desc")
    hide_noise   = request.args.get("hide_noise", "1") in ("1", "true", "yes")
    hide_country = request.args.get("hide_country") or None
    search       = request.args.get("search") or None

    db = _index()
    ipvt = _ip_vt()

    def _rows():
        page = 0
        while True:
            res = db.query_threat_ips(
                day, page=page, page_size=1000, sort=sort, direction=direction,
                risk_min=risk_min, hide_noise=hide_noise,
                hide_country=hide_country, search=search,
                new_only_days=new_only_days,
            )
            rows = res.get("rows", [])
            if not rows:
                break
            # VT Score column from the cache — same source as the page's
            # _stamp_vt, so the CSV's VT column matches what's on screen.
            scores = ipvt.get_cached([r.get("ip") for r in rows]) if ipvt else {}
            for r in rows:
                sc = scores.get(r.get("ip")) or {}
                r["vt_score"] = (f"{int(sc.get('malicious') or 0)}/{sc.get('total')}"
                                 if sc else "")
                r["_pcaps"] = f"{int(r.get('pcap_count') or 0)} PCAPs"
                yield r
            page += 1
            if page * 1000 >= (res.get("total") or 0):
                break

    fields = ["ip", "country", "city", "country_code", "asn", "org",
              "behaviour_class", "vt_score", "risk_score", "connection_count",
              "bytes_sent", "bytes_recv", "alert_count", "first_seen",
              "last_seen", "_pcaps"]
    return _streaming_csv_response(_rows(), fields, f"threat_ips_{day}.csv")


def _ips_from_disk(day, day_jobs) -> dict:
    """Disk-backed IPs implementation (fallback when ES is down)."""
    # Honour signal_only HERE too (the ES path does). Without it a busy
    # day's ~750K zero-signal IPs were all accumulated in memory on every
    # call — repeated dashboard refreshes during a batch (with ES
    # circuit-breaking so this fallback ran every time) ballooned api.py
    # to ~19 GB and got it OOM-killed. A hard cap is the last-resort guard.
    signal_only = request.args.get("signal_only", "0") in ("1", "true", "yes")
    _IP_CAP = 250_000
    truncated = False

    def _read(job):
        try:
            return (job, _load_report(job["job_id"]))
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=16) as exe:
        results = list(exe.map(_read, day_jobs))

    ip_dedup: dict[str, dict] = {}
    for tup in results:
        if tup is None:
            continue
        job, report = tup
        jid  = job["job_id"]
        pcap = Path(job.get("pcap") or jid).name
        for ip in (report.get("ip_profiles") or []):
            k = ip.get("ip")
            if not k:
                continue
            # Drop zero-signal occurrences when asked (matches ES path);
            # an IP with signal in any PCAP still survives.
            if signal_only and int(ip.get("risk_score") or 0) == 0 \
                    and int(ip.get("alert_count") or 0) == 0:
                continue
            entry = ip_dedup.get(k)
            if entry is None and len(ip_dedup) >= _IP_CAP:
                truncated = True
                continue   # safety cap: never let one request pin >250K IPs
            if entry is None:
                ip_dedup[k] = {
                    **ip, "_job": jid, "_pcap": pcap,
                    "_pcaps": [pcap],
                    "connection_count": int(ip.get("connection_count") or 0),
                    "bytes_sent":       int(ip.get("bytes_sent") or 0),
                    "bytes_recv":       int(ip.get("bytes_recv") or 0),
                    "alert_count":      int(ip.get("alert_count") or 0),
                }
            else:
                entry["_pcaps"].append(pcap)
                entry["connection_count"] += int(ip.get("connection_count") or 0)
                entry["bytes_sent"]       += int(ip.get("bytes_sent") or 0)
                entry["bytes_recv"]       += int(ip.get("bytes_recv") or 0)
                entry["alert_count"]      += int(ip.get("alert_count") or 0)
                if int(ip.get("risk_score") or 0) > int(entry.get("risk_score") or 0):
                    saved = {"_pcaps": entry["_pcaps"],
                             "connection_count": entry["connection_count"],
                             "bytes_sent":       entry["bytes_sent"],
                             "bytes_recv":       entry["bytes_recv"],
                             "alert_count":      entry["alert_count"]}
                    entry.update(ip)
                    entry.update(saved)
                    entry["_job"]  = jid
                    entry["_pcap"] = pcap

    if truncated:
        log.warning("day_ips disk: %s hit the %d-IP cap — response truncated",
                    day, _IP_CAP)
    return {"date": day, "ip_profiles": list(ip_dedup.values()),
            "_source": "disk", "truncated": truncated}


def _ips_from_es(es, day, day_jobs) -> dict:
    """ES-backed IPs.

    Default behaviour now returns RAW per-PCAP rows — one document per
    (IP, PCAP) pair, mirroring the legacy /api/jobs/<id> fan-out. The
    IP Profiles tab expects this shape: each connection appears as its
    own row with its own PCAP source. The Threat IPs page dedupes
    these raw rows client-side in loadThreatIPs() to produce one row
    per IP, so a single endpoint serves both.

    Query params:
      signal_only=1   drop docs with risk=0 AND alert_count=0 at the
                       ES query level. Useful for fast triage runs.
      dedup=1         opt back into the server-side composite
                       aggregation (one row per unique IP, summed
                       counters). Kept for callers that explicitly
                       want a deduped view; the dashboard does not
                       use it.

    Heavy per-doc fields (ports_targeted, raw_behaviour_signals,
    suricata_signatures) are dropped from the wire to keep the
    payload bounded on dense days — the table never renders them,
    and the drawer can fetch full detail per-job on demand.
    """
    job_ids = [j["job_id"] for j in day_jobs]
    jid_to_pcap = {
        j["job_id"]: Path(j.get("pcap") or j["job_id"]).name for j in day_jobs
    }
    signal_only = request.args.get("signal_only", "0") in ("1", "true", "yes")
    dedup       = request.args.get("dedup",       "0") in ("1", "true", "yes")
    if signal_only:
        q = {"bool": {
            "filter": [{"terms": {"job_id": job_ids}}],
            "should": [
                {"range": {"risk_score":  {"gt": 0}}},
                {"range": {"alert_count": {"gt": 0}}},
            ],
            "minimum_should_match": 1,
        }}
    else:
        q = _es_terms_query(job_ids)

    # ── Raw per-PCAP rows (default) ─────────────────────────────
    if not dedup:
        # Only the fields the IP Profiles table + drawer actually
        # render. Drops ports_targeted (1.4 KB/doc),
        # raw_behaviour_signals, suricata_signatures (~200 B each)
        # → wire payload roughly 4× smaller than full _source.
        slim_fields = [
            "ip", "country", "country_code", "city", "asn", "org",
            "behaviour_class", "risk_score", "direction",
            "connection_count", "bytes_sent", "bytes_recv", "alert_count",
            "first_seen", "last_seen", "protocols", "services",
            "cloud_provider", "cloud_category", "cloud_cidr",
            "scanner_subnet_24", "scanner_subnet_16", "scanner_subnet_8",
            "persistence", "job_id", "@timestamp", "pcap",
            # Beacon detector (analyzer/beacon_detector.py)
            "beacon", "beacon_dst", "beacon_dst_port", "beacon_interval_s",
            "beacon_jitter_pct", "beacon_packets", "beacon_confidence",
            "beacon_fft_peak",
            # HASSH (analyzer/hassh_analyzer.py)
            "ssh_hassh", "ssh_client", "ssh_hassh_known_bad",
            "ssh_hassh_widespread", "ssh_hassh_pcap_count",
            "ssh_hassh_asn_count",
        ]
        profiles: list[dict] = []
        search_after = None
        PAGE = 10000
        while True:
            body = {
                "query":   q,
                "size":    PAGE,
                "_source": slim_fields,
                # _doc sort is the fastest deterministic order ES can
                # produce — no per-doc field reads, no scoring.
                "sort":    [{"_doc": "asc"}],
            }
            if search_after:
                body["search_after"] = search_after
            resp = es.search(index=_OPS_IPS_INDEX, body=body,
                             ignore_unavailable=True)
            hits = resp.get("hits", {}).get("hits", [])
            if not hits:
                break
            for h in hits:
                src = dict(h["_source"])
                src["_job"]  = src.get("job_id")
                src["_pcap"] = jid_to_pcap.get(src.get("job_id"), "")
                profiles.append(src)
            if len(hits) < PAGE:
                break
            search_after = hits[-1].get("sort")
            if not search_after:
                break

        return {"date": day, "ip_profiles": profiles,
                "_source": "elasticsearch", "_shape": "raw_per_pcap"}

    # ── Deduped view via composite aggregation (opt-in) ─────────
    profiles = []
    after_key = None
    BUCKET_PAGE = 5000
    while True:
        composite = {
            "size": BUCKET_PAGE,
            "sources": [{"ip": {"terms": {"field": "ip"}}}],
        }
        if after_key:
            composite["after"] = after_key
        body = {
            "size": 0,
            "query": q,
            "aggs": {
                "by_ip": {
                    "composite": composite,
                    "aggs": {
                        "best": {"top_hits": {
                            "size": 1,
                            "sort": [{"risk_score": "desc"}],
                        }},
                        "total_conn":   {"sum": {"field": "connection_count"}},
                        "total_alerts": {"sum": {"field": "alert_count"}},
                        "total_sent":   {"sum": {"field": "bytes_sent"}},
                        "total_recv":   {"sum": {"field": "bytes_recv"}},
                        "jobs_seen":    {"terms": {"field": "job_id",
                                                   "size": 500}},
                    },
                },
            },
        }
        resp = es.search(index=_OPS_IPS_INDEX, body=body,
                         ignore_unavailable=True)
        agg = resp.get("aggregations", {}).get("by_ip", {})
        buckets = agg.get("buckets", [])
        if not buckets:
            break

        for b in buckets:
            hits = b["best"]["hits"]["hits"]
            if not hits:
                continue
            src = dict(hits[0]["_source"])
            seen_jids = [tb["key"] for tb in b.get("jobs_seen", {}).get("buckets", [])]
            pcaps = [jid_to_pcap.get(jid, jid) for jid in seen_jids]
            profiles.append({
                **src,
                "_job":             src.get("job_id"),
                "_pcap":            jid_to_pcap.get(src.get("job_id"), ""),
                "_pcaps":           pcaps,
                "connection_count": int(b["total_conn"]["value"] or 0),
                "alert_count":      int(b["total_alerts"]["value"] or 0),
                "bytes_sent":       int(b["total_sent"]["value"] or 0),
                "bytes_recv":       int(b["total_recv"]["value"] or 0),
            })

        after_key = agg.get("after_key")
        if not after_key:
            break

    return {"date": day, "ip_profiles": profiles,
            "_source": "elasticsearch", "_shape": "deduped"}


@app.get("/api/day/<day>/zeek")
def day_zeek(day: str):
    """Return all Zeek logs for the day, grouped by log name. Tries
    ES first, falls back to disk."""
    if not _DAY_RE.match(day):
        abort(400, description="day must be YYYY-MM-DD")
    day_jobs = _day_jobs(day)
    if not day_jobs:
        return jsonify({"date": day, "zeek": {"conn.log": [], "dns.log": [],
                                              "http.log": [], "ssl.log": [],
                                              "smtp.log": [], "files.log": []}})

    es = _es_client()
    if es is not None:
        try:
            return jsonify(_zeek_from_es(es, day, day_jobs))
        except Exception as e:
            log.warning("day_zeek ES failed (%s) — falling back to disk", e)
    return jsonify(_zeek_from_disk(day, day_jobs))


def _zeek_from_es(es, day, day_jobs) -> dict:
    """Fetch ALL Zeek rows for the day across the six log indices.
    The previous `size=10000` cap was silently dropping rows on busy
    days (the badge said e.g. 996k but the section only loaded 28k);
    we now paginate via search_after and field-trim each doc to keep
    the wire payload bounded."""
    job_ids = [j["job_id"] for j in day_jobs]
    jid_to_pcap = {
        j["job_id"]: Path(j.get("pcap") or j["job_id"]).name for j in day_jobs
    }
    q = _es_terms_query(job_ids)

    # Project only the fields each per-log-type table actually
    # renders (see _ZEEK_COLS in dashboard.html). conn.log is the
    # biggest one — these projections cut wire weight by 4-6× per
    # doc, which is the difference between a 200 MB and 1 GB payload
    # on heavy days.
    zeek_fields = {
        "conn.log":  ["ts", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                      "proto", "service", "duration", "orig_bytes",
                      "resp_bytes", "conn_state", "history", "job_id"],
        "dns.log":   ["ts", "id.orig_h", "id.resp_h", "proto", "query",
                      "qtype_name", "rcode_name", "answers", "job_id"],
        "http.log":  ["ts", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                      "method", "host", "uri", "user_agent",
                      "status_code", "job_id"],
        "ssl.log":   ["ts", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                      "version", "cipher", "server_name", "ja3", "ja3s",
                      "job_id"],
        "smtp.log":  ["ts", "id.orig_h", "id.resp_h", "helo", "mailfrom",
                      "rcptto", "subject", "user_agent", "job_id"],
        # Zeek 5+ writes files.log with id.orig_h / id.resp_h instead
        # of tx_hosts / rx_hosts. Project BOTH so the renderer's
        # tx_hosts/rx_hosts fallback (in _zeekCell) can resolve the
        # Source IP / Dest IP columns regardless of which Zeek
        # version produced the log.
        #
        # file_intel-enriched fields (malware_family, vt_detections,
        # vt_total_engines, first_submission, intel_source) are passed
        # through so the dashboard can render the 🦠 IOC badge.
        # They're only present on rows the enricher matched.
        "files.log": ["ts", "tx_hosts", "rx_hosts",
                      "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                      "filename", "seen_bytes",
                      "md5", "sha1", "sha256", "mime_type", "source",
                      "extracted", "job_id",
                      "malware_family", "vt_detections", "vt_total_engines",
                      "first_submission", "intel_source"],
    }

    # Per-log display cap. A single busy day holds millions of conn.log
    # rows (2.6M on 2026-06-03); shipping them all is a multi-hundred-MB
    # response that hangs both the Flask worker and the browser table.
    # The tab can't render millions of rows anyway — cap to a bounded set
    # and flag truncation so the analyst knows to use the Forensic tab
    # (which paginates server-side) for a full conn-level hunt.
    ZEEK_DISPLAY_CAP = 10000

    out: dict[str, list] = {n: [] for n in zeek_fields}
    truncated: dict[str, bool] = {}
    for log_name, fields in zeek_fields.items():
        log_type = log_name.split(".")[0]
        # files.log: ES-level filter so we don't ship anonymous HTTP
        # response bodies. Only rows with a real filename (the
        # attacker-delivered binaries like `exiles.exe` / `arm5.bin`
        # / `kpot.x86`) are returned. Drops ~97% of files docs on
        # this dataset.
        log_query = q
        if log_name == "files.log":
            # Surface a row when EITHER:
            #   (a) it has a real filename — the attacker-delivered
            #       binaries we always wanted to keep (exiles.exe,
            #       arm5.bin, kpot.x86 etc.), OR
            #   (b) file_intel matched its hash against VT/MISP — even
            #       anonymous HTTP-body extractions count when the hash
            #       is malware. Without this we were silently dropping
            #       every malicious file an attacker shipped without a
            #       Content-Disposition header (which is most of them).
            log_query = {"bool": {
                "filter": [{"terms": {"job_id": job_ids}}],
                "should": [
                    {"wildcard": {"filename": "?*"}},
                    {"range": {"vt_detections": {"gt": 0}}},
                    {"exists": {"field": "malware_family"}},
                ],
                "minimum_should_match": 1,
            }}
        try:
            docs = _es_scan_all(
                es,
                index=f"{_OPS_ZEEK_PREFIX}{log_type}-*",
                query=log_query,
                source_fields=fields,
                max_docs=ZEEK_DISPLAY_CAP,
            )
        except Exception as e:
            # One log type missing shouldn't kill the whole response.
            log.warning("zeek %s ES scan failed: %s", log_name, e)
            continue
        truncated[log_name] = len(docs) >= ZEEK_DISPLAY_CAP
        for src in docs:
            src = dict(src)
            src["_pcap"]   = jid_to_pcap.get(src.get("job_id"), "")
            src["_job_id"] = src.get("job_id")
            out[log_name].append(src)

    return {"date": day, "zeek": out, "_source": "elasticsearch",
            "_truncated": truncated, "_display_cap": ZEEK_DISPLAY_CAP}


def _zeek_from_disk(day, day_jobs) -> dict:
    """Disk-backed Zeek fallback."""
    def _read(job):
        try:
            return (job, _load_report(job["job_id"]))
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=16) as exe:
        results = list(exe.map(_read, day_jobs))

    out = {"conn.log": [], "dns.log": [], "http.log": [],
           "ssl.log": [], "smtp.log": [], "files.log": []}
    for tup in results:
        if tup is None:
            continue
        job, report = tup
        jid  = job["job_id"]
        pcap = Path(job.get("pcap") or jid).name
        zk   = report.get("zeek") or {}
        for log_name in out:
            for row in (zk.get(log_name) or []):
                # files.log: skip anonymous HTTP response bodies —
                # only keep attacker-delivered files (those with a
                # real filename). Same filter the ES path applies.
                if log_name == "files.log":
                    if not (row.get("filename") or "").strip():
                        continue
                out[log_name].append({**row, "_pcap": pcap, "_job_id": jid})

    return {"date": day, "zeek": out, "_source": "disk"}


# ── Triage ZIP export ───────────────────────────────────────────
# /api/day/<DATE>/triage.zip bundles four CSVs the analyst usually
# wants together for downstream reporting:
#   threat_ips.csv   - deduped IPs after the dashboard's noise filter
#   domains.csv      - deduped classified domains
#   urls.csv         - deduped extracted URLs
#   file_hashes.csv  - Zeek files.log entries with md5/sha1/sha256
# Each is a self-contained CSV with a clean header row, zipped in
# memory and streamed back with a date-stamped filename.

_NOISE_CATEGORIES = ["trusted_infra", "cloud", "cdn", "dns", "bot",
                     "scanner", "threat_intel", "monitor", "tor",
                     "public_sector"]


def _triage_threat_ips(es, day_jobs):
    """Deduped IPs with the dashboard's Hide-Noise filter applied at
    the ES query level — same rule set the Threat IPs page uses:
    cloud_category in noise list, any scanner_subnet flag, or
    zero-signal (risk=0 AND alert_count=0) → drop."""
    job_ids = [j["job_id"] for j in day_jobs]
    jid_to_pcap = {
        j["job_id"]: Path(j.get("pcap") or j["job_id"]).name for j in day_jobs
    }
    q = {"bool": {
        "filter": [{"terms": {"job_id": job_ids}}],
        "must_not": [
            {"terms": {"cloud_category": _NOISE_CATEGORIES}},
            {"term": {"scanner_subnet_24": True}},
            {"term": {"scanner_subnet_16": True}},
            {"term": {"scanner_subnet_8": True}},
            {"bool": {"must": [
                {"term": {"risk_score": 0}},
                {"term": {"alert_count": 0}},
            ]}},
        ],
    }}

    ip_dedup: dict[str, dict] = {}
    after_key = None
    while True:
        composite = {"size": 5000,
                     "sources": [{"ip": {"terms": {"field": "ip"}}}]}
        if after_key:
            composite["after"] = after_key
        body = {
            "size": 0,
            "query": q,
            "aggs": {
                "by_ip": {
                    "composite": composite,
                    "aggs": {
                        "best": {"top_hits": {
                            "size": 1,
                            "sort": [{"risk_score": "desc"}],
                        }},
                        "total_conn":   {"sum": {"field": "connection_count"}},
                        "total_alerts": {"sum": {"field": "alert_count"}},
                        "total_sent":   {"sum": {"field": "bytes_sent"}},
                        "total_recv":   {"sum": {"field": "bytes_recv"}},
                        "jobs_seen":    {"terms": {"field": "job_id",
                                                   "size": 500}},
                    },
                },
            },
        }
        resp = es.search(index=_OPS_IPS_INDEX, body=body,
                         ignore_unavailable=True)
        agg = resp.get("aggregations", {}).get("by_ip", {})
        buckets = agg.get("buckets", [])
        if not buckets:
            break
        for b in buckets:
            hits = b["best"]["hits"]["hits"]
            if not hits:
                continue
            src = dict(hits[0]["_source"])
            jids = [tb["key"] for tb in b.get("jobs_seen", {}).get("buckets", [])]
            pcaps = sorted({jid_to_pcap.get(jid, jid) for jid in jids})
            ip_dedup[src.get("ip")] = {
                **src,
                "_pcaps":           pcaps,
                "connection_count": int(b["total_conn"]["value"] or 0),
                "alert_count":      int(b["total_alerts"]["value"] or 0),
                "bytes_sent":       int(b["total_sent"]["value"] or 0),
                "bytes_recv":       int(b["total_recv"]["value"] or 0),
            }
        after_key = agg.get("after_key")
        if not after_key:
            break
    # Sort by risk_score desc for a useful CSV ordering.
    return sorted(ip_dedup.values(),
                  key=lambda p: int(p.get("risk_score") or 0),
                  reverse=True)


def _triage_threat_ips_filtered(db, days, ipvt, *, new_only_days=14, vt_min=5):
    """Threat IPs for the triage CSV — matches the dashboard's Threat IPs
    view, then applies the VT-benign rule the operator asked for:

      1. Hide-Noise + "vs last N days" (new_only_days) via the SAME
         ip_day_unique rollup + query_threat_ips() the dashboard uses, so
         the CSV set equals what's on screen.
      2. BENIGN / Unknown IPs are kept ONLY when their VirusTotal malicious
         count is > *vt_min* (default 5). Already-classified threat IPs are
         always kept. Kept benign IPs are relabelled "Malicious (VT)" so the
         Behaviour column reflects why they survived (mirrors the dashboard's
         VT reclassification, where malicious ≥ 4 → Malicious (VT)).

    Deduped by IP across the day range (highest risk wins). VT scores come
    from the cache only (no live calls) — the dashboard's auto-VT pre-warms
    it for exactly this filtered set.
    """
    merged: dict[str, dict] = {}
    for d in days:
        page = 0
        while True:
            res = db.query_threat_ips(
                d, page=page, page_size=1000, sort="risk_score",
                direction="desc", hide_noise=True, new_only_days=new_only_days,
            )
            rows = res.get("rows", [])
            for r in rows:
                ip = r.get("ip")
                if not ip:
                    continue
                # ip_day_unique stores pcap_count; the CSV column is _pcaps.
                r = {**r, "_pcaps": [f"{int(r.get('pcap_count') or 0)} PCAPs"]}
                prev = merged.get(ip)
                if prev is None or int(r.get("risk_score") or 0) > int(prev.get("risk_score") or 0):
                    merged[ip] = r
            total = res.get("total") or 0
            page += 1
            if not rows or page * 1000 >= total:
                break

    scores = ipvt.get_cached(list(merged.keys())) if ipvt else {}
    out = []
    for ip, r in merged.items():
        beh = (r.get("behaviour_class") or "").strip().lower()
        is_benign = (not beh) or ("benign" in beh) or ("unknown" in beh)
        sc = scores.get(ip) or {}
        mal = int(sc.get("malicious") or 0)
        if is_benign:
            if mal <= vt_min:
                continue                      # weak/unknown benign IP → drop
            r = {**r, "behaviour_class": "Malicious (VT)"}
        # Surface the VT score so the analyst sees why each IP is here.
        r["vt_score"] = f"{mal}/{sc.get('total')}" if sc else ""
        out.append(r)
    out.sort(key=lambda p: int(p.get("risk_score") or 0), reverse=True)
    return out


def _denoised_threat_ip_count(es, job_ids) -> int:
    """Count distinct IPs left after the dashboard's Hide-Noise filter —
    the same must_not rule set as :func:`_triage_threat_ips` (cloud/CDN/
    scanner-subnet/zero-signal dropped) — but via a single cardinality
    aggregation rather than paginating full records. Used by the case-card
    "Threat IPs" stat, so it must stay cheap."""
    q = {"bool": {
        "filter": [{"terms": {"job_id": job_ids}}],
        "must_not": [
            {"terms": {"cloud_category": _NOISE_CATEGORIES}},
            {"term": {"scanner_subnet_24": True}},
            {"term": {"scanner_subnet_16": True}},
            {"term": {"scanner_subnet_8": True}},
            {"bool": {"must": [
                {"term": {"risk_score": 0}},
                {"term": {"alert_count": 0}},
            ]}},
        ],
    }}
    body = {"size": 0, "query": q,
            "aggs": {"u": {"cardinality": {"field": "ip",
                                           "precision_threshold": 40000}}}}
    resp = es.search(index=_OPS_IPS_INDEX, body=body, ignore_unavailable=True)
    return int(resp.get("aggregations", {}).get("u", {}).get("value", 0))


def _triage_domains(es, day_jobs):
    """Deduped domains by lowercase name. Label promotes to SUSPICIOUS
    if any per-PCAP row is SUSPICIOUS (matches client dedup)."""
    job_ids = [j["job_id"] for j in day_jobs]
    jid_to_pcap = {
        j["job_id"]: Path(j.get("pcap") or j["job_id"]).name for j in day_jobs
    }
    raw = _es_scan_all(es, _OPS_DOMAINS_IDX, _es_terms_query(job_ids))
    by_name: dict[str, dict] = {}
    for d in raw:
        name = (d.get("domain") or "").strip().lower()
        if not name:
            continue
        label = (d.get("label") or "").upper()
        risk  = int(d.get("risk_score") or 0)
        conf  = float(d.get("confidence") or 0)
        flags = d.get("flags") or []
        pcap  = jid_to_pcap.get(d.get("job_id"))
        agg = by_name.get(name)
        if agg is None:
            agg = {"domain": d.get("domain") or name,
                   "label": label, "risk_score": risk,
                   "confidence": conf,
                   "_flags": set(flags), "_pcaps": set()}
            by_name[name] = agg
        else:
            if label == "SUSPICIOUS":
                agg["label"] = "SUSPICIOUS"
            if risk > agg["risk_score"]:
                agg["risk_score"] = risk
            if conf > agg["confidence"]:
                agg["confidence"] = conf
            for f in flags:
                agg["_flags"].add(f)
        if pcap:
            agg["_pcaps"].add(pcap)
    out = []
    for v in by_name.values():
        v["flags"]  = sorted(v.pop("_flags"))
        v["_pcaps"] = sorted(v.pop("_pcaps"))
        out.append(v)
    out.sort(key=lambda d: int(d.get("risk_score") or 0), reverse=True)
    return out


def _triage_urls(es, day_jobs):
    """Deduped URLs by lowercase-trimmed key. Sources and PCAPs unioned."""
    job_ids = [j["job_id"] for j in day_jobs]
    jid_to_pcap = {
        j["job_id"]: Path(j.get("pcap") or j["job_id"]).name for j in day_jobs
    }
    raw = _es_scan_all(es, _OPS_URLS_IDX, _es_terms_query(job_ids))
    by_url: dict[str, dict] = {}
    for u in raw:
        key = (u.get("url") or "").strip().lower().rstrip("/")
        if not key:
            continue
        agg = by_url.get(key)
        if agg is None:
            agg = {"url": u.get("url"), "_sources": set(),
                   "count": 0, "_pcaps": set()}
            by_url[key] = agg
        src = u.get("source")
        if src:
            agg["_sources"].add(src)
        agg["count"] += int(u.get("count") or 1)
        jid = u.get("job_id")
        if jid:
            pcap = jid_to_pcap.get(jid)
            if pcap:
                agg["_pcaps"].add(pcap)
    out = []
    for v in by_url.values():
        v["sources"] = sorted(v.pop("_sources"))
        v["_pcaps"]  = sorted(v.pop("_pcaps"))
        out.append(v)
    out.sort(key=lambda u: int(u.get("count") or 0), reverse=True)
    return out


def _triage_file_hashes(es, day_jobs):
    """Zeek files.log entries collapsed to **one row per unique file**
    (keyed by sha256, falling back to md5 then sha1).

    Each output row represents one distinct binary the honeypot saw
    delivered, regardless of how many attacker IPs delivered it or
    how many times. Aggregated fields:
      - Filenames     : all aliases the file was named under
      - MIME Type     : first-seen MIME
      - Bytes Seen    : file size (consistent across deliveries)
      - md5/sha1/sha256
      - Source IPs    : every attacker IP that delivered this hash
      - Dest IPs      : every honeypot interface that received it
      - First / Last Seen : earliest and latest timestamps
      - Times Seen    : delivery count
      - PCAPs         : every PCAP that captured the delivery

    Only files with a real filename are included — Zeek also
    fingerprints anonymous HTTP-response bodies but those aren't
    useful IOCs.
    """
    job_ids = [j["job_id"] for j in day_jobs]
    jid_to_pcap = {
        j["job_id"]: Path(j.get("pcap") or j["job_id"]).name for j in day_jobs
    }
    fields = ["ts", "id.orig_h", "id.resp_h", "tx_hosts", "rx_hosts",
              "filename", "mime_type", "seen_bytes", "total_bytes",
              "source", "md5", "sha1", "sha256", "job_id", "extracted"]
    q = {"bool": {
        "filter": [
            {"terms": {"job_id": job_ids}},
            {"wildcard": {"filename": "?*"}},
        ]
    }}
    raw = _es_scan_all(es, f"{_OPS_ZEEK_PREFIX}files-*", q,
                       source_fields=fields)

    # Dedup by sha256 (preferred), md5, sha1 — whichever exists. Falls
    # back to the filename if no hash present (rare but possible).
    by_hash: dict[str, dict] = {}
    for f in raw:
        key = (f.get("sha256") or f.get("md5") or f.get("sha1")
               or f.get("filename") or "")
        if not key:
            continue
        src_ip = f.get("id.orig_h")
        if not src_ip:
            tx = f.get("tx_hosts") or []
            src_ip = tx[0] if isinstance(tx, list) and tx else None
        dst_ip = f.get("id.resp_h")
        if not dst_ip:
            rx = f.get("rx_hosts") or []
            dst_ip = rx[0] if isinstance(rx, list) and rx else None
        ts   = f.get("ts") or ""
        agg = by_hash.get(key)
        if agg is None:
            agg = {
                "md5":         f.get("md5") or "",
                "sha1":        f.get("sha1") or "",
                "sha256":      f.get("sha256") or "",
                "mime_type":   f.get("mime_type") or "",
                "seen_bytes":  f.get("seen_bytes") or f.get("total_bytes") or 0,
                "_filenames":  set(),
                "_source_ips": set(),
                "_dest_ips":   set(),
                "_pcaps":      set(),
                "first_seen":  ts or None,
                "last_seen":   ts or None,
                "times_seen":  0,
                # First delivery whose extracted file is on disk gives us a
                # (job_id, on-disk name) pair to build a download link.
                "_dl_job":     None,
                "_dl_name":    None,
            }
            by_hash[key] = agg
        agg["times_seen"] += 1
        ex = f.get("extracted")
        if ex and not agg["_dl_name"]:
            agg["_dl_name"] = ex
            agg["_dl_job"]  = f.get("job_id")
        if f.get("filename"):  agg["_filenames"].add(f["filename"])
        if src_ip:             agg["_source_ips"].add(src_ip)
        if dst_ip:             agg["_dest_ips"].add(dst_ip)
        pcap = jid_to_pcap.get(f.get("job_id"))
        if pcap:               agg["_pcaps"].add(pcap)
        if ts:
            if not agg["first_seen"] or ts < agg["first_seen"]:
                agg["first_seen"] = ts
            if not agg["last_seen"]  or ts > agg["last_seen"]:
                agg["last_seen"]  = ts

    out = []
    for v in by_hash.values():
        out.append({
            "filename":    ", ".join(sorted(v.pop("_filenames"))),
            "mime_type":   v["mime_type"],
            "seen_bytes":  v["seen_bytes"],
            "md5":         v["md5"],
            "sha1":        v["sha1"],
            "sha256":      v["sha256"],
            "source_ips":  ", ".join(sorted(v.pop("_source_ips"))),
            "dest_ips":    ", ".join(sorted(v.pop("_dest_ips"))),
            "first_seen":  v["first_seen"] or "",
            "last_seen":   v["last_seen"]  or "",
            "times_seen":  v["times_seen"],
            "pcaps":       ", ".join(sorted(v.pop("_pcaps"))),
            "dl_job":      v.get("_dl_job") or "",
            "dl_name":     v.get("_dl_name") or "",
        })
    # Sort by times_seen desc so the most-distributed malware floats
    # to the top — usually what an analyst wants to triage first.
    out.sort(key=lambda r: int(r.get("times_seen") or 0), reverse=True)
    return out


def _csv_blob(rows: list[dict], columns: list[tuple[str, str]]) -> str:
    """Render *rows* to a CSV string. *columns* is a list of
    (source_key, header_label) tuples. Lists are joined with ', ';
    None becomes empty string.

    Values are sanitised — embedded newlines / carriage returns and
    NUL bytes are stripped before writing so the CSV writer never
    has to fall back to escapechar logic (which can raise
    `_csv.Error: need to escape, but no escapechar set` when URL
    payloads contain unusual control characters).
    """
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_ALL,
                   lineterminator="\n", escapechar="\\")

    def _clean(x: object) -> str:
        if x is None:
            return ""
        if isinstance(x, (list, tuple, set)):
            s = ", ".join(_clean(i) for i in x)
        elif isinstance(x, dict):
            s = json.dumps(x, ensure_ascii=False, separators=(",", ":"))
        else:
            s = str(x)
        return s.replace("\r", " ").replace("\n", " ").replace("\x00", "")

    def _cell(x: object) -> str:
        # Excel/locale guard: wrap IPv4-shaped values as ="x.x.x.x" so
        # viewers that treat '.' as a thousands separator don't strip the
        # dots from 3-3-3-3 IPs (45.156.129.117 → 45156129117). Mirrors
        # _csv_cell (API export) + _csvCell (client) so every CSV is safe.
        s = _clean(x)
        return f'="{s}"' if _IPV4_SHAPE_RE.match(s) else s

    w.writerow([label for _, label in columns])
    for row in rows:
        w.writerow([_cell(row.get(key, "")) for key, _ in columns])
    return buf.getvalue()


def _days_in_range(from_day: str, to_day: str) -> list[str]:
    """Inclusive list of YYYY-MM-DD strings from *from_day* to *to_day*
    (swapped if reversed). Capped at 366 days as a sanity guard."""
    from datetime import datetime, timedelta
    a = datetime.strptime(from_day, "%Y-%m-%d")
    b = datetime.strptime(to_day, "%Y-%m-%d")
    if b < a:
        a, b = b, a
    out, cur = [], a
    while cur <= b and len(out) < 366:
        out.append(cur.strftime("%Y-%m-%d"))
        cur += timedelta(days=1)
    return out


def _file_hashes_html(rows: list[dict], span: str) -> str:
    """Standalone HTML view of file_hashes where the filename is a real
    clickable link to the download endpoint (same as the Zeek Files tab)
    and the SHA256 links out to VirusTotal. Lets an analyst pull samples
    by click — something a flat CSV can't do."""
    from html import escape as _e

    def cell_files(r):
        names = _e(r.get("filename") or "—")
        dl = r.get("download") or ""
        return f'<a href="{_e(dl)}" title="Download sample">{names}</a>' if dl else names

    def cell_sha(r):
        sha = r.get("sha256") or ""
        if not sha:
            return _e(r.get("md5") or r.get("sha1") or "—")
        return (f'<a href="https://www.virustotal.com/gui/file/{_e(sha)}" '
                f'target="_blank" rel="noopener">{_e(sha)}</a>')

    body = "\n".join(
        "<tr>"
        f"<td class=fn>{cell_files(r)}</td>"
        f"<td>{_e(str(r.get('mime_type') or '—'))}</td>"
        f"<td class=num>{_e(str(r.get('seen_bytes') or 0))}</td>"
        f"<td class=mono>{cell_sha(r)}</td>"
        f"<td class=mono>{_e(str(r.get('source_ips') or '—'))}</td>"
        f"<td class=num>{_e(str(r.get('times_seen') or 0))}</td>"
        f"<td>{_e(str(r.get('first_seen') or '—'))}</td>"
        "</tr>"
        for r in rows
    )
    return f"""<!DOCTYPE html><html><head><meta charset=utf-8>
<title>HoneyPipe file hashes — {_e(span)}</title>
<style>
 body{{background:#0f0f12;color:#e6e6ea;font:13px/1.5 system-ui,sans-serif;margin:24px}}
 h1{{font-size:16px}} .sub{{color:#8a8a97;font-size:12px;margin-bottom:16px}}
 table{{border-collapse:collapse;width:100%}}
 th,td{{text-align:left;padding:7px 10px;border-bottom:1px solid #26262e;font-size:12px;vertical-align:top}}
 th{{color:#8a8a97;text-transform:uppercase;font-size:10px;letter-spacing:.05em}}
 td.mono,td.num{{font-family:ui-monospace,monospace}} td.num{{text-align:right}}
 td.fn a{{color:#3b82f6}} td.mono a{{color:#06b6d4;word-break:break-all}}
 tr:hover td{{background:#18181c}}
</style></head><body>
<h1>HoneyPipe file hashes — {_e(span)}</h1>
<div class=sub>{len(rows)} unique file(s). Click a <b>filename</b> to download the
 extracted sample from the server (requires network access to HoneyPipe).
 SHA256 links to VirusTotal.</div>
<table><thead><tr><th>Filename(s)</th><th>MIME</th><th>Bytes</th><th>SHA256</th>
<th>Source IPs</th><th>Times</th><th>First seen</th></tr></thead>
<tbody>{body}</tbody></table></body></html>"""


def _urls_html(rows: list[dict], span: str) -> str:
    """Standalone HTML view of the flagged URLs where each URL is a
    clickable link. For safety the link points at the URL's VirusTotal
    lookup (it does NOT navigate to the live malicious URL) — same
    tradecraft as the SHA256 → VirusTotal links. A small '↗ raw' link
    is offered separately for analysts who deliberately want the live
    URL (opens in a new tab)."""
    from html import escape as _e
    from urllib.parse import quote as _q

    tcolor = {"malware": "#dc2626", "exploit": "#d97706",
              "suspicious": "#9333ea"}

    def row_html(r):
        url = r.get("url") or ""
        cat = (r.get("threat") or "").lower()
        vt = f"https://www.virustotal.com/gui/search/{_q(url, safe='')}"
        link = (f'<a href="{_e(vt)}" target="_blank" rel="noopener" '
                f'title="Look up on VirusTotal (does not visit the URL)">{_e(url)}</a>')
        raw = (f'<a class=raw href="{_e(url)}" target="_blank" rel="noopener nofollow" '
               f'title="Open the live URL in a new tab — use caution">↗ raw</a>')
        badge = (f'<span class=badge style="background:{tcolor.get(cat, "#555")}">'
                 f'{_e(cat or "?")}</span>')
        srcs = r.get("sources")
        srcs = ", ".join(srcs) if isinstance(srcs, list) else (srcs or "")
        return ("<tr>"
                f"<td class=url>{link} {raw}</td>"
                f"<td>{badge}</td>"
                f"<td>{_e(srcs)}</td>"
                f"<td class=num>{_e(str(r.get('count') or 0))}</td>"
                "</tr>")

    body = "\n".join(row_html(r) for r in rows)
    return f"""<!DOCTYPE html><html><head><meta charset=utf-8>
<title>HoneyPipe URLs — {_e(span)}</title>
<style>
 body{{background:#0f0f12;color:#e6e6ea;font:13px/1.5 system-ui,sans-serif;margin:24px}}
 h1{{font-size:16px}} .sub{{color:#8a8a97;font-size:12px;margin-bottom:16px}}
 table{{border-collapse:collapse;width:100%}}
 th,td{{text-align:left;padding:7px 10px;border-bottom:1px solid #26262e;font-size:12px;vertical-align:top}}
 th{{color:#8a8a97;text-transform:uppercase;font-size:10px;letter-spacing:.05em}}
 td.num{{text-align:right;font-family:ui-monospace,monospace}}
 td.url a{{color:#06b6d4;word-break:break-all;font-family:ui-monospace,monospace}}
 td.url a.raw{{color:#8a8a97;font-size:10px;margin-left:6px;white-space:nowrap}}
 .badge{{color:#fff;border-radius:9px;padding:1px 8px;font-size:10px;font-family:ui-monospace,monospace}}
 tr:hover td{{background:#18181c}}
</style></head><body>
<h1>HoneyPipe flagged URLs — {_e(span)}</h1>
<div class=sub>{len(rows)} indicator URL(s). The URL links to its
 <b>VirusTotal</b> lookup (safe — does not request the URL). Use the small
 <b>↗ raw</b> link only if you intend to open the live URL.</div>
<table><thead><tr><th>URL</th><th>Threat</th><th>Sources</th><th>Count</th></tr></thead>
<tbody>{body}</tbody></table></body></html>"""


@app.get("/api/day/<day>/triage.zip")
def day_triage_zip(day: str):
    """Return a ZIP of IOC CSVs (threat_ips, domains, urls, file_hashes)
    for a processing day — or a date range via ?to=YYYY-MM-DD. Powers the
    "Triage bundle" button on the Reports & Downloads page.

    IOC-only: TRUSTED domains and CLEAN (unflagged) URLs are dropped so
    the bundle carries indicators of compromise, not benign traffic.
    """
    if not _DAY_RE.match(day):
        abort(400, description="day must be YYYY-MM-DD")
    to_day = (request.args.get("to") or "").strip()
    if to_day and not _DAY_RE.match(to_day):
        abort(400, description="to must be YYYY-MM-DD")
    days = _days_in_range(day, to_day) if to_day else [day]
    span = days[0] if len(days) == 1 else f"{days[0]}_to_{days[-1]}"

    day_jobs = []
    for d in days:
        day_jobs.extend(_day_jobs(d))
    if not day_jobs:
        return Response(
            json.dumps({"error": f"no jobs found for {span}"}),
            status=404, mimetype="application/json",
        )

    es = _es_client()
    if es is None:
        return Response(
            json.dumps({"error": "elasticsearch unavailable; triage "
                        "export requires the ES backend"}),
            status=503, mimetype="application/json",
        )

    from analyzer.intel_extractor import classify_url

    from urllib.parse import quote

    # threat_ips.csv = dashboard Threat IPs view (Hide-Noise + "vs last N
    # days") with benign IPs kept only when VT malicious > vt_min. Both are
    # overridable via query params; defaults match the operator's request.
    try:
        _new_only = max(0, min(int(request.args.get("new_only_days", 14)), 90))
    except ValueError:
        _new_only = 14
    try:
        _vt_min = max(0, int(request.args.get("vt_min", 5)))
    except ValueError:
        _vt_min = 5
    threat_ips  = _triage_threat_ips_filtered(
        _index(), days, _ip_vt(), new_only_days=_new_only, vt_min=_vt_min)
    file_hashes = _triage_file_hashes(es, day_jobs)
    # Absolute, clickable download link per unique file — same endpoint the
    # Zeek files tab uses. Excel / Google Sheets auto-linkify URL cells, so
    # the analyst can pull the actual sample straight from the CSV.
    _base = request.host_url.rstrip("/")
    for r in file_hashes:
        job, ex = r.pop("dl_job", ""), r.pop("dl_name", "")
        r["download"] = (
            f"{_base}/api/jobs/{quote(str(job), safe='')}"
            f"/files/download?name={quote(str(ex), safe='')}"
        ) if job and ex else ""
    # IOC-only filtering ─ drop benign so the feed is indicators, not noise.
    #   domains: keep SUSPICIOUS / MALICIOUS, drop TRUSTED. The dashboard
    #            uses a two-class view (MALICIOUS shown as SUSPICIOUS), so
    #            collapse the label here too — otherwise the CSV shows
    #            MALICIOUS rows the UI never displays.
    #   urls:    keep only malware / exploit indicators; the weaker
    #            "suspicious" tier (DGA/parking/abuse-TLD heuristics) is
    #            excluded from the download per operator request.
    domains = []
    for d in _triage_domains(es, day_jobs):
        if (d.get("label") or "").upper() not in ("SUSPICIOUS", "MALICIOUS"):
            continue
        if (d.get("label") or "").upper() == "MALICIOUS":
            d = {**d, "label": "SUSPICIOUS"}
        domains.append(d)
    urls = []
    for u in _triage_urls(es, day_jobs):
        t = classify_url(u.get("url") or "")
        if t and t["category"] in ("malware", "exploit"):
            u["threat"] = t["category"]
            urls.append(u)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("threat_ips.csv", _csv_blob(threat_ips, [
            ("ip",               "IP"),
            ("country",          "Country"),
            ("city",             "City"),
            ("country_code",     "Country Code"),
            ("asn",              "ASN"),
            ("org",              "Org"),
            ("behaviour_class",  "Behaviour"),
            ("vt_score",         "VT Score"),
            ("risk_score",       "Risk"),
            ("connection_count", "Connections"),
            ("bytes_sent",       "Bytes Sent"),
            ("bytes_recv",       "Bytes Recv"),
            ("alert_count",      "Alerts"),
            ("first_seen",       "First Seen"),
            ("last_seen",        "Last Seen"),
            ("_pcaps",           "PCAPs"),
        ]))
        z.writestr("domains.csv", _csv_blob(domains, [
            ("domain",     "Domain"),
            ("label",      "Label"),
            ("risk_score", "Risk"),
            ("confidence", "Confidence"),
            ("flags",      "Flags"),
            ("_pcaps",     "PCAPs"),
        ]))
        z.writestr("urls.csv", _csv_blob(urls, [
            ("url",      "URL"),
            ("threat",   "Threat"),
            ("sources",  "Sources"),
            ("count",    "Count"),
            ("_pcaps",   "PCAPs"),
        ]))
        # Clickable companion: each URL links to its VirusTotal lookup.
        z.writestr("urls.html", _urls_html(urls, span))
        z.writestr("file_hashes.csv", _csv_blob(file_hashes, [
            ("filename",    "Filename(s)"),
            ("download",    "Download URL"),
            ("mime_type",   "MIME Type"),
            ("seen_bytes",  "Bytes Seen"),
            ("md5",         "MD5"),
            ("sha1",        "SHA1"),
            ("sha256",      "SHA256"),
            ("source_ips",  "Source IPs"),
            ("dest_ips",    "Dest IPs"),
            ("first_seen",  "First Seen"),
            ("last_seen",   "Last Seen"),
            ("times_seen",  "Times Seen"),
            ("pcaps",       "PCAPs"),
        ]))
        # Clickable companion: filenames link to the download endpoint.
        z.writestr("file_hashes.html", _file_hashes_html(file_hashes, span))
        # README so the analyst opening the ZIP later knows what each
        # file is and the filter rules applied.
        readme = (
            f"HoneyPipe IOC bundle for {span}\n"
            f"=================================\n"
            f"Generated: {datetime.now().isoformat()}\n"
            f"Days:      {len(days)} processing day(s)\n"
            f"Source:    Elasticsearch honeypipe-ops-* indices\n"
            f"Scope:     INDICATORS OF COMPROMISE ONLY — benign traffic\n"
            f"           (trusted domains, clean URLs, infrastructure\n"
            f"           noise) is excluded.\n\n"
            f"threat_ips.csv  ({len(threat_ips):>6} rows)\n"
            f"    Deduped IPs matching the dashboard Threat IPs view:\n"
            f"    - Hide-Noise: cloud / cdn / dns / bot / scanner /\n"
            f"      threat_intel / monitor / tor / trusted_infra /\n"
            f"      public_sector dropped; any scanner_subnet (/24, /16,\n"
            f"      /8) dropped; zero-signal (risk=0 AND alerts=0) dropped\n"
            f"    - vs last {_new_only} days: IPs already seen on the {_new_only}\n"
            f"      most-recent processing days before this one are dropped\n"
            f"    - Benign / Unknown IPs kept ONLY if VirusTotal malicious\n"
            f"      > {_vt_min} (then relabelled 'Malicious (VT)'); already-\n"
            f"      classified threat IPs are always kept. VT Score column\n"
            f"      shows malicious/total engines.\n\n"
            f"domains.csv     ({len(domains):>6} rows)\n"
            f"    Deduped flagged domains only (TRUSTED dropped). Two-class\n"
            f"    view: MALICIOUS is shown as SUSPICIOUS to match the\n"
            f"    dashboard — every kept row is labelled SUSPICIOUS.\n\n"
            f"urls.csv        ({len(urls):>6} rows)\n"
            f"    Deduped URLs that match a malware / exploit indicator\n"
            f"    (clean AND suspicious-tier URLs dropped). The Threat column\n"
            f"    gives the matched category; Sources shows where each came\n"
            f"    from. See urls.html for a clickable version.\n\n"
            f"urls.html\n"
            f"    Same URLs as a web page — each links to its VirusTotal\n"
            f"    lookup (does NOT request the live URL). A small '↗ raw'\n"
            f"    link is there if you deliberately want the live URL.\n\n"
            f"file_hashes.csv ({len(file_hashes):>6} rows)\n"
            f"    One row per UNIQUE file (deduped by sha256, then\n"
            f"    md5, then sha1). Only files with a real filename are\n"
            f"    included (skips anonymous HTTP-response bodies).\n"
            f"    Each row aggregates every attacker IP that delivered\n"
            f"    the file, all aliases the file was named under, and\n"
            f"    first/last-seen timestamps. Sorted by Times Seen\n"
            f"    descending so the most-distributed binaries are at\n"
            f"    the top. Pivot directly in VirusTotal / MISP /\n"
            f"    Hybrid Analysis using any hash column.\n"
            f"    The Download URL column links to the actual extracted\n"
            f"    sample on the HoneyPipe server (same endpoint as the\n"
            f"    Zeek Files tab); open the CSV in Excel/Sheets and click\n"
            f"    it to pull the file. Requires network access to the\n"
            f"    server and that the sample is still on disk.\n\n"
            f"file_hashes.html\n"
            f"    Same data as file_hashes.csv but as a web page — open it\n"
            f"    in a browser and click a FILENAME to download the sample\n"
            f"    directly (just like the dashboard's Zeek Files tab).\n"
            f"    SHA256 links out to VirusTotal.\n"
        )
        z.writestr("README.txt", readme)

    buf.seek(0)
    return Response(
        buf.getvalue(),
        mimetype="application/zip",
        headers={
            "Content-Disposition":
                f'attachment; filename="honeypipe_iocs_{span}.zip"',
            "Content-Length": str(buf.getbuffer().nbytes),
        },
    )


@app.get("/api/jobs")
def list_jobs():
    """List all completed jobs with a ``source`` tag per case.

    Source assignment:

    * Cases under ``output/manual/`` are tagged ``manual`` — physical
      bucket layout decides it, no registry lookup needed.
    * Cases under ``output/live/`` are tagged ``live`` — same reasoning.
    * Legacy cases (directly under ``output/``, written before bucketing
      was introduced) still run through the upload-registry bind logic
      so the dashboard preserves the original ``uploaded`` / ``watched``
      labels for those rows.

    New uploads enrich the response with ``uploaded_at`` and
    ``original_name`` whenever the registry has the entry.
    """
    jobs = _jobs()
    reg  = _read_upload_registry()

    # Bulk-load every job's summary from the SQLite index in ONE query.
    # _scan_jobs() does NOT attach `summary`/`pcap`, so the per-job
    # _load_summary() fallback below used to fire for EVERY job — a
    # summary.json disk read costing ~12ms each. At ~13k+ jobs that's
    # minutes, so /api/jobs timed out; the Operational UI's _loadAllForDay()
    # early-returns when _allJobs is empty, so the WHOLE Overview showed 0
    # for every date (Forensic was unaffected — it never calls /api/jobs).
    # The index already stores the same summary shape (_job_row_to_dict),
    # so one query replaces thousands of disk reads.
    try:
        _idx_jobs = {j["job_id"]: j for j in _index().list_jobs()}
    except Exception as e:                                       # noqa: BLE001
        log.warning("Bulk job-summary load from index failed: %s", e)
        _idx_jobs = {}

    # Lookup of already-bound entries: job_id -> (filename, meta). Used
    # only for legacy-bucket subdivision below.
    bound = {
        meta["job_id"]: (filename, meta)
        for filename, meta in reg.items()
        if meta.get("job_id")
    }
    jobs_oldest_first = sorted(jobs, key=lambda j: j.get("completed_at", ""))

    result = []
    registry_changed = False

    for j in jobs_oldest_first:
        jid = j["job_id"]
        # Fast path: trust the SQLite index. _job_row_to_dict in
        # analyzer/index_db.py already produces a complete `summary`
        # dict (with the same two-class MALICIOUS→SUSPICIOUS collapse
        # _apply_two_class_view_summary would apply) and the row carries
        # `pcap` from the pcap_path column. Reading summary.json from
        # disk per job (the old code path) cost ~12ms × 481 jobs =
        # ~5 seconds on every dashboard load. The fall-back below
        # covers the rare case of a degraded row missing summary.
        if not j.get("summary") or not j.get("pcap"):
            # Fast path: fill from the bulk SQLite map (no disk I/O).
            idx = _idx_jobs.get(jid)
            if idx:
                if not j.get("summary"):
                    j["summary"] = idx.get("summary", {})
                if not j.get("pcap"):
                    j["pcap"] = idx.get("pcap", "")
            # Disk fallback only for jobs the index doesn't know yet
            # (un-indexed / still in-flight) — the rare case.
            if not j.get("summary") or not j.get("pcap"):
                try:
                    slim = _load_summary(jid)
                    if not j.get("summary"):
                        j["summary"] = slim.get("summary", {})
                    if not j.get("pcap"):
                        j["pcap"] = slim.get("meta", {}).get("pcap", "")
                except Exception as e:
                    log.warning("Summary load failed for %s: %s", jid, e)
                    j["summary"] = j.get("summary") or {}

        pcap_basename = Path(j.get("pcap", "")).name
        disk_source   = j.get("source")  # set by _jobs() from folder layout

        # New bucketed cases: trust the physical location. Also surface
        # uploaded_at / original_name when an upload-registry entry
        # exists (the operator might still want to see the original
        # filename rather than the timestamped saved name).
        if disk_source in ("manual", "live"):
            if disk_source == "manual" and pcap_basename in reg:
                meta = reg[pcap_basename]
                j["uploaded_at"]   = meta.get("uploaded_at")
                j["original_name"] = meta.get("original_name", pcap_basename)
                # Bind the registry entry so /api/uploads can reflect it.
                if not meta.get("job_id"):
                    meta["job_id"] = jid
                    reg[pcap_basename] = meta
                    registry_changed = True
            result.append(j)
            continue

        # Legacy bucket — apply the original registry-based subdivision
        # so existing dashboard rows keep their "uploaded" / "watched"
        # labels.
        if pcap_basename in _STARTUP_WATCH_FILES:
            j["source"] = "watched"
            result.append(j)
            continue

        if jid in bound:
            filename, meta = bound[jid]
            j["source"]        = "uploaded"
            j["uploaded_at"]   = meta.get("uploaded_at")
            j["original_name"] = meta.get("original_name", filename)
            result.append(j)
            continue

        meta = reg.get(pcap_basename)
        bound_now = False
        if meta and not meta.get("job_id"):
            upload_dt = _parse_iso_dt(meta.get("uploaded_at", ""))
            case_dt   = _parse_job_timestamp(jid)
            if upload_dt and case_dt:
                if upload_dt.tzinfo is None:
                    upload_dt = upload_dt.astimezone()
                if case_dt.tzinfo is None:
                    case_dt = case_dt.astimezone()
                delta = case_dt - upload_dt
                if timedelta(0) <= delta <= _UPLOAD_BIND_WINDOW:
                    meta["job_id"] = jid
                    reg[pcap_basename] = meta
                    bound[jid] = (pcap_basename, meta)
                    registry_changed = True
                    bound_now = True

        if bound_now:
            j["source"]        = "uploaded"
            j["uploaded_at"]   = meta.get("uploaded_at")
            j["original_name"] = meta.get("original_name", pcap_basename)
        else:
            j["source"] = "watched"
        result.append(j)

    if registry_changed:
        _write_upload_registry(reg)

    result.sort(key=lambda j: j.get("completed_at", ""), reverse=True)
    return jsonify(result)


@app.get("/api/jobs/<job_id>")
def get_job(job_id: str):
    report = _load_report(job_id)
    fields = request.args.get("fields")
    if fields:
        keys = [f.strip() for f in fields.split(",") if f.strip()]
        report = {k: report[k] for k in keys if k in report}
    return jsonify(report)


@app.get("/api/jobs/<job_id>/ips")
def get_ips(job_id: str):
    report = _load_report(job_id)
    profiles = report.get("ip_profiles", [])

    try:
        min_risk = int(request.args.get("min_risk", 0))
        limit    = int(request.args.get("limit", 500))
    except ValueError:
        abort(400, description="min_risk and limit must be integers")
    cls_filter = request.args.get("class", "").lower()

    if min_risk:
        profiles = [p for p in profiles if p.get("risk_score", 0) >= min_risk]
    if cls_filter:
        profiles = [
            p for p in profiles
            if cls_filter in p.get("behaviour_class", "").lower()
        ]

    return jsonify({
        "job_id":   job_id,
        "total":    len(profiles),
        "profiles": profiles[:limit],
    })


_ZEEK_LOG_ALIASES = {
    "conn":  "conn.log",  "dns":  "dns.log",  "http": "http.log",
    "ssl":   "ssl.log",   "smtp": "smtp.log", "files": "files.log",
}


# Regex to keep the download `name=` parameter strictly to a safe filename.
# Zeek writes extracted files like `HTTP-FabcDEF123.exe` — alphanumerics,
# dots, dashes, underscores only.
import re as _re
_SAFE_FILENAME = _re.compile(r"^[A-Za-z0-9._\-]+$")


@app.get("/api/jobs/<job_id>/files/download")
def download_extracted_file(job_id: str):
    """Serve a file that Zeek extracted from a PCAP. Files live under
    ``output/<job_id>/zeek/extract_files/`` (written when
    ``policy/frameworks/files/extract-all-files`` is loaded).

    Content is served as ``application/octet-stream`` with a forced
    attachment disposition so the browser never tries to render potentially
    malicious content inline.
    """
    name = request.args.get("name", "")
    if not name or not _SAFE_FILENAME.match(name):
        abort(400, description="invalid file name")
    job_dir = _safe_job_dir(job_id)
    # extract dir is zeek's cwd during the run; that's out_root/zeek/
    target = (job_dir / "zeek" / "extract_files" / name).resolve()
    expected_root = (job_dir / "zeek" / "extract_files").resolve()
    if expected_root not in target.parents or not target.is_file():
        abort(404, description="extracted file not found")
    return send_file(
        target,
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=name,
    )


@app.get("/api/jobs/<job_id>/zeek")
def get_zeek(job_id: str):
    """Zeek log rows for one job + log type.

    Query params:
      type    conn | dns | http | ssl | smtp   (default: conn)
      search  substring match across all field values
      limit   max rows returned (default 1000)
    """
    report = _load_report(job_id)
    zeek = report.get("zeek", {}) or {}

    log_alias = (request.args.get("type") or "conn").lower()
    log_name = _ZEEK_LOG_ALIASES.get(log_alias)
    if log_name is None:
        abort(400, description=f"type must be one of {list(_ZEEK_LOG_ALIASES)}")

    rows = zeek.get(log_name, []) or []
    search = (request.args.get("search") or "").lower()
    try:
        limit = int(request.args.get("limit", 1000))
    except ValueError:
        abort(400, description="limit must be an integer")

    if search:
        rows = [r for r in rows
                if any(search in str(v).lower() for v in r.values())]

    return jsonify({
        "job_id":  job_id,
        "type":    log_alias,
        "log":     log_name,
        "total":   len(rows),
        "rows":    rows[:limit],
    })


@app.get("/api/jobs/<job_id>/domains")
def get_domains(job_id: str):
    report = _load_report(job_id)
    domains = report.get("domain_intel", [])

    label = request.args.get("label", "").upper()
    try:
        min_risk = int(request.args.get("min_risk", 0))
    except ValueError:
        abort(400, description="min_risk must be an integer")

    if label:
        domains = [d for d in domains if d.get("label") == label]
    if min_risk:
        domains = [d for d in domains if d.get("risk_score", 0) >= min_risk]

    domains.sort(key=lambda d: d.get("risk_score", 0), reverse=True)
    return jsonify({"job_id": job_id, "total": len(domains), "domains": domains})


# ═══════════════════════════════════════════════════════════════════
#  FORENSIC mode — ES-backed search endpoints
# ═══════════════════════════════════════════════════════════════════
# Step 2 ships the dashboard UI + these MOCK endpoints. Step 3 wires
# the real Elasticsearch client (from elasticsearch-py) in place of
# the mock generator.
#
# Contract the UI relies on:
#   GET /api/forensic/health
#       → { ready: bool, message: str }
#   GET /api/forensic/indices
#       → { indices: [{name, doc_count, size_bytes}, ...] }
#   GET /api/forensic/search?index=&q=&from=&to=&page=&size=
#       → { total, hits: [{_index, _source: {...}}, ...],
#           timeline: [{ts, count}, ...] }
#
# The MOCK generator below is deterministic on the request params so
# clicking buttons in the UI feels real — different time ranges produce
# different counts, different index filters produce different hit
# mixes, etc.
import hashlib as _hashlib
import random as _random
from datetime import datetime as _dt
from datetime import timedelta as _td
from datetime import timezone as _tz


# ── ES client wrapper ──
# Lazily constructed and cached. None on any failure (missing config,
# missing library, unreachable cluster) — every forensic endpoint
# checks this and falls back to the mock generator so the dashboard
# stays functional during dev / before ELK is wired up.

try:
    from elasticsearch import Elasticsearch as _Elasticsearch  # type: ignore
    from elasticsearch import ApiError as _ESApiError          # type: ignore
    _ES_LIB_OK = True
except ImportError:
    _ES_LIB_OK = False
    _Elasticsearch = None  # type: ignore
    _ESApiError = Exception  # type: ignore

_es_client_singleton: object | None = None
_es_client_lock = threading.Lock()
_es_client_last_error: str = ""


def _es_config() -> dict:
    """Return the elasticsearch:{} block from config.yaml or an empty
    dict. config.py validates the rest of the file; the ES block is
    optional so we just `.get()` defensively."""
    try:
        cfg = load_config()
    except Exception:
        cfg = {}
    return (cfg.get("elasticsearch") or {}) if isinstance(cfg, dict) else {}


def _es_client():
    """Singleton accessor. Returns the cached Elasticsearch client or
    None if ES is disabled / library missing / cluster unreachable.

    The cluster ping at connect time is what makes the
    `/api/forensic/health` banner trustworthy — if the cluster goes
    away at runtime we'll hit a search-time error and fall back to
    mock for that one request rather than thrashing reconnects.
    """
    global _es_client_singleton, _es_client_last_error
    if not _ES_LIB_OK:
        _es_client_last_error = (
            "elasticsearch-py not installed (pip install 'elasticsearch>=8,<9')"
        )
        return None
    if _es_client_singleton is not None:
        return _es_client_singleton

    with _es_client_lock:
        if _es_client_singleton is not None:
            return _es_client_singleton
        cfg = _es_config()
        host = (cfg.get("host") or "").strip()
        if not host:
            _es_client_last_error = "elasticsearch.host not set in config.yaml"
            return None
        kwargs: dict = {
            "hosts":           [host],
            "request_timeout": int(cfg.get("request_timeout", 10)),
            # Don't sniff — the bundled docker-compose is single-node.
            "sniff_on_start":            False,
            "sniff_on_connection_fail":  False,
        }
        if cfg.get("api_key"):
            kwargs["api_key"] = cfg["api_key"]
        elif cfg.get("username") and cfg.get("password"):
            kwargs["basic_auth"] = (cfg["username"], cfg["password"])
        if cfg.get("ca_certs"):
            kwargs["ca_certs"] = cfg["ca_certs"]
        if "verify_certs" in cfg:
            kwargs["verify_certs"] = bool(cfg["verify_certs"])
        try:
            client = _Elasticsearch(**kwargs)
            # Cheap ping — also catches auth failures early.
            if not client.ping():
                _es_client_last_error = (
                    f"Elasticsearch at {host} did not respond to ping"
                )
                return None
            _es_client_singleton = client
            _es_client_last_error = ""
            log.info("Forensic backend connected: %s", host)
            return client
        except Exception as e:  # noqa: BLE001 — networking, auth, anything
            _es_client_last_error = f"{type(e).__name__}: {e}"
            log.warning("Elasticsearch connect failed: %s", _es_client_last_error)
            return None


# Indices whose @timestamp is *not* per-event packet capture time.
# These are summary/aggregate documents (IP profiles, domain intel,
# per-report metadata) where the only available timestamp on the
# source row is either an aggregate range (first_seen across many
# packets) or processing time. They're still searchable when the
# user explicitly picks them in the index dropdown, but excluded
# from the default '*' so the Forensic feed shows real packet times.
_FORENSIC_NON_PACKET_INDEX_GLOBS = (
    "*-ips-*",
    "*-domains-*",
    "*-reports-*",
    # Zeek's files.log carries file artefacts (hashes, names) but the
    # current pipeline doesn't extract its `ts`, so every doc gets
    # ingest-time @timestamp. Skip from the default packet feed; users
    # can still pick honeypipe-zeek-files-* explicitly from the
    # dropdown to see file evidence.
    "*-zeek-files-*",
)


def _es_index_pattern(requested: str) -> str:
    """Map the UI's index dropdown value to a real ES index pattern.

    '*' or empty → all packet-time indices (Suricata + Zeek), explicitly
    excluding the summary indices whose @timestamp is ingest-time or an
    aggregate. Users who want to see IP/domain/report summaries pick
    those patterns directly from the dropdown.

    Anything else is passed through after stripping a leading slash."""
    cfg = _es_config()
    prefix = cfg.get("index_prefix", "honeypipe-")
    req = (requested or "").strip().lstrip("/")
    if not req or req == "*":
        # ES accepts comma-separated lists with negative patterns
        # prefixed by '-'. This includes all <prefix>* indices but
        # excludes the non-packet-time ones, so the default Forensic
        # view shows real PCAP capture times.
        excludes = ",".join(f"-{prefix.rstrip('-')}{glob.lstrip('*')}"
                            for glob in _FORENSIC_NON_PACKET_INDEX_GLOBS)
        return f"{prefix}*,{excludes}"
    # Guardrail: only allow patterns under our prefix so a stray
    # `index=*` doesn't accidentally hit system indices.
    if not req.startswith(prefix):
        return f"{prefix}*"
    return req


def _es_histogram_interval(from_dt: _dt | None, to_dt: _dt | None) -> str:
    """Pick a date_histogram interval matched to the window width.

    Values are formatted for ES's ``fixed_interval`` — multi-unit
    durations (e.g. ``7d``, ``30d``) are valid there but rejected by
    ``calendar_interval`` which only accepts ``1d / 1w / 1M / 1q / 1y``.
    The caller routes everything through ``fixed_interval`` so any of
    these strings works."""
    if not from_dt or not to_dt:
        return "1d"
    span = (to_dt - from_dt).total_seconds()
    if span <= 6 * 3600:        return "1m"      # <= 6h  → minute buckets (~30)
    if span <= 48 * 3600:       return "1h"      # 6h-48h → hour buckets
    if span <= 30 * 86400:      return "1d"      # 2d-30d → day buckets
    if span <= 180 * 86400:     return "7d"      # 30d-180d → week buckets
    return "30d"


def _forensic_es_enabled() -> bool:
    """True iff a live ES client is reachable. Drives both the
    dashboard's 'ready' banner and the mock-fallback decision in
    every forensic endpoint."""
    return _es_client() is not None


def _forensic_parse_iso(s: str) -> _dt | None:
    if not s:
        return None
    try:
        # Accept the .toISOString() format the dashboard sends.
        return _dt.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def _forensic_mock_search(index: str, q: str, frm: _dt | None,
                          to: _dt | None, page: int, size: int) -> dict:
    """Deterministic fake search results so the UI exercises end-to-end.

    Generates:
      - A reasonable total based on time-range width + query specificity
      - A timeline binned per (range-aware) interval
      - One page of hits drawn from each requested index's schema

    Seeded by request params so the same request returns the same data.
    """
    # Stable seed from the request.
    seed = _hashlib.md5(
        f"{index}|{q}|{frm}|{to}|{page}".encode()
    ).hexdigest()
    rng = _random.Random(int(seed[:16], 16))

    # Time window. Missing `to` → now; missing `from` → 365 days back
    # (mock-only interpretation of the "All" time-range button).
    to_dt  = to  or _dt.now(tz=_tz.utc)
    frm_dt = frm or (to_dt - _td(days=365))
    if frm_dt > to_dt:
        frm_dt, to_dt = to_dt, frm_dt
    span_sec = max(60, int((to_dt - frm_dt).total_seconds()))

    # Total scales with span; reduced by query specificity (any text
    # in q halves it, mimicking a filter narrowing results).
    base_total = min(50_000, int(span_sec / 60))   # ~1 per minute
    if q.strip():
        base_total = max(5, base_total // 3)
    total = base_total + rng.randint(0, base_total // 2)

    # Timeline — 30 buckets across the window.
    buckets = 30
    step = span_sec / buckets
    timeline = []
    remaining = total
    for i in range(buckets):
        ts = frm_dt + _td(seconds=int(i * step))
        # Bias counts towards the right end of the window so it looks
        # like recent activity dominates.
        weight = 0.3 + 0.7 * (i / buckets) + rng.uniform(-0.15, 0.15)
        count  = max(0, int(remaining * weight / (buckets - i)) if i < buckets - 1 else remaining)
        count  = max(0, min(count, remaining))
        timeline.append({"ts": ts.isoformat(), "count": count})
        remaining -= count

    # Pick which index schemas to draw hits from.
    schemas = []
    if index in ("*", "honeypipe-suricata-*"):       schemas.append("suricata")
    if index in ("*", "honeypipe-zeek-conn-*"):      schemas.append("conn")
    if index in ("*", "honeypipe-zeek-dns-*"):       schemas.append("dns")
    if index in ("*", "honeypipe-zeek-http-*"):      schemas.append("http")
    if index in ("*", "honeypipe-zeek-ssl-*"):       schemas.append("ssl")
    if index in ("*", "honeypipe-ips-*"):            schemas.append("ips")
    if index in ("*", "honeypipe-domains-*"):        schemas.append("domains")
    if not schemas:
        schemas = ["suricata"]

    # Realistic-looking IP pool for the mock.
    sample_ips = [
        "185.220.101.45", "91.207.39.4",  "23.99.124.18",   # cloud-ish
        "203.0.113.5",    "198.51.100.42","91.121.55.12",
        "5.188.62.74",    "162.142.125.16","104.244.79.252",
        "94.102.61.32",   "45.135.232.91","193.32.162.157",
    ]
    sigs = [
        "ET SCAN Nmap NSE Heartbleed Response",
        "ET WEB_SPECIFIC_APPS Apache Struts Jakarta CVE-2017-5638",
        "ET POLICY SSH Connection Established",
        "ET INFO TLS Handshake Failure",
        "GPL ATTACK_RESPONSE id check returned root",
        "ET TROJAN Mozi.m Worm CnC Beacon",
    ]
    services = ["ssh", "http", "https", "dns", "smb", "rdp", "ftp"]
    behaviours = ["Port Scanner", "Brute Forcer", "Web Scanner",
                  "Botnet C2", "Reconnaissance", "Malware Dropper"]

    # Page slice of the total.
    page_start = page * size
    page_end   = min(total, page_start + size)
    hits = []
    for i in range(page_start, page_end):
        schema = rng.choice(schemas)
        ts = frm_dt + _td(seconds=int(rng.uniform(0, span_sec)))
        src = {
            "@timestamp": ts.isoformat(),
            "src_ip":  rng.choice(sample_ips),
            "dest_ip": "10.0.0.5",
            "honeypipe_job": f"sample_{ts.strftime('%Y%m%d_%H%M%S')}",
        }
        idx_name = ""
        if schema == "suricata":
            src.update({
                "event_type": "alert",
                "src_port":   rng.randint(20000, 65000),
                "dest_port":  rng.choice([22, 23, 80, 443, 445, 3389]),
                "proto":      "TCP",
                "alert":      {"signature": rng.choice(sigs),
                               "signature_id": rng.randint(2000000, 2900000),
                               "category": "Misc activity",
                               "severity": rng.choice([1, 2, 3])},
            })
            idx_name = f"honeypipe-suricata-{ts.strftime('%Y.%m.%d')}"
        elif schema == "conn":
            src.update({
                "src_port":  rng.randint(20000, 65000),
                "dest_port": rng.choice([22, 80, 443, 445, 3389, 6667]),
                "proto":     rng.choice(["tcp", "udp"]),
                "service":   rng.choice(services),
                "duration":  round(rng.uniform(0.01, 60), 2),
                "orig_bytes": rng.randint(40, 50000),
                "resp_bytes": rng.randint(40, 200000),
                "conn_state": rng.choice(["SF", "REJ", "RSTO", "S0"]),
            })
            idx_name = f"honeypipe-zeek-conn-{ts.strftime('%Y.%m.%d')}"
        elif schema == "dns":
            src.update({
                "src_port":  rng.randint(20000, 65000),
                "dest_port": 53,
                "proto":     "udp",
                "query":     rng.choice(["www.google.com", "pool.ntp.org",
                                         "malware-c2.evil.example",
                                         "raw.githubusercontent.com"]),
            })
            idx_name = f"honeypipe-zeek-dns-{ts.strftime('%Y.%m.%d')}"
        elif schema == "http":
            src.update({
                "dest_port":   80,
                "http_method": rng.choice(["GET", "POST", "HEAD"]),
                "http_host":   rng.choice(["example.com", "evil.example",
                                           "10.0.0.5", "phpmyadmin.local"]),
                "http_uri":    rng.choice(["/", "/admin", "/.env",
                                           "/wp-login.php", "/phpmyadmin/"]),
            })
            idx_name = f"honeypipe-zeek-http-{ts.strftime('%Y.%m.%d')}"
        elif schema == "ssl":
            src.update({
                "dest_port":   443,
                "tls_version": "TLSv1.3",
                "tls_cipher":  "TLS_AES_256_GCM_SHA384",
                "tls_sni":     rng.choice(["github.com", "cloudflare.com",
                                           "evil.example", "1.1.1.1"]),
            })
            idx_name = f"honeypipe-zeek-ssl-{ts.strftime('%Y.%m.%d')}"
        elif schema == "ips":
            src.pop("dest_ip", None)
            src.update({
                "ip":              rng.choice(sample_ips),
                "behaviour_class": rng.choice(behaviours),
                "risk_score":      rng.randint(40, 100),
                "country":         rng.choice(["RU", "CN", "US", "DE", "NL"]),
                "asn":             f"AS{rng.randint(1000, 60000)}",
                "cloud_provider":  rng.choice(["", "", "", "Hetzner", "OVH", "AWS"]),
                "alert_count":     rng.randint(0, 50),
            })
            idx_name = f"honeypipe-ips-{ts.strftime('%Y.%m.%d')}"
        else:  # domains
            src.pop("src_ip", None)
            src.pop("dest_ip", None)
            src.update({
                "domain":     rng.choice(["evil.example", "c2.malicious.test",
                                          "dga-fxqznb.com", "example.org"]),
                "label":      rng.choice(["TRUSTED", "SUSPICIOUS", "MALICIOUS"]),
                "risk_score": rng.randint(30, 95),
                "confidence": round(rng.uniform(0.6, 0.99), 3),
            })
            idx_name = f"honeypipe-domains-{ts.strftime('%Y.%m.%d')}"
        hits.append({"_index": idx_name, "_source": src})

    hits.sort(key=lambda h: h["_source"]["@timestamp"], reverse=True)
    return {"total": total, "hits": hits, "timeline": timeline}


# ─── Disk-backed forensic search ──────────────────────────────────
# Reads forensic events straight from the artifacts main.py already
# writes (eve.json + Zeek logs + report.json) — same sources the
# Operational tab uses. The point: ``@timestamp`` becomes the *real
# packet capture time* from Suricata's ``timestamp`` field and Zeek's
# ``ts`` field, NOT Logstash's ingest clock and NOT the mock's RNG.
#
# Trade-off vs ES-backed search: every query scans the eligible files
# rather than hitting an index. Tolerable up to ~weeks of moderate
# honeypot traffic; if scans get slow, that's the signal to graduate
# to real ELK.

# Cap on hits returned by a single disk scan so a wide-open query
# can't OOM the API. Anything beyond this is summarised in `total`
# but not returned in `hits`.
_FORENSIC_DISK_HIT_CAP = 20_000


def _forensic_schemas_from_index(index: str) -> set[str]:
    """Map the dashboard's ``index`` selector value to the set of
    source types we'll scan on disk. ``*`` = all."""
    if not index or index == "*":
        return {"suricata", "conn", "dns", "http", "ssl", "ips", "domains"}
    # The dashboard sends specific patterns like "honeypipe-suricata-*".
    mapping = {
        "honeypipe-suricata-*":  "suricata",
        "honeypipe-zeek-conn-*": "conn",
        "honeypipe-zeek-dns-*":  "dns",
        "honeypipe-zeek-http-*": "http",
        "honeypipe-zeek-ssl-*":  "ssl",
        "honeypipe-ips-*":       "ips",
        "honeypipe-domains-*":   "domains",
    }
    hit = mapping.get(index)
    return {hit} if hit else set()


def _forensic_parse_suricata_ts(s: str):
    """Suricata writes timestamps like ``2026-04-14T09:58:39.127575+0530``
    (no colon in the offset). ``datetime.fromisoformat`` accepts +HH:MM
    only — normalise the offset to make it parseable."""
    if not s:
        return None
    # Insert ':' into a 4-digit offset like +0530 → +05:30.
    if len(s) >= 5 and s[-5] in "+-" and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]
    try:
        return _dt.fromisoformat(s)
    except (ValueError, TypeError):
        return None


def _forensic_iter_job_dirs():
    """Every job folder under output/ that may contain forensic data —
    manual uploads + every live day. Yields Path objects."""
    if (OUTPUT_DIR / "manual").is_dir():
        for d in (OUTPUT_DIR / "manual").iterdir():
            if d.is_dir():
                yield d
    if (OUTPUT_DIR / "live").is_dir():
        for day in (OUTPUT_DIR / "live").iterdir():
            pcaps = day / "pcaps"
            if pcaps.is_dir():
                for d in pcaps.iterdir():
                    if d.is_dir():
                        yield d


def _forensic_q_matches(event_doc: dict, qlc: str) -> bool:
    """Minimal Lucene-ish matcher: AND/OR over substring tokens. Bare
    tokens match against the event's JSON serialisation; the user can
    type ``event_type:alert``, ``185.220.101.45``, or
    ``alert.severity:1 AND src_ip:1.2.3.4`` and all work via substring
    on the JSON-stringified event. Field-aware matching can be added
    later — substring covers the common cases for now."""
    if not qlc:
        return True
    blob = json.dumps(event_doc, default=str).lower()
    or_parts = re.split(r"\s+or\s+", qlc)
    for or_part in or_parts:
        and_parts = [p.strip() for p in re.split(r"\s+and\s+", or_part) if p.strip()]
        if and_parts and all(p in blob for p in and_parts):
            return True
    return False


def _forensic_in_range(ts_dt, frm, to) -> bool:
    """Wall-clock range check. Both bounds are inclusive."""
    if ts_dt is None:
        return False
    if frm and ts_dt < frm:
        return False
    if to and ts_dt > to:
        return False
    return True


def _forensic_timeline_bucket(ts_dt, frm, to) -> str:
    """Pick a bucket width (hour vs day) based on the query range, snap
    *ts_dt* to that bucket, and return its ISO string key."""
    span_sec = max(60, int(((to or _dt.now(tz=_tz.utc)) - (frm or _dt.now(tz=_tz.utc) - _td(days=1))).total_seconds()))
    if span_sec <= 6 * 3600:        # ≤ 6h → 5-min buckets
        b = ts_dt.replace(minute=(ts_dt.minute // 5) * 5, second=0, microsecond=0)
    elif span_sec <= 48 * 3600:     # ≤ 48h → hourly
        b = ts_dt.replace(minute=0, second=0, microsecond=0)
    else:                            # else → daily
        b = ts_dt.replace(hour=0, minute=0, second=0, microsecond=0)
    return b.isoformat()


# Suricata writes these event_types with the timestamp = when Suricata
# itself wrote the record (i.e. PCAP processing time, "now"), NOT the
# packet's capture time. They're internal counters and engine lifecycle
# events, not traffic. Keeping them would surface today's date in the
# forensic feed even though the packets are months/years old.
_SURICATA_NON_PACKET_EVENTS = {"stats", "engine"}


def _iter_eve_hits(eve_path: Path, job_name: str, frm, to, qlc: str):
    """Stream Suricata events from an eve.json (NDJSON) file."""
    try:
        with open(eve_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                # Suppress non-packet events whose timestamp is
                # processing-time, not capture-time (see constant above).
                if ev.get("event_type") in _SURICATA_NON_PACKET_EVENTS:
                    continue
                ts_dt = _forensic_parse_suricata_ts(ev.get("timestamp", ""))
                if not _forensic_in_range(ts_dt, frm, to):
                    continue
                ev["@timestamp"]    = ts_dt.isoformat()
                ev["honeypipe_job"] = job_name
                if not _forensic_q_matches(ev, qlc):
                    continue
                yield ts_dt, {
                    "_index":  "honeypipe-suricata",
                    "_source": ev,
                }
    except OSError:
        return


def _iter_zeek_hits(log_path: Path, log_type: str, job_name: str, frm, to, qlc: str):
    """Stream Zeek TSV log events. ``log_type`` is the short name
    (``conn``, ``dns``, ``http``, ``ssl``). Headers (#fields) define
    column names; #-prefixed lines are skipped."""
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as f:
            fields: list[str] = []
            for line in f:
                line = line.rstrip("\n")
                if not line:
                    continue
                if line.startswith("#"):
                    if line.startswith("#fields"):
                        fields = line.split("\t")[1:]
                    continue
                if not fields:
                    continue
                parts = line.split("\t")
                if len(parts) < len(fields):
                    continue
                ev = dict(zip(fields, parts))
                # Zeek ts is UNIX epoch float (with sub-second precision).
                try:
                    ts_dt = _dt.fromtimestamp(float(ev.get("ts", "")), _tz.utc)
                except (ValueError, TypeError):
                    continue
                if not _forensic_in_range(ts_dt, frm, to):
                    continue
                # Normalise Zeek's dotted field names to friendlier ones
                # the dashboard's renderForensicResults already reads.
                if "id.orig_h" in ev: ev["src_ip"]    = ev["id.orig_h"]
                if "id.resp_h" in ev: ev["dest_ip"]   = ev["id.resp_h"]
                if "id.orig_p" in ev: ev["src_port"]  = ev["id.orig_p"]
                if "id.resp_p" in ev: ev["dest_port"] = ev["id.resp_p"]
                ev["@timestamp"]    = ts_dt.isoformat()
                ev["honeypipe_job"] = job_name
                if not _forensic_q_matches(ev, qlc):
                    continue
                yield ts_dt, {
                    "_index":  f"honeypipe-zeek-{log_type}",
                    "_source": ev,
                }
    except OSError:
        return


def _iter_report_split(report_path: Path, schemas: set[str], job_name: str,
                       frm, to, qlc: str):
    """Split report.json's ip_profiles and domain_intel into one event
    per row. IP rows use ``first_seen``/``last_seen`` for @timestamp;
    domain rows use the report's meta.captured_at (no per-row time)."""
    try:
        with open(report_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return
    if "ips" in schemas:
        for prof in data.get("ip_profiles") or []:
            ts_dt = _forensic_parse_suricata_ts(
                prof.get("first_seen") or prof.get("last_seen") or ""
            )
            if not _forensic_in_range(ts_dt, frm, to):
                continue
            ev = dict(prof)
            ev["@timestamp"]    = ts_dt.isoformat()
            ev["honeypipe_job"] = job_name
            if not _forensic_q_matches(ev, qlc):
                continue
            yield ts_dt, {"_index": "honeypipe-ips", "_source": ev}
    if "domains" in schemas:
        # Domains don't carry per-row capture timestamps in report.json;
        # use the report meta.captured_at as the row time. Skip the
        # whole list if the report has no meta time we can parse.
        meta_ts = _forensic_parse_suricata_ts(
            ((data.get("meta") or {}).get("captured_at") or "")
        )
        if meta_ts is None or not _forensic_in_range(meta_ts, frm, to):
            return
        for d in data.get("domain_intel") or []:
            ev = dict(d)
            ev["@timestamp"]    = meta_ts.isoformat()
            ev["honeypipe_job"] = job_name
            if not _forensic_q_matches(ev, qlc):
                continue
            yield meta_ts, {"_index": "honeypipe-domains", "_source": ev}


def _forensic_disk_search(index: str, q: str, frm, to,
                          page: int, size: int) -> dict:
    """Aggregate forensic events from disk. Returns the same shape as
    the ES-backed path: {total, hits, timeline}."""
    schemas = _forensic_schemas_from_index(index)
    qlc = (q or "").lower().strip()
    all_hits: list[tuple] = []      # (ts_dt, hit_dict)
    timeline: dict[str, int] = {}
    capped = False

    for jdir in _forensic_iter_job_dirs():
        if "suricata" in schemas:
            for ts_dt, hit in _iter_eve_hits(
                jdir / "suricata" / "eve.json",
                jdir.name, frm, to, qlc,
            ):
                all_hits.append((ts_dt, hit))
                timeline[_forensic_timeline_bucket(ts_dt, frm, to)] = \
                    timeline.get(_forensic_timeline_bucket(ts_dt, frm, to), 0) + 1
                if len(all_hits) >= _FORENSIC_DISK_HIT_CAP:
                    capped = True
                    break
            if capped: break
        for log_type in ("conn", "dns", "http", "ssl"):
            if log_type not in schemas: continue
            for ts_dt, hit in _iter_zeek_hits(
                jdir / "zeek" / f"{log_type}.log",
                log_type, jdir.name, frm, to, qlc,
            ):
                all_hits.append((ts_dt, hit))
                timeline[_forensic_timeline_bucket(ts_dt, frm, to)] = \
                    timeline.get(_forensic_timeline_bucket(ts_dt, frm, to), 0) + 1
                if len(all_hits) >= _FORENSIC_DISK_HIT_CAP:
                    capped = True
                    break
            if capped: break
        if capped: break
        if "ips" in schemas or "domains" in schemas:
            for ts_dt, hit in _iter_report_split(
                jdir / "report.json", schemas, jdir.name, frm, to, qlc,
            ):
                all_hits.append((ts_dt, hit))
                timeline[_forensic_timeline_bucket(ts_dt, frm, to)] = \
                    timeline.get(_forensic_timeline_bucket(ts_dt, frm, to), 0) + 1
                if len(all_hits) >= _FORENSIC_DISK_HIT_CAP:
                    capped = True
                    break
        if capped: break

    # Newest first — the dashboard expects descending @timestamp.
    all_hits.sort(key=lambda x: x[0], reverse=True)
    total = len(all_hits)
    start = page * size
    end   = min(total, start + size)
    paged_hits = [h for _, h in all_hits[start:end]]
    timeline_list = [
        {"ts": k, "count": v}
        for k, v in sorted(timeline.items())
    ]
    out = {
        "total":    total,
        "hits":     paged_hits,
        "timeline": timeline_list,
        "source":   "disk",
    }
    if capped:
        out["capped"] = _FORENSIC_DISK_HIT_CAP
        out["note"]   = (
            f"Result set capped at {_FORENSIC_DISK_HIT_CAP:,}. Narrow the "
            f"time range or add a query term for a complete view."
        )
    return out


# ═══════════════════════════════════════════════════════════════════
# Phase C — Operational ES read endpoints
#
# These back the dashboard's main tabs with date-range scoped queries
# against the honeypipe-ops-* indices that Phase B's ReportWriter
# publishes to. They're separate from /api/forensic/* (which exists
# for cross-time deep search) — same ES backend, different query
# patterns and shapes.
#
# Every endpoint accepts ?from=YYYY-MM-DD&to=YYYY-MM-DD (defaults to
# today UTC) plus per-tab filters and pagination.
# ═══════════════════════════════════════════════════════════════════

def _ops_config_dict() -> dict:
    """Reload the current config so the singleton can see edits to
    config.yaml without restart. Cheap (file open + YAML parse)."""
    try:
        from config import load_config
        return load_config("config.yaml")
    except Exception:
        return {}


def _ops_client_or_503():
    """Return the ESOpsClient or abort 503 with a clean JSON body."""
    client = _ops_get_client(_ops_config_dict())
    if client is None:
        abort(Response(
            json.dumps({"error": "operational ES not configured "
                        "(set elasticsearch.host in config.yaml)"}),
            status=503, mimetype="application/json",
        ))
    return client


def _ops_query_args() -> dict:
    """Common query-string parsing for /api/ops/* endpoints."""
    from_arg = request.args.get("from")
    to_arg   = request.args.get("to")
    from_ts, to_ts = _ops_parse_date_range(from_arg, to_arg)
    try:
        page      = max(1, int(request.args.get("page", 1)))
        page_size = max(1, min(500, int(request.args.get("page_size", 100))))
    except ValueError:
        abort(400, description="page and page_size must be integers")
    return {"from_ts": from_ts, "to_ts": to_ts,
            "page": page, "page_size": page_size}


def _ops_wrap_call(fn):
    """Decorator-style helper: call fn(), JSONify result, convert
    ESUnavailable to 503."""
    try:
        result = fn()
    except _ops_ESUnavailable as e:
        return Response(
            json.dumps({"error": "operational ES unavailable",
                        "detail": str(e)}),
            status=503, mimetype="application/json",
        )
    return jsonify(result)


@app.get("/api/ops/jobs")
def ops_jobs():
    """Per-PCAP jobs within the date range. The dashboard's case-list
    + summary cards read from here."""
    client = _ops_client_or_503()
    qa     = _ops_query_args()
    return _ops_wrap_call(lambda: client.query_jobs(
        from_ts=qa["from_ts"], to_ts=qa["to_ts"],
        page=qa["page"], page_size=qa["page_size"],
        source=request.args.get("source") or None,
        search=request.args.get("search") or None,
    ))


@app.get("/api/ops/threat-ips")
def ops_threat_ips():
    """IPs within the date range. Default hides noise (cloud / cdn /
    scanner subnets / zero-signal probes) — pass ?hide_noise=0 to see
    everything. risk_min defaults to 0 ('All') — set 65 for High
    or 90 for Critical."""
    client = _ops_client_or_503()
    qa     = _ops_query_args()
    hide_noise_raw = (request.args.get("hide_noise") or "1").strip().lower()
    hide_noise = hide_noise_raw not in ("0", "false", "no")
    try:
        risk_min = max(0, int(request.args.get("risk_min", 0)))
    except ValueError:
        risk_min = 0
    return _ops_wrap_call(lambda: client.query_threat_ips(
        from_ts=qa["from_ts"], to_ts=qa["to_ts"],
        page=qa["page"], page_size=qa["page_size"],
        risk_min=risk_min,
        hide_noise=hide_noise,
        search=request.args.get("search") or None,
        country=request.args.get("country") or None,
    ))


@app.get("/api/ops/urls")
def ops_urls():
    """URLs within the date range. Pass ?ip_host_only=1 to filter to
    IP-host URLs (Mirai-style payload drops)."""
    client = _ops_client_or_503()
    qa     = _ops_query_args()
    ip_host_only = (request.args.get("ip_host_only") or "").strip().lower() \
                   in ("1", "true", "yes")
    return _ops_wrap_call(lambda: client.query_urls(
        from_ts=qa["from_ts"], to_ts=qa["to_ts"],
        page=qa["page"], page_size=qa["page_size"],
        source=request.args.get("source") or None,
        ip_host_only=ip_host_only,
        search=request.args.get("search") or None,
    ))


@app.get("/api/ops/domains")
def ops_domains():
    """Domain classifications within the date range. ?label=MALICIOUS
    | SUSPICIOUS | TRUSTED."""
    client = _ops_client_or_503()
    qa     = _ops_query_args()
    return _ops_wrap_call(lambda: client.query_domains(
        from_ts=qa["from_ts"], to_ts=qa["to_ts"],
        page=qa["page"], page_size=qa["page_size"],
        label=request.args.get("label") or None,
        search=request.args.get("search") or None,
    ))


@app.get("/api/ops/alerts")
def ops_alerts():
    """Suricata alerts within the date range. ?severity=1 | 2 | 3."""
    client = _ops_client_or_503()
    qa     = _ops_query_args()
    sev_arg = request.args.get("severity")
    try:
        severity = int(sev_arg) if sev_arg else None
    except ValueError:
        severity = None
    return _ops_wrap_call(lambda: client.query_alerts(
        from_ts=qa["from_ts"], to_ts=qa["to_ts"],
        page=qa["page"], page_size=qa["page_size"],
        severity=severity,
        search=request.args.get("search") or None,
    ))


@app.get("/api/ops/zeek")
def ops_zeek():
    """Zeek logs within the date range. ?log_type=conn | http | dns
    | ssl | smtp | files (default: conn)."""
    client = _ops_client_or_503()
    qa     = _ops_query_args()
    log_type = (request.args.get("log_type") or "conn").strip().lower()
    return _ops_wrap_call(lambda: client.query_zeek(
        from_ts=qa["from_ts"], to_ts=qa["to_ts"],
        log_type=log_type,
        page=qa["page"], page_size=qa["page_size"],
        search=request.args.get("search") or None,
    ))


@app.get("/api/ops/summary")
def ops_summary():
    """One-shot aggregations for the dashboard's top-of-page cards
    within the date range. Returns counts + top behaviours / countries
    / categories / domain labels."""
    client = _ops_client_or_503()
    qa     = _ops_query_args()
    return _ops_wrap_call(lambda: client.query_summary(
        from_ts=qa["from_ts"], to_ts=qa["to_ts"],
    ))


@app.get("/api/ops/health")
def ops_health():
    """Liveness probe for the operational ES path. Returns 200 with
    ready=true when the cluster is reachable, otherwise 503."""
    client = _ops_get_client(_ops_config_dict())
    if client is None:
        return jsonify({"ready": False,
                        "reason": "config.elasticsearch.host empty"})
    try:
        client._connect()  # raises ESUnavailable on failure
        return jsonify({"ready": True, "host": client.host})
    except _ops_ESUnavailable as e:
        return Response(
            json.dumps({"ready": False, "reason": str(e)}),
            status=503, mimetype="application/json",
        )


@app.get("/api/forensic/health")
def forensic_health():
    """Honest backend banner. Three states:
        ready=True              → real ES, doc counts visible
        ready=False, mode=disk  → disk-backed search of eve.json + Zeek
                                  logs + report.json. @timestamp is the
                                  real PCAP capture time.
        ready=False, mode=error → fatal error from ES that's reachable
                                  but failing health checks.
    The dashboard renders ``message`` verbatim.
    """
    client = _es_client()
    if client is None:
        # Count how much data the disk reader can actually see, so the
        # banner tells the operator what's available rather than just
        # "ES unavailable".
        try:
            job_count = sum(1 for _ in _forensic_iter_job_dirs())
        except Exception:
            job_count = 0
        return jsonify({
            "ready":   False,
            "mode":    "disk",
            "message": (
                f"Disk-backed forensic search · {job_count} job folder(s) "
                f"under {OUTPUT_DIR} · @timestamp = real PCAP capture time. "
                f"(Elasticsearch not configured — that's fine; this mode "
                f"reads the same files the Operational tab uses.)"
            ),
            "jobs":    job_count,
        })
    # Ask the cluster for some real numbers so the banner is useful.
    try:
        info = client.info()
        cfg  = _es_config()
        prefix = cfg.get("index_prefix", "honeypipe-")
        # _cat/indices returns one row per index — sum doc counts.
        cat = client.cat.indices(index=f"{prefix}*", format="json", h="index,docs.count,store.size")
        total_docs = 0
        for row in cat:
            try:
                total_docs += int((row.get("docs.count") or 0))
            except (TypeError, ValueError):
                pass
        return jsonify({
            "ready":      True,
            "message":    f"Connected to Elasticsearch {info['version']['number']} · "
                          f"{len(cat)} honeypipe-* indices · {total_docs:,} docs",
            "version":    info["version"]["number"],
            "cluster":    info.get("cluster_name", ""),
            "indices":    len(cat),
            "total_docs": total_docs,
        })
    except Exception as e:  # noqa: BLE001
        return jsonify({
            "ready":   False,
            "message": f"Elasticsearch reachable but health check failed: "
                       f"{type(e).__name__}: {e}",
        })


@app.get("/api/forensic/indices")
def forensic_indices():
    """List honeypipe-* indices with their doc counts and byte sizes.
    Used by the dashboard (today hardcoded, future autocomplete)."""
    client = _es_client()
    cfg = _es_config()
    prefix = cfg.get("index_prefix", "honeypipe-")
    if client is None:
        # Fallback so the dropdown still shows _something_ pre-ELK.
        today = _dt.now(tz=_tz.utc).strftime("%Y.%m.%d")
        return jsonify({"indices": [
            {"name": f"{prefix}suricata-{today}",  "doc_count": 0, "size_bytes": 0},
            {"name": f"{prefix}zeek-conn-{today}", "doc_count": 0, "size_bytes": 0},
            {"name": f"{prefix}ips-{today}",       "doc_count": 0, "size_bytes": 0},
            {"name": f"{prefix}domains-{today}",   "doc_count": 0, "size_bytes": 0},
        ], "mock": True})
    try:
        rows = client.cat.indices(
            index=f"{prefix}*",
            format="json",
            h="index,docs.count,store.size,pri.store.size",
        )
        out = []
        for r in rows:
            try:
                cnt = int(r.get("docs.count") or 0)
            except (TypeError, ValueError):
                cnt = 0
            out.append({
                "name":       r.get("index", ""),
                "doc_count":  cnt,
                "size":       r.get("store.size", ""),
            })
        out.sort(key=lambda x: x["name"])
        return jsonify({"indices": out, "mock": False})
    except Exception as e:  # noqa: BLE001
        return jsonify({"indices": [], "mock": False, "error": str(e)}), 500


@app.get("/api/forensic/search")
def forensic_search():
    """Real Elasticsearch search backing the dashboard's Forensic page.

    Falls back to the mock generator if ES is unconfigured/unreachable
    so the UI remains functional during dev. The query schema sent by
    the dashboard is intentionally narrow:

        index   - one of the honeypipe-* patterns (or '*' for all)
        q       - Lucene query_string syntax (may be empty)
        from/to - ISO timestamps (may be empty for open-ended)
        page    - zero-based, multiplied by size for ES `from`
        size    - results per page, capped at 2000

    Aggregations: date_histogram over @timestamp with an interval
    picked to keep the bar count around 20-30 for any range.
    """
    idx  = request.args.get("index", "*")
    q    = request.args.get("q", "")
    frm  = _forensic_parse_iso(request.args.get("from", ""))
    to   = _forensic_parse_iso(request.args.get("to", ""))
    try:
        page = max(0, int(request.args.get("page", 0)))
        size = max(1, min(2000, int(request.args.get("size", 500))))
    except ValueError:
        abort(400, description="page and size must be integers")

    client = _es_client()
    if client is None:
        return jsonify(_forensic_disk_search(idx, q, frm, to, page, size))

    # ── Build the query ──
    filters: list[dict] = []
    # Always-on filter: exclude documents whose @timestamp is NOT real
    # packet capture time. Two classes of such docs exist:
    #
    #   1. Zeek `_dissectfailure` events — Zeek header/footer fragments
    #      (#open/#close lines) whose `ts` never parsed, leaving
    #      @timestamp = ingest time.
    #   2. Suricata `stats` / `engine` events — internal counters and
    #      lifecycle records that Suricata writes with the *processing*
    #      time, not packet time.
    #
    # Without this exclusion, those docs sort to the top of every DESC
    # query and hide real Apr/May packet events below them. The user
    # sees "today's date" instead of the actual PCAP capture date.
    must_not: list[dict] = [
        # Logstash parse failures — no real timestamp survived.
        {"term": {"tags": "_dissectfailure"}},
        {"term": {"tags": "_jsonparsefailure"}},
        # Suricata internal events with processing-time @timestamp.
        {"terms": {"event_type": ["stats", "engine"]}},
    ]
    if q.strip():
        filters.append({
            "query_string": {
                "query":                  q,
                "analyze_wildcard":       True,
                "default_operator":       "AND",
                # Don't fail the whole search if some indices don't have
                # one of the fields the query references.
                "lenient":                True,
            }
        })
    if frm or to:
        rng: dict[str, str] = {}
        if frm: rng["gte"] = frm.isoformat()
        if to:  rng["lte"] = to.isoformat()
        filters.append({"range": {"@timestamp": rng}})
    body: dict = {
        "track_total_hits": True,
        "from":             page * size,
        "size":             size,
        "sort":             [{"@timestamp": "desc"}],
        "query":            {"bool": {"filter":   filters,
                                       "must_not": must_not}},
        "aggs": {
            "per_bucket": {
                "date_histogram": {
                    "field":          "@timestamp",
                    # fixed_interval accepts multi-unit durations
                    # (1m, 1h, 1d, 7d, 30d). calendar_interval would
                    # reject 7d/30d — it only takes 1d/1w/1M/1q/1y.
                    # We route everything through fixed_interval so
                    # _es_histogram_interval can hand back any value.
                    "fixed_interval": _es_histogram_interval(frm, to),
                    "min_doc_count":  0,
                }
            }
        }
    }

    target_index = _es_index_pattern(idx)
    try:
        resp = client.search(index=target_index, body=body, ignore_unavailable=True)
    except _ESApiError as e:
        # Bad query syntax, missing index, etc. Return a 200 with empty
        # results + an error string so the dashboard renders nicely.
        return jsonify({
            "total":    0,
            "hits":     [],
            "timeline": [],
            "error":    f"Elasticsearch query failed: {e.info.get('error', {}).get('reason', str(e))}"
                        if hasattr(e, "info") else str(e),
        })
    except Exception as e:  # noqa: BLE001 — network etc.
        # Hard transport failure → fall back to mock for THIS request so
        # the user gets _something_ instead of an error page.
        log.warning("forensic search transport error: %s — using mock fallback", e)
        return jsonify(_forensic_disk_search(idx, q, frm, to, page, size))

    # ── Marshal hits ──
    raw_hits = resp.get("hits", {}).get("hits", [])
    hits = [
        {"_index": h.get("_index", ""), "_source": h.get("_source", {})}
        for h in raw_hits
    ]
    total = resp.get("hits", {}).get("total", {})
    if isinstance(total, dict):
        total = total.get("value", 0)

    # ── Marshal timeline ──
    buckets = resp.get("aggregations", {}).get("per_bucket", {}).get("buckets", [])
    timeline = [
        {"ts": b.get("key_as_string", ""), "count": int(b.get("doc_count", 0))}
        for b in buckets
    ]
    return jsonify({"total": total, "hits": hits, "timeline": timeline})


@app.get("/api/summary")
def summary():
    """Aggregate stats across every indexed job.

    Answered from ``output/index.sqlite`` in a single SQL pass instead of
    re-parsing every report.json (the legacy implementation read O(jobs ×
    report_bytes) on every hit). On a brand-new install with no index the
    background backfill populates the table in the seconds after the
    first request — partial counts during that window are expected.
    """
    payload = _index().aggregate_summary()
    # Tag (don't drop) each top_threat_ips entry with:
    #   • cloud_provider / cloud_category — for the "Hide Noise IPs" toggle
    #   • persistence — for the "Repeat Offenders" filter and badge
    # Empty cloud fields mean "real attacker candidate". A persistence
    # block always exists; is_repeat=True when pcap_count >= 6.
    cloud = CloudIPFilter.get()
    threat_list = payload.get("top_threat_ips") or []
    for r in threat_list:
        hit = cloud.lookup(r.get("ip", ""))
        r["cloud_provider"] = hit["provider"] if hit else ""
        r["cloud_cidr"]     = hit["cidr"]     if hit else ""
        r["cloud_category"] = hit["category"] if hit else ""
    _stamp_persistence(threat_list)
    return jsonify(payload)


# ── Case-folder endpoints (day aggregates + manual cases) ────────

@app.get("/api/cases")
def list_cases():
    """Top-level cases for the dashboard's Case Folders view.

    Returns one entry per:
      * Manual upload (case_type='pcap', source='manual')
      * Live day aggregate (case_type='day', source='live')
      * Legacy single-folder case (case_type='pcap', source='legacy')

    Per-PCAP children of day aggregates are intentionally excluded —
    reach them via :func:`list_case_pcaps`.
    """
    # Trigger lazy index init + backfill if not already running.
    db = _index()
    cases = db.list_top_level_cases()
    return jsonify({"total": len(cases), "cases": cases})


@app.get("/api/cases/<case_id>/pcaps")
def list_case_pcaps(case_id: str):
    """Per-PCAP children of a day case (case_id = YYYY-MM-DD).

    For manual / legacy cases this returns an empty list because each
    such case is itself a single PCAP analysis.
    """
    db = _index()
    return jsonify({
        "case_id": case_id,
        "children": db.list_children(case_id),
    })


@app.post("/api/cases/<case_id>/rebuild")
def rebuild_case(case_id: str):
    """Force-rebuild a day case's aggregate report from its per-PCAP
    children. No-ops (404) for cases that aren't day aggregates.

    Returns the path of the rewritten report.json on success so the
    caller can stat / re-fetch it.
    """
    # Validate case_id shape — only day folders (YYYY-MM-DD) can be
    # aggregated; manual / legacy cases are single-PCAP analyses.
    day_dir = OUTPUT_DIR / "live" / case_id
    pcaps_dir = day_dir / "pcaps"
    if not pcaps_dir.is_dir():
        abort(404, description=(
            f"'{case_id}' is not a day case (no live/{case_id}/pcaps/ folder)"
        ))
    try:
        written = write_day_aggregate(case_id, OUTPUT_DIR)
    except Exception as e:
        log.error("Rebuild failed for %s: %s", case_id, e, exc_info=True)
        abort(500, description=f"rebuild failed: {e}")
    if written is None:
        abort(404, description=f"No per-PCAP children to aggregate for {case_id}")
    return jsonify({
        "case_id":     case_id,
        "rebuilt_at":  datetime.now(timezone.utc).isoformat(),
        "report_path": str(written),
    })


# ── ML endpoints ──────────────────────────────────────────────────

@app.get("/api/ml/predict")
def ml_predict():
    """Classify a single domain using the loaded RandomForest model."""
    domain = (request.args.get("domain") or "").strip()
    if not domain:
        abort(400, description="domain parameter is required")
    try:
        result = _classifier().classify(domain)
    except Exception as e:
        log.error("Classification failed for %s: %s", domain, e, exc_info=True)
        return jsonify({"error": str(e), "domain": domain}), 500
    return jsonify(result)


@app.get("/api/ml/report")
def ml_report():
    """Return a training-metrics report JSON if one has been generated."""
    for candidate in ML_REPORT_CANDIDATES:
        if candidate.is_file():
            try:
                with open(candidate, encoding="utf-8") as f:
                    return jsonify(json.load(f))
            except (OSError, json.JSONDecodeError) as e:
                return jsonify({
                    "error": f"Could not parse {candidate}: {e}",
                }), 500
    return jsonify({
        "error": (
            "No ml_report.json found. Train a model to generate it:\n"
            "  python DNS_MODEL_TRANING/train_domain_classifer.py\n"
            "Expected at one of: "
            + ", ".join(str(p) for p in ML_REPORT_CANDIDATES)
        ),
    })


# ── SSE live feed ─────────────────────────────────────────────────

def _sse_stream():
    """Push a `new_job` event whenever a new report.json appears.

    A comment-line heartbeat (``: ping``) is emitted every poll cycle so
    that proxies, browsers and the Flask dev server don't tear down an
    apparently-idle connection. Without it, the EventSource silently
    dropped between PCAPs on slower runs and the client missed events
    for jobs that completed during the dead window.
    """
    # Start with an immediate flush so the EventSource readyState moves
    # to OPEN before the first poll cycle elapses — keeps reverse proxies
    # from buffering until the first ``data:`` line.
    yield ": connected\n\n"
    seen_jobs = {j["job_id"] for j in _jobs()}
    while True:
        time.sleep(POLL_INTERVAL)
        try:
            current = {j["job_id"] for j in _jobs()}
        except Exception as e:
            log.warning("SSE: _jobs() failed: %s", e)
            yield ": ping\n\n"
            continue
        new = current - seen_jobs
        for job_id in new:
            try:
                # summary.json is enough for the SSE event; saves a full
                # report parse on every PCAP completion.
                slim = _load_summary(job_id)
                payload = json.dumps({
                    "event":   "new_job",
                    "job_id":  job_id,
                    "summary": slim.get("summary", {}),
                    "pcap":    slim.get("meta", {}).get("pcap", ""),
                })
                yield f"data: {payload}\n\n"
            except Exception as e:
                log.warning("SSE: could not emit for %s: %s", job_id, e)
        # Heartbeat regardless of whether new jobs appeared. Comment
        # lines (starting with ":") are ignored by EventSource per spec
        # but are enough to keep TCP / proxy timers alive.
        if not new:
            yield ": ping\n\n"
        seen_jobs = current


@app.get("/api/live")
def live():
    return Response(
        _sse_stream(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control":    "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


# ── Downloads & exports ──────────────────────────────────────────

# Whitelist of files we'll serve directly from a job folder.
_ALLOWED_JOB_FILES = {
    "report.json":       "application/json",
    "report.txt":        "text/plain; charset=utf-8",
    "ip_profiles.csv":   "text/csv",
    "domain_intel.csv":  "text/csv",
}


def _safe_job_dir(job_id: str) -> Path:
    """Resolve the case folder for *job_id*, guarding against path
    traversal. Searches all known buckets (output/manual, output/live)
    plus the legacy flat layout (output/<id>)."""
    case = _resolve_case_dir(job_id)
    if case is None:
        abort(404, description=f"Job '{job_id}' not found")
    return case


def _job_day(job_id: str, report: dict | None = None) -> str | None:
    """Infer the job's date (YYYY-MM-DD). Prefers report meta, falls back to
    folder mtime."""
    if report:
        ts = report.get("meta", {}).get("timestamp")
        if ts:
            try:
                return ts[:10]
            except Exception:
                pass
    try:
        path = _safe_job_dir(job_id) / "report.json"
        if path.exists():
            return datetime.fromtimestamp(path.stat().st_mtime).date().isoformat()
    except Exception:
        pass
    return None


@app.get("/api/jobs/<job_id>/file/<name>")
def download_job_file(job_id: str, name: str):
    """Stream a single whitelisted artifact from a job folder."""
    if name not in _ALLOWED_JOB_FILES:
        abort(400, description=f"{name} is not downloadable")
    job_dir = _safe_job_dir(job_id)
    target = (job_dir / name).resolve()
    if job_dir not in target.parents or not target.is_file():
        abort(404, description=f"{name} not found for '{job_id}'")
    return send_file(
        target,
        mimetype=_ALLOWED_JOB_FILES[name],
        as_attachment=True,
        download_name=f"{job_id}__{name}",
    )


@app.get("/api/jobs/<job_id>/download")
def download_job_zip(job_id: str):
    """Zip the entire job folder (reports + raw Suricata/Zeek logs).

    Builds the zip into a SpooledTemporaryFile that keeps small payloads
    in RAM and spills to disk above 64 MB, then streams 64 KB chunks to
    the client. The legacy implementation buffered the whole zip in
    BytesIO, so a 1 GB job folder = 1 GB held server-side per concurrent
    download.
    """
    job_dir = _safe_job_dir(job_id)
    spool = tempfile.SpooledTemporaryFile(
        max_size=64 * 1024 * 1024, suffix=".zip"
    )
    try:
        with zipfile.ZipFile(spool, "w", zipfile.ZIP_DEFLATED) as zf:
            for f in job_dir.rglob("*"):
                if f.is_file():
                    zf.write(f, arcname=f.relative_to(job_dir.parent))
    except Exception:
        spool.close()
        raise
    return _stream_spooled_response(
        spool, "application/zip", f"{job_id}.zip"
    )


def _stream_spooled_response(spool, mimetype: str,
                             filename: str) -> Response:
    """Stream a SpooledTemporaryFile to the client in 64 KB chunks.

    The spool is closed when the generator finishes — either because the
    client read the whole response or because the connection dropped and
    Flask GC'd the iterator. SpooledTemporaryFile gives us constant
    server memory regardless of payload size.
    """
    def gen():
        try:
            spool.seek(0)
            while True:
                chunk = spool.read(64 * 1024)
                if not chunk:
                    break
                yield chunk
        finally:
            spool.close()
    return Response(
        gen(),
        mimetype=mimetype,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )


def _csv_response(rows: list[dict], fieldnames: list[str],
                  filename: str) -> Response:
    """Serialise dict rows to CSV text and return an attachment response."""
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for r in rows:
        writer.writerow({k: _csv_cell(r.get(k)) for k in fieldnames})
    data = out.getvalue().encode("utf-8-sig")  # BOM for Excel
    return Response(
        data,
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# Matches strictly IPv4-shaped strings (e.g. 159.223.189.180). We
# don't validate octet range here — anything that LOOKS like an IPv4
# triggers the Excel-text wrapping below. False positives are
# harmless; false negatives mangle data in Excel.
_IPV4_SHAPE_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


def _csv_cell(value) -> str:
    """Flatten lists/sets/dicts for CSV output.

    IPv4-shaped strings are wrapped as Excel-formula text (``="x.x.x.x"``)
    so Excel doesn't reinterpret 3-3-3-3 octet IPs (e.g. 159.223.189.180)
    as the integer 159,223,189,180 under locales that treat ``.`` as a
    thousand-separator. The wrapping is invisible to most other CSV
    consumers (they see literal ``="..."`` text); see _csvCell() in
    dashboard.html for the mirror change on the client-side path.
    """
    if value is None:
        return ""
    if isinstance(value, (list, tuple, set)):
        parts = []
        for item in value:
            if isinstance(item, dict):
                parts.append(item.get("signature")
                             or item.get("name")
                             or json.dumps(item, default=str))
            else:
                parts.append(str(item))
        return " | ".join(parts)
    if isinstance(value, dict):
        return json.dumps(value, default=str)
    s = str(value)
    if _IPV4_SHAPE_RE.match(s):
        return f'="{s}"'
    return s


@app.get("/api/export/ips.csv")
def export_ips_csv():
    """CSV of IP profiles across all jobs, with optional filters.

    Streamed from a SQL cursor so the full row set never sits in
    server memory at once. The legacy implementation built the entire
    CSV in a StringIO, which OOM'd at scale.
    """
    try:
        min_risk = int(request.args.get("min_risk", 0))
    except ValueError:
        abort(400, description="min_risk must be an integer")
    cls = request.args.get("class", "").lower() or None
    day = request.args.get("date", "").strip() or None

    fields = [
        "job_id", "ip", "risk_score", "behaviour_class", "country", "city",
        "asn", "org", "connection_count", "bytes_sent", "bytes_recv",
        "alert_count", "protocols", "services", "ports_targeted",
        "first_seen", "last_seen", "suricata_alerts",
    ]
    cursor = _index().iter_ips(day=day, min_risk=min_risk, behaviour=cls)
    fname = f"ips_{day or 'all'}.csv"
    return _streaming_csv_response(cursor, fields, fname)


@app.get("/api/export/domains.csv")
def export_domains_csv():
    """CSV of domain intel across all jobs, with optional filters.

    Same streaming pattern as :func:`export_ips_csv`. The label filter
    matches the dashboard's two-class view: ``label=SUSPICIOUS`` returns
    raw MALICIOUS rows too, with the label rewritten to SUSPICIOUS.
    """
    try:
        min_risk = int(request.args.get("min_risk", 0))
    except ValueError:
        abort(400, description="min_risk must be an integer")
    label = request.args.get("label", "").upper() or None
    day = request.args.get("date", "").strip() or None

    fields = ["job_id", "domain", "label", "risk_score", "confidence", "flags"]
    cursor = _index().iter_domains(day=day, min_risk=min_risk, label=label)
    fname = f"domains_{day or 'all'}.csv"
    return _streaming_csv_response(cursor, fields, fname)


def _streaming_csv_response(rows, fieldnames: list[str],
                            filename: str) -> Response:
    """Stream *rows* (an iterator of dicts) as a CSV download.

    Generates output one chunk at a time so a 100k-row export uses
    constant memory on the server. ``utf-8-sig`` BOM is emitted first
    for Excel compatibility, matching the legacy non-streaming path.
    """
    def gen():
        # BOM first so Excel auto-detects UTF-8.
        yield "﻿"
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fieldnames,
                                extrasaction="ignore")
        writer.writeheader()
        yield buf.getvalue()
        buf.seek(0); buf.truncate(0)
        for r in rows:
            writer.writerow({k: _csv_cell(r.get(k)) for k in fieldnames})
            yield buf.getvalue()
            buf.seek(0); buf.truncate(0)

    return Response(
        gen(),
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/reports/days")
def reports_days():
    """Return the distinct YYYY-MM-DD dates for which we have jobs.

    Backed by a ``GROUP BY day`` query against the index — O(distinct
    days) instead of O(jobs × report_bytes).
    """
    items = _index().days_with_jobs()
    return jsonify({"days": items, "total": len(items)})


def _parse_day(raw: str | None) -> str:
    """Validate an ISO date string; default to today (UTC)."""
    if not raw:
        return date.today().isoformat()
    try:
        return date.fromisoformat(raw).isoformat()
    except ValueError:
        abort(400, description="date must be YYYY-MM-DD")


@app.get("/api/reports/daily")
def reports_daily():
    """JSON aggregate of every job whose timestamp falls on <date>.

    Answered from the index in a handful of SQL queries instead of
    parsing every matching report.json.
    """
    day = _parse_day(request.args.get("date"))
    agg = _index().daily_aggregate(day)
    return jsonify({
        "date":                  day,
        "generated_at":          datetime.now(timezone.utc).isoformat(),
        "jobs_included":         agg["jobs_included"],
        "job_count":             agg["job_count"],
        "totals":                agg["totals"],
        "behaviour_breakdown":   agg["behaviour_breakdown"],
        "top_ips":               agg["top_ips"],
        "top_malicious_domains": agg["top_domains"],
    })


@app.get("/api/reports/daily.zip")
def reports_daily_zip():
    """ZIP containing every job folder whose timestamp falls on <date>,
    plus a daily_summary.json at the root."""
    day = _parse_day(request.args.get("date"))

    spool = tempfile.SpooledTemporaryFile(
        max_size=64 * 1024 * 1024, suffix=".zip"
    )
    included = 0
    try:
        with zipfile.ZipFile(spool, "w", zipfile.ZIP_DEFLATED) as zf:
            # Resolve which jobs belong to *day* via the index — a single SQL
            # query instead of parsing every report.json on disk.
            for jrow in _index().jobs_for_day(day):
                job_id = jrow["job_id"]
                included += 1
                job_dir = _safe_job_dir(job_id)
                for f in job_dir.rglob("*"):
                    if f.is_file():
                        zf.write(f, arcname=f.relative_to(job_dir.parent))
            # aggregate summary
            with app.test_request_context(f"/api/reports/daily?date={day}"):
                summary_json = reports_daily().get_data(as_text=True)
            zf.writestr(f"daily_summary_{day}.json", summary_json)
    except Exception:
        spool.close()
        raise

    if included == 0:
        spool.close()
        abort(404, description=f"No jobs found for {day}")

    return _stream_spooled_response(
        spool, "application/zip", f"honeypipe_daily_{day}.zip",
    )


# ── Error handlers (so dashboard gets clean JSON, not HTML) ──────

@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "not_found", "detail": str(e.description)}), 404


@app.errorhandler(400)
def bad_request(e):
    return jsonify({"error": "bad_request", "detail": str(e.description)}), 400


@app.errorhandler(500)
def server_error(e):
    return jsonify({"error": "server_error", "detail": str(e.description)}), 500


@app.errorhandler(InsufficientStorage)
def insufficient_storage(e):
    return jsonify({
        "error":  "insufficient_storage",
        "detail": str(e.description),
    }), 507


# ── Entry point ───────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse

    p = argparse.ArgumentParser(description="HoneyPipe API server")
    p.add_argument("--output", default="./output", help="Pipeline output directory")
    p.add_argument("--port",   default=5000, type=int)
    p.add_argument("--host",   default="127.0.0.1")
    args = p.parse_args()

    OUTPUT_DIR = Path(args.output).resolve()

    log.info("HoneyPipe API  →  http://%s:%s", args.host, args.port)
    log.info("Output dir     →  %s", OUTPUT_DIR)

    # Warm the CloudIPFilter singleton (63K CIDRs + GeoLite ASN mmdb) in
    # the background so the first IP-view request doesn't pay the ~2s
    # load synchronously — keeps even a cold first IP Profiles page well
    # under the 3s budget.
    def _warm_cloud():
        try:
            CloudIPFilter.get()
        except Exception as e:                                   # noqa: BLE001
            log.warning("CloudIPFilter warm failed (non-fatal): %s", e)
    threading.Thread(target=_warm_cloud, daemon=True).start()

    app.run(host=args.host, port=args.port, debug=False, threaded=True)
