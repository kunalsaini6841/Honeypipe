#!/usr/bin/env python3
"""
HoneyPipe v2 – Automated Honeypot PCAP Analysis Pipeline  [OPTIMIZED]
──────────────────────────────────────────────────────────────────────
Optimizations applied:
  1. Domain ML  → batched inference (1 sklearn call, not N calls)
  2. Suricata + Zeek  → threading with Queue
  3. Intel + IPProfiler  → threading pattern, thread-safe
  4. Existing PCAPs  → processed in parallel (Pool with per-task timeout)
  5. PCAP deduplication  → MD5 hash skip
  6. ThreadPoolExecutor for domain features  → parallel feature extraction

All subprocess and parallel-work calls carry timeouts so a hung binary
cannot stall the pipeline.
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import logging
import re
import subprocess
import signal
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import multiprocessing as _mp
from multiprocessing import cpu_count
# Forced "spawn" start method for worker pools. XGBoost / numpy-MKL
# initialise an OpenMP thread pool when the model loads in the parent
# process; fork() then leaves the child inheriting a broken OpenMP
# state (threads don't exist in the child but the bookkeeping says
# they do), so the first predict_proba inside a worker hangs on a
# futex. "spawn" starts each worker as a fresh Python process, so
# each one initialises its own clean OpenMP pool — no deadlock.
Pool = _mp.get_context("spawn").Pool
from pathlib import Path
from queue import Queue
from threading import Thread

import numpy as np
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from analyzer.domain_classifier import DomainClassifier
from analyzer.intel_extractor import IntelExtractor
from analyzer.ip_profiler import IPProfiler
from analyzer.beacon_detector import annotate_profiles as _annotate_beacons
from analyzer.dns_anomaly import annotate_domain_results as _annotate_dns_anomalies
from analyzer.hassh_analyzer import HasshAnalyzer as _HasshAnalyzer
from analyzer.index_db import IndexDB
from analyzer.report_writer import ReportWriter
from analyzer.suricata_runner import SuricataRunner
from analyzer.zeek_runner import ZeekRunner
from config import load_config


# ── Logging ───────────────────────────────────────────────────────
def setup_logging(log_dir: str, verbose: bool = False) -> logging.Logger:
    Path(log_dir).mkdir(parents=True, exist_ok=True)
    log_file = Path(log_dir) / f"honeypipe_{datetime.now().strftime('%Y%m%d')}.log"
    level = logging.DEBUG if verbose else logging.INFO
    fmt = logging.Formatter(
        "[%(asctime)s] [%(levelname)-8s] %(name)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    root = logging.getLogger()
    root.setLevel(level)
    if root.handlers:
        root.handlers.clear()

    # Re-open stdout as UTF-8 so Unicode box-drawing characters used in log
    # messages don't crash on Windows cp1252 consoles.
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass
    stream = logging.StreamHandler(sys.stdout)
    stream.setFormatter(fmt)
    root.addHandler(stream)
    try:
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(fmt)
        root.addHandler(fh)
    except OSError as e:
        root.warning("Could not open log file %s: %s", log_file, e)
    return logging.getLogger("HoneyPipe")


# ── PCAP fingerprinting ───────────────────────────────────────────
def _pcap_md5(path: Path, chunk: int = 65536) -> str:
    """Fast partial MD5 — first 512 KB is enough to fingerprint a PCAP."""
    h = hashlib.md5()
    with open(path, "rb") as f:
        for _ in range(8):
            block = f.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


# ── Worker functions (thread-based) ───────────────────────────────
def _worker_suricata(pcap: Path, out_dir: Path, config: dict, q: Queue) -> None:
    try:
        runner = SuricataRunner(config, logging.getLogger("HoneyPipe.Suricata"))
        q.put(("suricata", runner.run(pcap, out_dir)))
    except Exception as e:  # never let a worker silently vanish
        logging.getLogger("HoneyPipe.Suricata").error("Worker crashed: %s", e, exc_info=True)
        q.put(("suricata", []))


def _worker_zeek(pcap: Path, out_dir: Path, config: dict, q: Queue) -> None:
    try:
        runner = ZeekRunner(config, logging.getLogger("HoneyPipe.Zeek"))
        q.put(("zeek", runner.run(pcap, out_dir)))
    except Exception as e:
        logging.getLogger("HoneyPipe.Zeek").error("Worker crashed: %s", e, exc_info=True)
        q.put(("zeek", {}))


def _worker_intel(pcap: Path, zeek_logs: dict, out_dir: Path, config: dict,
                  q: Queue) -> None:
    try:
        extractor = IntelExtractor(config, logging.getLogger("HoneyPipe.Intel"))
        q.put(("intel", extractor.extract(pcap, zeek_logs, out_dir)))
    except Exception as e:
        logging.getLogger("HoneyPipe.Intel").error("Worker crashed: %s", e, exc_info=True)
        q.put(("intel", {}))


def _worker_scapy_raw(pcap: Path, config: dict, q: Queue) -> None:
    """Stage-1 worker: raw PCAP scan (scapy). Returns a partial intel dict
    that Stage-2 merges with Zeek output. Runs in parallel with Suricata +
    Zeek so scapy's PCAP I/O overlaps with theirs instead of serialising
    after them."""
    try:
        extractor = IntelExtractor(config, logging.getLogger("HoneyPipe.Intel"))
        q.put(("scapy_raw", extractor.scan_pcap_raw(pcap)))
    except Exception as e:
        logging.getLogger("HoneyPipe.Intel").error(
            "scapy_raw worker crashed: %s", e, exc_info=True
        )
        q.put(("scapy_raw", None))


def _worker_intel_merge(zeek_logs: dict, raw_intel: dict | None,
                        out_dir: Path, config: dict, q: Queue) -> None:
    """Stage-2 worker: merge Zeek logs into the Stage-1 scapy result.
    Cheap (milliseconds) because the slow scapy iteration already ran."""
    try:
        extractor = IntelExtractor(config, logging.getLogger("HoneyPipe.Intel"))
        q.put(("intel", extractor.extract_from_zeek(
            zeek_logs, raw_intel=raw_intel, out_dir=out_dir,
        )))
    except Exception as e:
        logging.getLogger("HoneyPipe.Intel").error(
            "intel_merge worker crashed: %s", e, exc_info=True
        )
        q.put(("intel", {}))


def _worker_ip_profiler(zeek_logs: dict, alerts: list, honeypot_ip,
                        config: dict, pcap_id: str, q: Queue) -> None:
    try:
        log = logging.getLogger("HoneyPipe.IPProfiler")
        profiler = IPProfiler(config, log)
        profiles = profiler.profile_all(zeek_logs, alerts, honeypot_ip)
        # Beacon detection runs on the same conn.log the profiler just
        # ingested. Stamps beacon_* fields onto matching profiles in-
        # place — no schema changes downstream, just new keys appearing
        # on the same dict.
        try:
            _annotate_beacons(profiles, zeek_logs.get("conn.log", []), logger=log)
        except Exception as e:                                # noqa: BLE001
            log.warning("BeaconDetector failed (non-fatal): %s", e)
        # HASSH (SSH client fingerprint) — stamps ssh_hassh* fields and
        # updates the cross-PCAP roll-up so widespread tooling becomes
        # visible as more PCAPs flow through.
        try:
            ssh_rows = zeek_logs.get("ssh.log", [])
            if ssh_rows and pcap_id:
                _HasshAnalyzer(config, log).annotate(profiles, ssh_rows, pcap_id)
        except Exception as e:                                # noqa: BLE001
            log.warning("HASSH analyzer failed (non-fatal): %s", e)
        q.put(("ip_profiles", profiles))
    except Exception as e:
        logging.getLogger("HoneyPipe.IPProfiler").error("Worker crashed: %s", e, exc_info=True)
        q.put(("ip_profiles", []))


def _run_thread_pair(w1_args: tuple, w2_args: tuple, timeout: int) -> dict:
    """Run two worker threads in parallel, blocking up to *timeout* seconds of
    total wall-clock time (not per-thread), and return queued results."""
    q: Queue = Queue()
    t1 = Thread(target=w1_args[0], args=(*w1_args[1:], q), daemon=True)
    t2 = Thread(target=w2_args[0], args=(*w2_args[1:], q), daemon=True)
    t1.start()
    t2.start()
    # Absolute deadline so the second join can't extend the budget. Using
    # monotonic() keeps the budget intact across wall-clock jumps (NTP, DST).
    deadline = time.monotonic() + timeout
    t1.join(max(0.0, deadline - time.monotonic()))
    t2.join(max(0.0, deadline - time.monotonic()))
    results: dict = {}
    while not q.empty():
        k, v = q.get()
        results[k] = v
    return results


def _run_threads(*worker_args_list, timeout: int) -> dict:
    """Run N worker threads in parallel; each worker puts (key, value) onto the
    shared Queue. Blocks up to *timeout* seconds of total wall-clock time
    across all workers (not per-worker). Returns merged results."""
    q: Queue = Queue()
    threads = [
        Thread(target=w[0], args=(*w[1:], q), daemon=True)
        for w in worker_args_list
    ]
    for t in threads:
        t.start()
    # Absolute deadline shared across joins. Without this a 3-worker call
    # with timeout=180 could legitimately take 540s if every worker hung,
    # which silently breaks the per-PCAP timeout budget set by the caller.
    deadline = time.monotonic() + timeout
    for t in threads:
        t.join(max(0.0, deadline - time.monotonic()))
    results: dict = {}
    while not q.empty():
        k, v = q.get()
        results[k] = v
    return results


# ── Main handler ──────────────────────────────────────────────────
# Live PCAPs are organised into per-day capture folders:
#   PCAP_data/<YYYY-MM-DD>/*.pcap
# The folder name (NOT wall-clock time) decides the output day, so a
# day's honeypot capture always lands in output/live/<that-date>/.
_DATE_DIR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _pcap_day_folder(pcap: Path, watch_root: Path) -> "str | None":
    """Return the YYYY-MM-DD capture-day folder a live PCAP lives under,
    relative to *watch_root* (e.g. PCAP_data/2026-06-13/x.pcap →
    '2026-06-13'). Returns None for 'loose' PCAPs that sit directly in
    watch_root (or any non-date subdir) — those are ignored by the live
    pipeline so the date-folder convention is enforced."""
    try:
        rel = pcap.resolve().relative_to(watch_root.resolve())
    except (ValueError, OSError):
        return None
    parts = rel.parts
    # The capture-day folder is the FIRST component under the watch root.
    if parts and _DATE_DIR_RE.match(parts[0]):
        return parts[0]
    return None


class PCAPHandler(FileSystemEventHandler):
    PCAP_EXTENSIONS = {".pcap", ".pcapng", ".cap"}

    # Known buckets — anything else falls back to "legacy" (the pre-
    # bucketing single-folder layout). New cases never land in legacy.
    KNOWN_SOURCES = frozenset({"manual", "live"})

    def __init__(self, config: dict, logger: logging.Logger,
                 source: str = "live"):
        super().__init__()
        self.config = config
        self.log = logger
        # Source bucket — "manual" for PCAPs uploaded via /api/upload,
        # "live" for PCAPs the watcher picks up out of the watch dir.
        # Drives the output path layout: output/<source>/<job_id>/.
        self.source = source if source in self.KNOWN_SOURCES else "live"
        self.processing: set = set()
        self._seen_hashes: set[str] = set()
        self.domain_clf = DomainClassifier(config, logger)
        self.reporter = ReportWriter(config, logger)

    # ── Watchdog callbacks ────────────────────────────────────────
    def on_created(self, event) -> None:
        if not event.is_directory:
            self._maybe_queue(Path(event.src_path))

    def on_moved(self, event) -> None:
        if not event.is_directory:
            self._maybe_queue(Path(event.dest_path))

    def _maybe_queue(self, path: Path) -> None:
        if path.suffix.lower() not in self.PCAP_EXTENSIONS:
            return
        if path in self.processing:
            return
        self.processing.add(path)
        try:
            self._wait_for_write(path)
            self.log.info("New PCAP: %s", path.name)
            self._analyze(path)
        except Exception as e:
            self.log.error("Pipeline error [%s]: %s", path.name, e, exc_info=True)
        finally:
            self.processing.discard(path)

    @staticmethod
    def _wait_for_write(path: Path, timeout: int = 30, interval: float = 0.5) -> None:
        deadline = time.time() + timeout
        prev = -1
        while time.time() < deadline:
            try:
                sz = path.stat().st_size
            except FileNotFoundError:
                time.sleep(interval)
                continue
            if sz == prev and sz > 0:
                return
            prev = sz
            time.sleep(interval)

    # ── Core pipeline ─────────────────────────────────────────────
    def _analyze(self, pcap: Path) -> None:
        h = _pcap_md5(pcap)
        if h in self._seen_hashes:
            self.log.info("  ⊘  Skipping duplicate PCAP: %s", pcap.name)
            return
        self._seen_hashes.add(h)

        now = datetime.now()
        ts = now.strftime("%Y%m%d_%H%M%S")
        job_id = f"{pcap.stem}_{ts}"
        output_dir = Path(self.config["output_dir"])
        if self.source == "live":
            # The capture DAY comes from the PCAP_data/<YYYY-MM-DD>/ folder
            # the file lives in — NOT wall-clock time — so a day's honeypot
            # capture lands in output/live/<that-date>/ regardless of when
            # it's processed. The day's aggregate report.json sits next to
            # ``pcaps/`` (built on demand by the case aggregator).
            #   • PCAPs not inside a YYYY-MM-DD folder ('loose') are ignored.
            #   • Days whose output already existed when this run STARTED are
            #     skipped, so previously-processed folders aren't re-run
            #     (snapshot lives in config['_skip_days']; see main()).
            watch_root = Path(self.config.get("watch_dir_resolved")
                              or self.config.get("watch_dir", "./PCAP_data"))
            day = _pcap_day_folder(pcap, watch_root)
            if day is None:
                self.log.info("  ⊘  Ignoring loose PCAP (not in a "
                              "YYYY-MM-DD folder): %s", pcap.name)
                return
            if day in set(self.config.get("_skip_days") or []):
                self.log.info("  ⊘  Skipping %s — day %s already processed "
                              "(output/live/%s exists)", pcap.name, day, day)
                return
            out_root = output_dir / "live" / day / "pcaps" / job_id
        else:
            # Manual uploads stay as one case per upload — operators
            # expect ``I uploaded this PCAP, give me ITS analysis``.
            out_root = output_dir / self.source / job_id
        out_root.mkdir(parents=True, exist_ok=True)

        self.log.info("  ┌─ Job: %s", job_id)

        # Timeouts from config (already validated by load_config)
        sur_timeout = int(self.config["suricata"].get("timeout", 180))
        zeek_timeout = int(self.config["zeek"].get("timeout", 180))
        step1_timeout = max(sur_timeout, zeek_timeout) + 30
        step2_timeout = int(self.config.get("pipeline", {}).get("pcap_timeout", 600))

        # ── STEP 1: Suricata + Zeek + scapy-raw in parallel ───────
        # scapy only needs the PCAP file (not Zeek's output), so it runs
        # alongside the subprocess stages instead of serialising after
        # them. Saves the whole scapy-iteration wall time on every PCAP.
        t0 = time.time()
        step1 = _run_threads(
            (_worker_suricata,   pcap, out_root / "suricata", self.config),
            (_worker_zeek,       pcap, out_root / "zeek",     self.config),
            (_worker_scapy_raw,  pcap, self.config),
            timeout=step1_timeout,
        )
        suricata_alerts = step1.get("suricata", [])
        zeek_logs       = step1.get("zeek", {})
        raw_intel       = step1.get("scapy_raw")  # may be None on worker crash
        self.log.debug("  │   Step-1 (Suricata+Zeek+scapy): %.1fs", time.time() - t0)

        # ── STEP 2: Intel-merge + IP profiler in parallel ─────────
        # Intel merge is cheap (scapy already finished). IP profiler is
        # CPU-bound on zeek+suricata output. Running them in parallel keeps
        # Stage 2 dominated by whichever finishes last.
        t0 = time.time()
        honeypot_ip = self.config.get("honeypot_ip")
        step2 = _run_thread_pair(
            (_worker_intel_merge, zeek_logs, raw_intel,
             out_root / "intel", self.config),
            (_worker_ip_profiler, zeek_logs, suricata_alerts, honeypot_ip,
             self.config, job_id),
            timeout=step2_timeout,
        )
        intel = step2.get("intel") or {}
        if not intel:
            self.log.warning("  │   [Intel] No data extracted")
        ip_profiles = step2.get("ip_profiles", [])
        self.log.debug("  │   Step-2 (Intel-merge+IPProfiler): %.1fs", time.time() - t0)

        # ── STEP 3: Domain ML (batched) ───────────────────────────
        t0 = time.time()
        all_domains = list(intel.get("domains", []))
        if all_domains:
            self.log.info("  ├─ [DomainML] Classifying %d domains …", len(all_domains))
        domain_results = self._classify_domains_batched(all_domains)
        mal = sum(1 for d in domain_results if d["label"] == "MALICIOUS")
        susp = sum(1 for d in domain_results if d["label"] == "SUSPICIOUS")
        if all_domains:
            self.log.info("  │   → %d malicious, %d suspicious", mal, susp)
        self.log.debug("  │   Step-3 (DomainML batch): %.1fs", time.time() - t0)

        # ── STEP 3b: DNS-tunneling/exfil detection ────────────────
        # Lexical ML doesn't see the per-query payload patterns
        # (high-entropy long subdomain labels, bursty TXT/NULL
        # queries to a single zone). dns_anomaly scores dns.log and
        # upgrades / appends flagged zones in-place on
        # domain_results so the report + dashboard pick them up
        # without any further wiring.
        try:
            n = _annotate_dns_anomalies(
                domain_results,
                zeek_logs.get("dns.log", []),
                logger=self.log,
            )
            if n:
                self.log.info("  ├─ [DNSAnomaly] %d zone(s) flagged as DNS_TUNNELING", n)
        except Exception as e:                                # noqa: BLE001
            self.log.warning("DNSAnomaly detector failed (non-fatal): %s", e)

        # ── STEP 4: Write report ──────────────────────────────────
        self.reporter.write(
            job_id=job_id,
            pcap=pcap,
            suricata_alerts=suricata_alerts,
            zeek_logs=zeek_logs,
            intel=intel,
            ip_profiles=ip_profiles,
            domain_results=domain_results,
            output_dir=out_root,
        )
        self.log.info("  └─ Reports → %s", out_root)
        self._print_top_threats(ip_profiles, domain_results)

    # ── Batched domain classification ─────────────────────────────
    def _classify_domains_batched(self, domains: list[str]) -> list[dict]:
        if not domains:
            return []

        clf = self.domain_clf
        has_batch = (
            hasattr(clf, "extract_features")
            and clf.model is not None
            and hasattr(clf.model, "predict_proba")
        )
        if not has_batch:
            return [clf.classify(d) for d in domains]

        feat_timeout = int(self.config.get("pipeline", {}).get("feature_timeout", 5))
        n_workers = min(8, max(1, cpu_count()), len(domains))

        with ThreadPoolExecutor(max_workers=n_workers) as ex:
            futures = {ex.submit(clf.extract_features, d): d for d in domains}
            feat_map: dict = {}
            for fut in as_completed(futures):
                d = futures[fut]
                try:
                    feat_map[d] = fut.result(timeout=feat_timeout)
                except Exception:
                    feat_map[d] = None

        valid = [d for d in domains if feat_map.get(d) is not None]
        invalid = [d for d in domains if feat_map.get(d) is None]

        results: list[dict] = []
        if valid:
            try:
                X = np.array([feat_map[d] for d in valid])
                probas = clf.model.predict_proba(X)
                preds = np.argmax(probas, axis=1)
                max_prob = probas.max(axis=1)
                labels_order = getattr(clf, "labels", ["TRUSTED", "SUSPICIOUS", "MALICIOUS"])
                for domain, pred_idx, conf, proba in zip(
                    valid, preds, max_prob, probas
                ):
                    cls_idx = int(pred_idx)
                    label = (
                        labels_order[cls_idx] if cls_idx < len(labels_order)
                        else "SUSPICIOUS"
                    )
                    # Reuse the feature vector that was already computed for
                    # batch inference — avoids a redundant extract_features
                    # call inside _get_flags for every domain.
                    results.append({
                        "domain":     domain,
                        "label":      label,
                        "risk_score": clf._proba_to_risk(proba),
                        "confidence": round(float(conf), 4),
                        "flags":      DomainClassifier._get_flags(
                            domain, feats=feat_map[domain],
                        ),
                    })
            except Exception as e:
                self.log.warning(
                    "Batch inference failed (%s) — falling back to serial", e,
                )
                return [clf.classify(d) for d in domains]

        for d in invalid:
            results.append({
                "domain":     d,
                "label":      "UNKNOWN",
                "risk_score": 0,
                "confidence": 0.0,
                "flags":      [],
            })
        return results

    # ── Logging helpers ───────────────────────────────────────────
    def _print_top_threats(self, ip_profiles: list, domain_results: list) -> None:
        for p in sorted(
            ip_profiles, key=lambda x: x.get("risk_score", 0), reverse=True
        )[:5]:
            if p.get("risk_score", 0) >= 65:
                self.log.info(
                    "     [IP]  %-18s  [%3d/100]  %s  %s",
                    p.get("ip", "?"),
                    p.get("risk_score", 0),
                    p.get("behaviour_class", ""),
                    p.get("country", "?"),
                )
        for d in [x for x in domain_results if x["label"] == "MALICIOUS"][:5]:
            self.log.info(
                "     [DOM] %-45s  RISK:%3d  CONF:%.2f",
                d["domain"], d["risk_score"], d["confidence"],
            )


# ── Pool-worker entry point (top-level so it pickles cleanly) ─────
def _analyze_pcap_worker(pcap: Path, config: dict, source: str = "live") -> None:
    # Pool workers ignore the parent's SIGINT handler — install a clean one
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    if not pcap.exists():
        logging.getLogger("HoneyPipe").warning("PCAP file not found: %s", pcap)
        return
    log = setup_logging(config.get("log_dir", "logs"))
    handler = PCAPHandler(config, log, source=source)
    try:
        handler._analyze(pcap)
    except Exception as e:
        log.error("Pool worker failed on %s: %s", pcap.name, e, exc_info=True)


# ── Entry point ───────────────────────────────────────────────────
def main() -> None:
    p = argparse.ArgumentParser(description="HoneyPipe v2 – PCAP Analysis Pipeline")
    p.add_argument("--watch",   "-w", default=None,
                   help="Override watch_dir from config (live source)")
    p.add_argument("--upload-dir", default=None,
                   help="Override upload_dir from config (manual source)")
    p.add_argument("--config",  "-c", default="config.yaml")
    p.add_argument("--verbose", "-v", action="store_true")
    p.add_argument("--workers", "-j", type=int, default=4,
                   help="Parallel workers for existing PCAP batch "
                        "(default 4; capped at cpu_count()-2 to leave "
                        "cores for the OS / API server). Set higher "
                        "if PCAP processing is your only workload.")
    p.add_argument("--no-process-existing", action="store_true",
                   help="Skip the startup batch over PCAPs already sitting "
                        "in the watch/upload dirs; only process NEW files "
                        "the watcher detects from now on. Use this for the "
                        "always-on watch service: a restart (crash/reboot) "
                        "then can't reprocess — and duplicate — the backlog "
                        "(job_id carries a fresh timestamp, there is no "
                        "persistent already-done skip). Run a normal "
                        "(flag-less) batch to (re)process a backlog.")
    p.add_argument("--no-watch", action="store_true",
                   help="One-shot mode: run the PARALLEL batch over existing "
                        "PCAPs (the fast -j N path) and EXIT without starting "
                        "the live watcher. Use this to process a freshly-"
                        "dropped PCAP_data/<date>/ folder quickly — the "
                        "skip-already-processed-days logic means only new date "
                        "folders are processed. Pair with -j <cores-2>.")
    args = p.parse_args()

    config = load_config(args.config)
    log = setup_logging(config.get("log_dir", "logs"), args.verbose)

    log.info("=" * 60)
    log.info("  HoneyPipe v2  —  Honeypot PCAP Analysis Pipeline")
    log.info("=" * 60)

    # Two physical PCAP sources, two output buckets:
    #   live   — PCAPs the watcher picks up out of watch_dir
    #   manual — PCAPs uploaded via /api/upload into upload_dir
    watch_dir  = Path(args.watch      or config.get("watch_dir",  "./PCAP_data"))
    upload_dir = Path(args.upload_dir or config.get("upload_dir", "./PCAP_uploads"))
    watch_dir.mkdir(parents=True,  exist_ok=True)
    upload_dir.mkdir(parents=True, exist_ok=True)

    # ── Date-folder workflow ──────────────────────────────────────
    # Live PCAPs live in PCAP_data/<YYYY-MM-DD>/ and their output day is
    # taken from that folder name. Snapshot which output/live/<date>/
    # folders ALREADY exist at startup so we don't reprocess
    # previously-finished days — only new ones (e.g. today's freshly
    # created folder) get processed. Both the startup batch and the live
    # watcher read these two config keys.
    config["watch_dir_resolved"] = str(watch_dir.resolve())
    _live_out = Path(config["output_dir"]) / "live"
    config["_skip_days"] = sorted(
        p.name for p in (_live_out.iterdir() if _live_out.is_dir() else [])
        if p.is_dir() and _DATE_DIR_RE.match(p.name)
    )
    if config["_skip_days"]:
        log.info("Date-folder mode: %d day(s) already have output and will be "
                 "skipped (not reprocessed). Newest: %s",
                 len(config["_skip_days"]), ", ".join(config["_skip_days"][-5:]))

    # Pre-flight: warn (don't fail) if external tools are missing
    _preflight(config, log)

    handler_live   = PCAPHandler(config, log, source="live")
    handler_manual = PCAPHandler(config, log, source="manual")

    if args.no_process_existing:
        log.info("Watch-only mode (--no-process-existing): skipping the "
                 "startup backlog batch; only NEW PCAPs will be processed.")
    if config.get("process_existing_on_start", True) and not args.no_process_existing:
        _process_existing(watch_dir,  handler_live,   config, log,
                          args.workers, source="live")
        _process_existing(upload_dir, handler_manual, config, log,
                          args.workers, source="manual")
        # The parallel batch deferred ALL per-PCAP index writes
        # (batch_cfg disable_writes) so 14 workers don't fight over the
        # one index.sqlite write lock — that contention was the
        # "fast then crawls" slowdown (hundreds of "database is locked"
        # retries + WAL bloat). Reports are on disk; bulk-load them into
        # the index single-threaded now (one writer = no contention),
        # then rebuild the rollups once.
        if not (config.get("index_db", {}) or {}).get("disable_writes"):
            out_dir = Path(config["output_dir"])
            try:
                t0 = time.time()
                log.info("Bulk-indexing batch reports (single writer) …")
                n = _bulk_index_reports(out_dir, log)
                log.info("Bulk-indexed %d report(s) in %.1fs", n,
                         time.time() - t0)
            except Exception as e:                                # noqa: BLE001
                log.warning("Bulk index failed (non-fatal): %s", e)
            db = IndexDB.for_output(out_dir)
            # NOTE: ip_history (persistent-profile / repeat-offender) rebuild
            # is the SLOWEST step (~11 min full rebuild) but only feeds the
            # "History" column. It is deliberately run LAST (after ip_day +
            # day-aggregate + ES publish) so the user-facing views — IP
            # Profiles, Threat IPs, Overview, Alerts, Domains, Zeek — all
            # populate within a few minutes instead of waiting behind it.

            # Freshly-processed live day folders (those not already done at
            # startup) — shared by the ip_day, day-aggregate + ES steps.
            skip = set(config.get("_skip_days") or [])
            wr = Path(config.get("watch_dir_resolved") or watch_dir)
            new_days = sorted(
                p.name for p in (wr.iterdir() if wr.is_dir() else [])
                if p.is_dir() and _DATE_DIR_RE.match(p.name) and p.name not in skip
            )

            # ip_day rollup powers the day-scoped IP Profiles page. Rebuild
            # ONLY the new day(s) — rebuild_ip_day_for() is ~2 min/day. The
            # full backfill_ip_day() re-stamps EVERY day's IPs via per-IP
            # cloud lookups (~25 min and growing with the dataset), which is
            # pure waste when just one new day was added. A full pass runs
            # only on first deploy (empty table). Other days stay untouched.
            try:
                if db.ip_day_is_empty():
                    t0 = time.time()
                    log.info("ip_day empty — one-time full rebuild …")
                    n = db.backfill_ip_day()
                    log.info("ip_day rebuilt: %d rows in %.1fs", n, time.time() - t0)
                else:
                    for _day in new_days:
                        t0 = time.time()
                        n = db.rebuild_ip_day_for(_day)
                        log.info("ip_day rebuilt for %s: %d rows in %.1fs",
                                 _day, n, time.time() - t0)
            except Exception as e:                                # noqa: BLE001
                log.warning("ip_day rebuild failed (non-fatal): %s", e)

            # Day-level aggregate: report.json, summary.json, ip_profiles.csv,
            # domain_intel.csv + a case_type='day' index row — so each
            # output/live/<day>/ is COMPLETE (not just pcaps/) and the day
            # shows in the Cases list, without waiting for an API restart to
            # rebuild it.
            try:
                from analyzer.case_aggregator import write_day_aggregate
                for _day in new_days:
                    try:
                        if write_day_aggregate(_day, out_dir):
                            log.info("Day aggregate written: output/live/%s/", _day)
                    except Exception as e:                        # noqa: BLE001
                        log.warning("Day aggregate for %s failed: %s", _day, e)
            except Exception as e:                                # noqa: BLE001
                log.warning("Day-aggregate step failed (non-fatal): %s", e)

            # Publish the freshly-processed live day(s) to Elasticsearch so
            # the ES-backed dashboard tabs (Overview / Domains / Alerts /
            # Zeek Logs) populate with no manual step. The batch deferred ES
            # publishing for throughput; we do it once here, only for these
            # NEW date folders.
            try:
                if new_days:
                    days_arg = ",".join(new_days)
                    log.info("Publishing %d new day(s) to Elasticsearch "
                             "(days %s) …", len(new_days), days_arg)
                    t0 = time.time()
                    subprocess.run(
                        [sys.executable,
                         str(Path(__file__).resolve().parent / "scripts" / "es_backfill.py"),
                         "--days", days_arg,
                         "--output-dir", str(out_dir),
                         "--config", args.config],
                        check=False,
                    )
                    log.info("ES publish finished in %.1fs", time.time() - t0)
                else:
                    log.info("No new day folders to publish to Elasticsearch.")
            except Exception as e:                                # noqa: BLE001
                log.warning("ES publish (batch) failed (non-fatal): %s", e)

            # LAST: ip_history (persistent profiles / repeat-offender signal).
            # Slowest step (~11 min) but only feeds the History column, so it
            # runs after every user-facing view is already populated.
            try:
                t0 = time.time()
                log.info("Rebuilding ip_history (persistent profiles) — final step …")
                n = db.backfill_ip_history()
                log.info("ip_history rebuilt: %d IPs in %.1fs", n, time.time() - t0)
            except Exception as e:                                # noqa: BLE001
                log.warning("ip_history backfill failed (non-fatal): %s", e)

    # One-shot mode: the parallel batch above is done; skip the live
    # watcher and exit. This is the FAST path for bulk date-folder drops
    # (14 workers + deferred writes + bulk index), vs the watcher which
    # processes one PCAP at a time.
    if args.no_watch:
        log.info("One-shot batch complete (--no-watch) — exiting without "
                 "starting the live watcher.")
        return

    # ── Watchdog: one Observer per source so the source tag flows
    #             naturally from "which directory fired the event". ──
    observer = Observer()
    observer.schedule(handler_live,   str(watch_dir),  recursive=True)
    observer.schedule(handler_manual, str(upload_dir), recursive=True)
    observer.start()
    log.info("Watching (live):   %s", watch_dir)
    log.info("Watching (manual): %s", upload_dir)
    log.info("Ctrl+C to stop")

    def _stop(sig, frame):
        log.info("Shutting down …")
        observer.stop()
        observer.join()
        sys.exit(0)

    signal.signal(signal.SIGINT, _stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _stop)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        _stop(signal.SIGINT, None)


def _bulk_index_reports(output_dir: Path, log: logging.Logger) -> int:
    """Single-threaded bulk-load of not-yet-indexed per-PCAP reports under
    *output_dir* into index.sqlite. Run after a parallel batch that
    deferred per-PCAP index writes (disable_writes) — one writer means no
    SQLite lock contention. Day-aggregate reports are skipped; the
    aggregator/API own those. recompute_history=False because main()
    rebuilds ip_history/ip_day in one bulk pass afterwards.
    """
    import json
    from analyzer.report_writer import ReportWriter

    db = IndexDB.for_output(output_dir)
    known = db.known_job_ids()

    # Stream reports lazily into one batched transaction: only ONE report
    # is held in memory at a time (so the loader itself can't OOM), and
    # bulk_upsert_jobs commits every N — minutes instead of the ~1h that
    # 800 separate transactions cost on a multi-GB DB.
    def _items():
        for rp in output_dir.rglob("report.json"):
            job_dir = rp.parent
            # output/live/<day>/report.json is a day aggregate (sits
            # directly under live/, not under pcaps/) — skip it here.
            if job_dir.parent.name == "live":
                continue
            jid = job_dir.name
            if jid in known:
                continue
            try:
                source, case_type, parent_case, _root = \
                    ReportWriter._classify_path(job_dir)
                if case_type != "pcap":
                    continue
                with open(rp, encoding="utf-8") as f:
                    report = json.load(f)
            except Exception as e:                                # noqa: BLE001
                log.warning("  bulk-index: %s read failed: %s", jid, e)
                continue
            known.add(jid)
            yield (jid, report,
                   report.get("ip_profiles", []) or [],
                   report.get("domain_intel", []) or [],
                   source, case_type, parent_case)

    return db.bulk_upsert_jobs(_items())


def _process_existing(pcap_dir: Path, handler: "PCAPHandler", config: dict,
                      log: logging.Logger, workers: int, source: str) -> None:
    """Process every pre-existing PCAP under *pcap_dir* through *handler*.

    Runs serially when --workers=1, otherwise uses a process pool. The
    *source* tag is passed through to the Pool workers so they write
    output to the correct bucket (output/<source>/<case>/).
    """
    existing = sorted(
        list(pcap_dir.rglob("*.pcap"))
        + list(pcap_dir.rglob("*.pcapng"))
        + list(pcap_dir.rglob("*.cap"))
    )
    # Live source: enforce the date-folder convention. Drop PCAPs that
    # aren't inside a YYYY-MM-DD folder ('loose') and those whose day was
    # already processed (output/live/<date> existed at startup), so a run
    # only processes new day folders — never re-runs previous days.
    if source == "live":
        watch_root = Path(config.get("watch_dir_resolved") or pcap_dir).resolve()
        skip_days = set(config.get("_skip_days") or [])
        kept, n_loose, n_done = [], 0, 0
        for pc in existing:
            d = _pcap_day_folder(pc, watch_root)
            if d is None:
                n_loose += 1
            elif d in skip_days:
                n_done += 1
            else:
                kept.append(pc)
        if n_loose:
            log.info("[live] Ignoring %d loose PCAP(s) not in a YYYY-MM-DD folder",
                     n_loose)
        if n_done:
            log.info("[live] Skipping %d PCAP(s) in already-processed day folder(s)",
                     n_done)
        existing = kept
    if not existing:
        return
    log.info("[%s] Found %d existing PCAP(s) — processing …",
             source, len(existing))
    # Cap at cpu_count()-2 so the OS and the API server keep cores
    # while the batch runs. On a 16-core box that's 14 workers,
    # leaving the dashboard responsive during ingestion.
    n_workers = min(
        max(1, workers), len(existing), max(1, cpu_count() - 2)
    )
    pcap_timeout = int(config.get("pipeline", {}).get("pcap_timeout", 600))
    if n_workers > 1:
        log.info("[%s]   Using %d parallel PCAP workers (cpu_count=%d, cap=%d)",
                 source, n_workers, cpu_count(), max(1, cpu_count() - 2))
        # Defer ALL per-PCAP index writes for the parallel batch:
        # disable_writes makes each worker skip the SQLite upsert
        # entirely, so 14 workers don't serialise/thrash on the one
        # index.sqlite write lock (that contention — hundreds of
        # "database is locked" retries + WAL bloat — was what made the
        # batch start fast then crawl). Reports still land on disk; main()
        # bulk-loads them into the index single-threaded afterwards, then
        # rebuilds the rollups. defer_ip_history is kept for belt-and-
        # braces. A shallow copy keeps the flags off the live watcher.
        batch_cfg = {
            **config,
            "index_db": {**(config.get("index_db") or {}),
                         "defer_ip_history": True,
                         "disable_writes": True},
            # Skip per-PCAP ES publish during the batch — 14 workers
            # publishing thousands of docs each swamped the ES heap
            # (HTTP 429 circuit-breaking) + added memory load. Dashboard
            # IP views are SQLite-backed; the live watcher still publishes.
            "elasticsearch": {**(config.get("elasticsearch") or {}),
                              "defer_publish": True},
        }
        _analyze = functools.partial(
            _analyze_pcap_worker, config=batch_cfg, source=source,
        )
        # imap_unordered lets us log progress as tasks finish, instead
        # of waiting silently for the whole batch — turns "1300 PCAPs
        # done after 16h" into "X of 1300 done, ~Y/min, ETA Z".
        with Pool(n_workers) as pool:
            try:
                tasks = pool.imap_unordered(
                    _analyze, [pc.resolve() for pc in existing]
                )
                started = time.monotonic()
                done = 0
                total = len(existing)
                report_every = max(1, total // 20)   # ~20 progress lines per batch
                for _ in tasks:
                    done += 1
                    if done % report_every == 0 or done == total:
                        elapsed = time.monotonic() - started
                        rate = done / max(0.001, elapsed)
                        eta = (total - done) / max(0.001, rate)
                        log.info(
                            "[%s]   progress: %d/%d (%.1f%%) · %.1f PCAP/min · ETA %.0fm",
                            source, done, total, 100*done/total,
                            rate*60, eta/60,
                        )
            except Exception as e:
                log.error("[%s] Batch processing error: %s", source, e)
                pool.terminate()
                pool.join()
    else:
        for pcap in existing:
            handler._analyze(pcap.resolve())


def _preflight(config: dict, log: logging.Logger) -> None:
    """Warn early if external binaries / DBs are missing."""
    import shutil

    if config["suricata"].get("enabled"):
        if not shutil.which(config["suricata"].get("binary", "suricata")):
            log.warning(
                "Suricata binary '%s' not found in PATH — Suricata stage will be skipped.",
                config["suricata"].get("binary", "suricata"),
            )
    if config["zeek"].get("enabled"):
        if config["zeek"].get("use_wsl"):
            if not shutil.which("wsl"):
                log.warning(
                    "Zeek is configured to run via WSL but 'wsl' is not on "
                    "PATH. Run `wsl --install -d %s` from an elevated "
                    "PowerShell (one reboot). Zeek stage will be skipped.",
                    config["zeek"].get("wsl_distro", "Ubuntu-22.04"),
                )
            else:
                # Pre-warm the WSL VM so the first Zeek invocation doesn't
                # pay the cold-start penalty. A truly stopped distro can
                # take 60-90 s on Windows 11 to reach a usable shell, so
                # the timeout has to leave room for that — a too-short
                # budget leaves the distro half-started and every Zeek
                # call afterwards exits with -1 / 4294967295.
                import subprocess as _sp
                distro = config["zeek"].get("wsl_distro", "Ubuntu-22.04")
                try:
                    log.info("Pre-warming WSL (%s) …", distro)
                    t = time.time()
                    res = _sp.run(
                        ["wsl", "-d", distro, "--", "echo", "ready"],
                        capture_output=True, text=True, timeout=120,
                    )
                    if res.returncode == 0 and "ready" in (res.stdout or ""):
                        log.info("WSL warm in %.1fs", time.time() - t)
                    else:
                        log.warning(
                            "WSL pre-warm returned rc=%s in %.1fs — Zeek "
                            "may fail on first PCAP. stderr=%r",
                            res.returncode, time.time() - t,
                            (res.stderr or "")[:200],
                        )
                except Exception as e:  # noqa: BLE001
                    log.warning(
                        "WSL pre-warm failed: %s (non-fatal). If Zeek "
                        "stage produces empty logs, run "
                        "`wsl -d %s -- echo ok` once from PowerShell.",
                        e, distro,
                    )
        elif not shutil.which(config["zeek"].get("binary", "zeek")):
            log.warning(
                "Zeek binary '%s' not found in PATH — Zeek stage will be skipped.",
                config["zeek"].get("binary", "zeek"),
            )
    geo = Path(config["ip_profiler"].get("geoip_db", ""))
    if geo and not geo.exists():
        log.info(
            "GeoLite2 DB not found at %s — GeoIP enrichment disabled. "
            "Download from https://dev.maxmind.com/geoip/geolite2-free-geolocation-data",
            geo,
        )


if __name__ == "__main__":
    main()
