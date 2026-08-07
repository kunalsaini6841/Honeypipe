#!/usr/bin/env python3
"""
run_all.py — HoneyPipe launcher + auto-ingest supervisor

    1. api.py            (Flask API + dashboard on :5000) — started once
    2. browser           (http://localhost:5000)
    3. watch loop        polls PCAP_data/<YYYY-MM-DD>/ and runs the FAST
                         parallel batch (main.py --no-watch) whenever a new
                         day folder appears, so dropping a folder is enough
                         to get it analysed — no manual re-run.

Why a polling watch loop (not the watchdog/inotify watcher):
  • The old inotify watcher processed PCAPs ONE AT A TIME (slow) and died
    when the host ran out of inotify watches.
  • Polling for new *date folders* and running the proven parallel
    `main.py --no-watch` batch for each gives auto-ingest AT BATCH SPEED
    (14 workers) with no inotify dependency.

The batch's skip-already-processed-days logic means each run only touches
folders that don't yet have output/live/<date>/, so the loop is safe to
fire repeatedly. The API is started with HONEYPIPE_SKIP_STARTUP_BACKFILL
so it only READS while the batch owns the index build (no write-lock
collision).

Workflow: create PCAP_data/<YYYY-MM-DD>/, drop the day's PCAPs in — it gets
picked up within one poll interval (after the folder stops changing).

Ctrl+C cleanly terminates everything. Stdlib only.
"""
from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

processes: list[subprocess.Popen] = []

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_PCAP_EXTS = (".pcap", ".pcapng", ".cap")
POLL_SECONDS = 20      # how often to scan for new day folders
SETTLE_SECONDS = 30    # a folder must be idle this long before we process it
PCAP_ROOT = Path("PCAP_data")
LIVE_OUT = Path("output") / "live"


def _worker_count() -> int:
    n = max(1, (os.cpu_count() or 2) - 2)
    try:
        return int(os.environ.get("HONEYPIPE_WORKERS", n))
    except ValueError:
        return n


def _date_dirs(root: Path) -> set:
    if not root.is_dir():
        return set()
    return {p.name for p in root.iterdir() if p.is_dir() and _DATE_RE.match(p.name)}


def _folder_settled(folder: Path) -> bool:
    """True if the folder has PCAPs and none were modified in the last
    SETTLE_SECONDS — i.e. the drop/copy has finished."""
    mtimes = [f.stat().st_mtime
              for ext in _PCAP_EXTS for f in folder.rglob(f"*{ext}")]
    return bool(mtimes) and (time.time() - max(mtimes)) >= SETTLE_SECONDS


def _pending_folders() -> list:
    """Date folders in PCAP_data that have no output/live/<date>/ yet and
    have finished receiving files."""
    done = _date_dirs(LIVE_OUT)
    out = []
    for d in sorted(_date_dirs(PCAP_ROOT)):
        if d in done:
            continue
        if _folder_settled(PCAP_ROOT / d):
            out.append(d)
    return out


def run_batch(n_workers: int) -> None:
    print(f"[+] New PCAP day folder(s) detected — running parallel batch "
          f"(workers={n_workers}) …", flush=True)
    p = subprocess.Popen([
        sys.executable, "main.py",
        "--watch",  "./PCAP_data",
        "--config", "config.yaml",
        "-j", str(n_workers),
        "--no-watch",
    ])
    processes.append(p)
    p.wait()
    print(f"[+] Batch complete (exit {p.returncode}). Dashboard updated.",
          flush=True)


def start_api() -> None:
    """Start the dashboard API once (skip its startup backfill — the batch
    owns the index build), or reuse one already on :5000."""
    if _api_up():
        print("[+] API already running on :5000 — reusing it.")
    else:
        print("[+] Starting API server (dashboard)…")
        api_env = {**os.environ, "HONEYPIPE_SKIP_STARTUP_BACKFILL": "1"}
        processes.append(subprocess.Popen([
            sys.executable, "api.py", "--output", "./output", "--port", "5000",
        ], env=api_env))
        wait_for_api()
    print("[+] Opening dashboard…")
    webbrowser.open("http://localhost:5000")


def watch_loop(n_workers: int) -> None:
    print(f"[*] Watching PCAP_data/<YYYY-MM-DD>/ for new captures "
          f"(poll {POLL_SECONDS}s · settle {SETTLE_SECONDS}s). "
          f"Drop a day folder to ingest it.", flush=True)
    while True:
        try:
            if _pending_folders():
                run_batch(n_workers)
        except Exception as e:                                   # noqa: BLE001
            print(f"[!] watch loop error: {e}", flush=True)
        time.sleep(POLL_SECONDS)


def _api_up() -> bool:
    try:
        with urllib.request.urlopen(
            "http://localhost:5000/api/health", timeout=2
        ) as r:
            return r.status == 200
    except Exception:
        return False


def wait_for_api(timeout: int = 20) -> None:
    print("[*] Waiting for API to be ready…")
    for _ in range(timeout):
        if _api_up():
            print("[OK] API is ready")
            return
        time.sleep(1)
    print("[!] API did not respond in %ds — continuing anyway" % timeout)


def shutdown(sig=None, frame=None) -> None:
    print("\n[!] Shutting down all services…")
    for p in processes:
        try:
            p.terminate()
        except Exception:
            pass
    for p in processes:
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
    print("[OK] All services stopped")
    sys.exit(0)


if __name__ == "__main__":
    signal.signal(signal.SIGINT, shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, shutdown)

    workers = _worker_count()
    start_api()
    # The first loop iteration processes any existing unprocessed day
    # folders; subsequent iterations pick up newly-dropped ones.
    watch_loop(workers)
