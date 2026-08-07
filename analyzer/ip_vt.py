"""VirusTotal IP-address reputation lookup with a persistent SQLite cache
and per-key token-bucket rate limiters.

Used by the Threat IPs page to enrich *benign* IPs with a VT
malicious-engine score. The free VT tier is 4 req/min / 500 per day, so
lookups are bounded and cached — each IP is queried at most once, ever
(cache hits are free and instant). Uncached IPs are drained by background
workers at the configured rate so a lookup never blocks and never blows
the quota.

MULTIPLE API KEYS run in PARALLEL. Each key is an independent "lane" with
its own token bucket + daily counter and its own background worker, all
pulling from one shared queue. So N keys ≈ N× throughput (N×4/min,
N×500/day) — the way to make benign-IP scoring faster.

Keys come from config.file_intel.virustotal: `api_keys` (a list, or a
comma-separated string) and/or the legacy single `api_key` (still honoured
and merged in). A separate VT *endpoint* is used for IPs:
GET /api/v3/ip_addresses/{ip} -> last_analysis_stats.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import urllib.request
from pathlib import Path

_VT_IP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"


def _parse_keys(vt: dict) -> list[str]:
    """Collect every configured VT key, de-duped, order-preserving.
    Accepts `api_keys` (list or comma-separated string) plus the legacy
    single `api_key`."""
    keys: list[str] = []

    def _add(k) -> None:
        k = str(k or "").strip()
        if k and k not in keys:
            keys.append(k)

    raw = vt.get("api_keys")
    if isinstance(raw, (list, tuple)):
        for k in raw:
            _add(k)
    elif isinstance(raw, str):
        for k in raw.split(","):
            _add(k)
    _add(vt.get("api_key"))     # legacy single key, merged in last
    return keys


class IpVT:
    def __init__(self, config: dict, log, output_dir) -> None:
        vt = ((config.get("file_intel") or {}).get("virustotal") or {})
        self.keys = _parse_keys(vt)
        self.enabled = bool(vt.get("enabled")) and bool(self.keys)
        # rate/cap are PER KEY — total throughput scales with len(self.keys).
        self.rate = max(1, int(vt.get("rate_per_minute", 4)))
        self.daily_cap = int(vt.get("daily_cap", 500))
        self.db_path = Path(output_dir) / "ip_vt.sqlite"
        self.log = log
        # One lane per key: its own token bucket, daily counter, and worker.
        now = time.time()
        today = time.strftime("%Y-%m-%d")
        self._lanes: list[dict] = [
            {"key": k, "lock": threading.Lock(),
             "tokens": float(self.rate), "last_refill": now,
             "day": today, "day_count": 0, "worker": None}
            for k in self.keys
        ]
        # shared background lookup queue
        self._qlock = threading.Lock()
        self._queue: list[str] = []
        self._init_db()
        if self.enabled:
            self.log.info("VT IP enrichment: %d key(s) → up to %d req/min, "
                          "%d/day total", len(self.keys),
                          self.rate * len(self.keys),
                          self.daily_cap * len(self.keys))

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path, timeout=30)
        return c

    def _init_db(self) -> None:
        with self._conn() as c:
            # WAL so the parallel lane workers can write concurrently
            # without "database is locked" contention.
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA busy_timeout=30000")
            c.execute(
                """CREATE TABLE IF NOT EXISTS ip_vt(
                    ip TEXT PRIMARY KEY, malicious INT, suspicious INT,
                    harmless INT, undetected INT, total INT, checked_at TEXT)"""
            )

    # ── cache reads ───────────────────────────────────────────────
    def get_cached(self, ips: list[str]) -> dict:
        if not ips:
            return {}
        out: dict[str, dict] = {}
        with self._conn() as c:
            for i in range(0, len(ips), 500):
                chunk = ips[i:i + 500]
                ph = ",".join("?" * len(chunk))
                for r in c.execute(
                    f"SELECT ip,malicious,suspicious,total,checked_at "
                    f"FROM ip_vt WHERE ip IN ({ph})", chunk
                ):
                    out[r[0]] = {"malicious": r[1], "suspicious": r[2],
                                 "total": r[3], "checked_at": r[4]}
        return out

    # ── per-lane rate limiting (token bucket + daily cap) ─────────
    def _rate_ok(self, lane: dict) -> bool:
        """True (and spends one token) if *lane*'s key can fire now."""
        with lane["lock"]:
            now = time.time()
            lane["tokens"] = min(
                float(self.rate),
                lane["tokens"] + (now - lane["last_refill"]) * (self.rate / 60.0))
            lane["last_refill"] = now
            today = time.strftime("%Y-%m-%d")
            if today != lane["day"]:
                lane["day"], lane["day_count"] = today, 0
            if lane["day_count"] >= self.daily_cap:
                return False
            if lane["tokens"] >= 1.0:
                lane["tokens"] -= 1.0
                lane["day_count"] += 1
                return True
            return False

    # ── single VT IP fetch (writes to cache) ──────────────────────
    def _fetch(self, ip: str, api_key: str) -> None:
        req = urllib.request.Request(
            _VT_IP_URL.format(ip=ip), headers={"x-apikey": api_key})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                data = json.load(r)
            st = data["data"]["attributes"]["last_analysis_stats"]
            m, s = int(st.get("malicious", 0)), int(st.get("suspicious", 0))
            h, u = int(st.get("harmless", 0)), int(st.get("undetected", 0))
            with self._conn() as c:
                c.execute(
                    "INSERT OR REPLACE INTO ip_vt"
                    "(ip,malicious,suspicious,harmless,undetected,total,checked_at)"
                    " VALUES(?,?,?,?,?,?,?)",
                    (ip, m, s, h, u, m + s + h + u,
                     time.strftime("%Y-%m-%dT%H:%M:%SZ")),
                )
        except Exception as e:  # noqa: BLE001 — VT must never raise into a request
            self.log.debug("VT IP lookup failed for %s: %s", ip, e)

    # ── background queue ──────────────────────────────────────────
    def enqueue(self, ips: list[str]) -> int:
        """Queue uncached IPs for background lookup; returns queue length.
        Ensures one worker per key is running so all lanes drain in
        parallel."""
        if not self.enabled:
            return 0
        cached = self.get_cached(ips)
        with self._qlock:
            have = set(self._queue)
            for ip in ips:
                if ip and ip not in cached and ip not in have:
                    self._queue.append(ip)
                    have.add(ip)
            qlen = len(self._queue)
            self._ensure_workers()
        return qlen

    def _ensure_workers(self) -> None:
        """Start a background worker for any lane whose worker isn't alive.
        Must be called holding _qlock."""
        for idx, lane in enumerate(self._lanes):
            w = lane.get("worker")
            if not (w and w.is_alive()):
                w = threading.Thread(target=self._drain, args=(lane,),
                                     daemon=True, name=f"ip-vt-worker-{idx}")
                lane["worker"] = w
                w.start()

    def _drain(self, lane: dict) -> None:
        """One lane's worker: claim an IP only when this lane's key can
        spend a token right now (so no token is wasted on an empty queue
        and no IP is duplicated across lanes), then fetch it."""
        while True:
            ip = None
            with self._qlock:
                if not self._queue:
                    return                      # nothing left — exit
                if self._rate_ok(lane):
                    ip = self._queue.pop(0)     # claim atomically
            if ip is None:
                time.sleep(1.5)                 # lane throttled — yield, retry
                continue
            self._fetch(ip, lane["key"])

    def queue_len(self) -> int:
        with self._qlock:
            return len(self._queue)
