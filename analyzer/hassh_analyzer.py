"""
hassh_analyzer.py
─────────────────
Cross-PCAP statistical tracking of SSH client/server fingerprints
(HASSH — see :file:`zeek_scripts/hassh.zeek`).

What this catches
─────────────────
A single attacker can rotate through hundreds of source IPs (botnet,
VPN-hopping, residential-proxy rented by the hour) but their **tooling
stays the same**. The SSH client they use — Go's x/crypto, libssh2,
paramiko, jsch, Mirai's hard-coded library — always announces the same
algorithm preferences in the SSH KEXINIT, so its HASSH never changes.

When you see one HASSH appear across many PCAPs from many ASNs, that's
no longer "a couple of bored SREs scanning" — it's an automated tool
worth tracking. Common cutoffs in production:

* known-bad HASSH (from threat-intel blocklist): always flag
* HASSH seen across ≥ 20 PCAPs AND ≥ 20 ASNs: flag as automated tool

Persistence
───────────
We keep a SQLite roll-up at ``output/hassh_stats.sqlite``. Each pipeline
run inserts one row per (hassh, pcap_id, src_ip) so re-running the same
PCAP doesn't inflate the count. ASN comes from the IPProfiler's GeoIP
lookup so it's free.

What gets stamped onto IP profiles
───────────────────────────────────
For each IP with at least one SSH session::

    profile["ssh_hassh"]              = "4e066189c3bbeec38c99b1855113733a"
    profile["ssh_client"]             = "SSH-2.0-Go"
    profile["ssh_hassh_known_bad"]    = False
    profile["ssh_hassh_widespread"]   = True
    profile["ssh_hassh_pcap_count"]   = 47
    profile["ssh_hassh_asn_count"]    = 32

Config
──────
``hassh.blocklist`` in config.yaml (a list of MD5 strings) gives you
"always flag" entries. Default is empty — populate from
abuse.ch / your own incident corpus / HASSH feeds.
"""
from __future__ import annotations

import json
import logging
import sqlite3
import threading
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional


WIDESPREAD_PCAP_THRESHOLD = 20
WIDESPREAD_ASN_THRESHOLD  = 20


class HasshAnalyzer:
    """SQLite-backed roll-up + per-PCAP annotator."""

    def __init__(self, config: dict, logger: logging.Logger,
                 output_dir: Path | None = None):
        cfg = config.get("hassh", {}) or {}
        self.log = logger.getChild("HASSH")

        # Known-bad HASSHes — drop in from any threat-intel source.
        # Case-insensitive, hex md5 (no separators).
        self.blocklist: set[str] = {
            (h or "").lower().strip()
            for h in (cfg.get("blocklist") or []) if h
        }

        default_db = (output_dir or Path("output")) / "hassh_stats.sqlite"
        db_path = Path(cfg.get("cache_path") or default_db)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(db_path), check_same_thread=False,
                                   isolation_level=None)
        self._db_lock = threading.Lock()
        self._init_schema()
        self.log.info("HASSH analyzer initialised · blocklist=%d entries · "
                      "stats_db=%s", len(self.blocklist), db_path)

    def _init_schema(self):
        with self._db_lock:
            self._db.execute("""
                CREATE TABLE IF NOT EXISTS hassh_seen (
                    hassh         TEXT NOT NULL,
                    pcap_id       TEXT NOT NULL,
                    src_ip        TEXT NOT NULL,
                    asn           TEXT,
                    client_banner TEXT,
                    first_seen_at TEXT NOT NULL,
                    PRIMARY KEY (hassh, pcap_id, src_ip)
                )
            """)
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS hassh_seen_hassh "
                "ON hassh_seen(hassh)"
            )

    # ── annotation entry point ─────────────────────────────────

    def annotate(self,
                 ip_profiles: list[dict],
                 ssh_rows: Iterable[dict],
                 pcap_id: str) -> int:
        """Stamp ssh_hassh* fields onto matching ``ip_profiles`` entries
        and update the cross-PCAP stats table. Returns the count of
        profiles enriched."""
        if not ip_profiles or not ssh_rows:
            return 0

        # ── 1. group HASSHes by source IP for THIS PCAP ──
        per_ip_hashes: dict[str, list[str]] = {}
        per_ip_banners: dict[str, str] = {}
        for r in ssh_rows:
            src = (r.get("id.orig_h") or r.get("src_ip") or "").strip()
            h   = (r.get("hassh") or "").lower().strip()
            if not src or not h or h == "-":
                continue
            per_ip_hashes.setdefault(src, []).append(h)
            banner = (r.get("client") or "").strip()
            if banner and banner != "-" and src not in per_ip_banners:
                per_ip_banners[src] = banner

        if not per_ip_hashes:
            return 0

        # ── 2. roll up new observations into SQLite ──
        ip_to_profile = {p.get("ip"): p for p in ip_profiles if p.get("ip")}
        now = datetime.now(timezone.utc).isoformat()
        with self._db_lock:
            for ip, hashes in per_ip_hashes.items():
                hassh = Counter(hashes).most_common(1)[0][0]
                prof = ip_to_profile.get(ip)
                asn = ((prof or {}).get("asn") or "").strip() or "unknown"
                banner = per_ip_banners.get(ip, "")
                self._db.execute(
                    "INSERT OR IGNORE INTO hassh_seen "
                    "(hassh, pcap_id, src_ip, asn, client_banner, first_seen_at) "
                    "VALUES (?,?,?,?,?,?)",
                    (hassh, pcap_id, ip, asn, banner, now),
                )

        # ── 3. for each IP, fetch current cross-PCAP stats + stamp ──
        enriched = 0
        for ip, hashes in per_ip_hashes.items():
            prof = ip_to_profile.get(ip)
            if prof is None:
                continue
            hassh = Counter(hashes).most_common(1)[0][0]
            with self._db_lock:
                row = self._db.execute(
                    "SELECT COUNT(DISTINCT pcap_id), COUNT(DISTINCT asn) "
                    "FROM hassh_seen WHERE hassh = ?",
                    (hassh,),
                ).fetchone()
            pcap_count = int(row[0] or 0)
            asn_count  = int(row[1] or 0)
            known_bad  = hassh in self.blocklist
            widespread = (pcap_count >= WIDESPREAD_PCAP_THRESHOLD
                          and asn_count >= WIDESPREAD_ASN_THRESHOLD)

            prof["ssh_hassh"]            = hassh
            prof["ssh_client"]           = per_ip_banners.get(ip, "")
            prof["ssh_hassh_known_bad"]  = known_bad
            prof["ssh_hassh_widespread"] = widespread
            prof["ssh_hassh_pcap_count"] = pcap_count
            prof["ssh_hassh_asn_count"]  = asn_count
            enriched += 1

        flagged = sum(1 for ip in per_ip_hashes
                      if ip in ip_to_profile
                      and (ip_to_profile[ip].get("ssh_hassh_known_bad")
                           or ip_to_profile[ip].get("ssh_hassh_widespread")))
        if flagged:
            self.log.info(
                "  │   HASSH: %d source IP(s) enriched, %d flagged "
                "(known-bad or widespread)", enriched, flagged
            )
        elif enriched:
            self.log.debug("  │   HASSH: %d source IP(s) enriched (no flags)",
                           enriched)
        return enriched
