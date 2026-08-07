"""
ip_profiler.py
──────────────
For every IP seen in the PCAP, aggregates ALL observable behaviour across
Zeek logs and Suricata alerts, then classifies it into a threat behaviour
class.

Output per IP
─────────────
  ip, country, city, asn, org,
  behaviour_class  (Port Scanner | Brute Forcer | Web Scanner |
                    Botnet C2   | Malware Dropper | Data Exfil |
                    DDoS Agent  | Reconnaissance  | Benign     | Unknown)
  risk_score       (0–100)
  ports_targeted   [list of unique dst ports]
  protocols        [TCP/UDP/ICMP/…]
  services         [HTTP/HTTPS/SSH/FTP/…]
  connection_count
  total_bytes
  packet_count
  flags_observed   [SYN | RST | FIN | URG | …]
  suricata_alerts  [list of signatures triggered]
  zeek_evidence    {http_requests, dns_queries, ssl_snis, smtp, files}
  first_seen / last_seen  (ISO timestamps)
  direction        INBOUND | OUTBOUND | BOTH
  ioc_hits         [known bad list matches]
  raw_behaviour_signals [list of descriptive strings]
"""

import ipaddress
import logging
import socket
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from analyzer.cloud_ip_filter import CloudIPFilter

_UTC = timezone.utc

# ─── GeoIP (optional) ────────────────────────────────────────────────────────
try:
    import geoip2.database
    _GEOIP_OK = True
except ImportError:
    _GEOIP_OK = False

# ─── Behaviour classification thresholds ─────────────────────────────────────

# Minimum unique destination ports to call something a port scan
_PORTSCAN_THRESHOLD     = 15
_BRUTE_SSH_THRESHOLD    = 5   # repeated SSH connections
_BRUTE_HTTP_THRESHOLD   = 10  # 401/403 responses to same host
_WEB_SCAN_UA_KEYWORDS   = [
    "zgrab", "zmap", "masscan", "nmap", "nikto", "dirbuster",
    "nuclei", "wfuzz", "gobuster", "sqlmap", "curl/", "python-requests",
    "go-http-client", "libwww-perl", "wget/", "mirai", "mozi",
]
_C2_BEACON_PORTS        = {1337, 4444, 6667, 7777, 8888, 9999,
                            31337, 12345, 54321, 1234, 65535}
_EXFIL_HINT_PORTS       = {21, 22, 25, 587, 443, 8443, 8080}


def _kw(haystack: str, keywords: tuple[str, ...]) -> bool:
    """True if any of the keywords occur in the haystack string.

    Used to scan a single concatenation of all signature wording +
    Suricata category labels so generic signatures whose category is
    specific (e.g. "GENERIC ATTACK" + category "A Network Trojan was
    detected") still match the right behaviour bucket.
    """
    return any(k in haystack for k in keywords)

# Well-known service port map
_PORT_SERVICE: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5900: "VNC", 6379: "Redis",
    27017: "MongoDB", 9200: "Elasticsearch", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 1883: "MQTT", 5432: "PostgreSQL",
}


# ─── Helper: RFC-1918 check ───────────────────────────────────────────────────

def _is_routable(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local)
    except ValueError:
        return False


# ─── Main profiler ────────────────────────────────────────────────────────────

class IPProfiler:
    """
    Build per-IP activity profiles from Zeek logs + Suricata alerts.
    Optionally enrich with GeoIP / MaxMind data.
    """

    def __init__(self, config: dict, logger: logging.Logger):
        self.cfg = config.get("ip_profiler", {})
        self.log = logger.getChild("IPProfiler")
        self._geo = self._open_geo()
        # Shared singleton — first instantiation across the whole process
        # loads the CSV; subsequent IPProfiler() calls reuse it.
        self._cloud = CloudIPFilter.get()

    # ─── Public API ───────────────────────────────────────────────────────────

    def profile_all(
        self,
        zeek_logs: dict[str, list[dict]],
        suricata_alerts: list[dict],
        honeypot_ip: Optional[str] = None,
    ) -> list[dict]:
        """
        Return a list of IP profile dicts, one per unique IP.
        """
        self.log.info("  ├─ [IPProfiler] Building IP behaviour profiles …")

        raw: dict[str, dict] = defaultdict(self._empty_profile)

        self._ingest_conn(raw, zeek_logs.get("conn.log", []), honeypot_ip)
        self._ingest_http(raw, zeek_logs.get("http.log", []))
        self._ingest_dns(raw, zeek_logs.get("dns.log", []))
        self._ingest_ssl(raw, zeek_logs.get("ssl.log", []))
        self._ingest_smtp(raw, zeek_logs.get("smtp.log", []))
        self._ingest_files(raw, zeek_logs.get("files.log", []))
        self._ingest_suricata(raw, suricata_alerts)

        profiles = []
        for ip, data in raw.items():
            if not _is_routable(ip):
                continue
            profile = self._build_profile(ip, data)
            profiles.append(profile)

        # Sort by risk descending
        profiles.sort(key=lambda p: p["risk_score"], reverse=True)
        self.log.info(f"  │   Profiled {len(profiles)} routable IPs")
        return profiles

    # ─── Ingestion ────────────────────────────────────────────────────────────

    def _ingest_conn(self, raw, rows, honeypot_ip):
        for r in rows:
            src = r.get("id.orig_h")
            dst = r.get("id.resp_h")
            dport = self._int(r.get("id.resp_p"))
            proto = (r.get("proto") or "").upper()
            service = (r.get("service") or "").upper()
            state = (r.get("conn_state") or "")
            duration = self._float(r.get("duration"))
            orig_bytes = self._int(r.get("orig_bytes")) or 0
            resp_bytes = self._int(r.get("resp_bytes")) or 0
            orig_pkts  = self._int(r.get("orig_pkts")) or 0
            ts = r.get("ts")

            for ip, role in [(src, "SRC"), (dst, "DST")]:
                if not ip:
                    continue
                p = raw[ip]

                if role == "SRC":
                    p["dst_ports"].add(dport) if dport else None
                    p["dst_ips"].add(dst) if dst else None
                    p["bytes_sent"] += orig_bytes
                    p["bytes_recv"] += resp_bytes
                    p["pkts_sent"]  += orig_pkts
                else:
                    p["src_ports"].add(dport) if dport else None

                p["protocols"].add(proto)
                if service:
                    p["services"].add(service)
                p["conn_states"][state] = p["conn_states"].get(state, 0) + 1
                p["connection_count"] += 1
                self._update_time(p, ts)

                if honeypot_ip and dst == honeypot_ip:
                    p["direction"].add("INBOUND")
                elif honeypot_ip and src == honeypot_ip:
                    p["direction"].add("OUTBOUND")

    def _ingest_http(self, raw, rows):
        for r in rows:
            src = r.get("id.orig_h")
            if not src:
                continue
            p = raw[src]
            method   = r.get("method") or ""
            uri      = r.get("uri") or ""
            host     = r.get("host") or ""
            ua       = r.get("user_agent") or ""
            status   = r.get("status_code") or ""
            resp_len = self._int(r.get("response_body_len")) or 0

            p["http_requests"].append({
                "method": method, "uri": uri[:200],
                "host": host, "status": status,
                "resp_bytes": resp_len,
            })
            if ua:
                p["user_agents"].add(ua)
                ua_lo = ua.lower()
                for kw in _WEB_SCAN_UA_KEYWORDS:
                    if kw in ua_lo:
                        p["scanner_uas"].add(ua)

    def _ingest_dns(self, raw, rows):
        for r in rows:
            src = r.get("id.orig_h")
            if not src:
                continue
            q = r.get("query") or ""
            raw[src]["dns_queries"].add(q.lower())

    def _ingest_ssl(self, raw, rows):
        for r in rows:
            src = r.get("id.orig_h")
            if not src:
                continue
            sni = r.get("server_name") or ""
            ja3 = r.get("ja3") or ""
            if sni:
                raw[src]["ssl_snis"].add(sni.lower())
            if ja3:
                raw[src]["ja3"].add(ja3)

    def _ingest_smtp(self, raw, rows):
        for r in rows:
            src = r.get("id.orig_h")
            if not src:
                continue
            raw[src]["smtp"].append({
                "from": r.get("mailfrom"),
                "to":   r.get("rcptto"),
                "subj": r.get("subject"),
            })

    def _ingest_files(self, raw, rows):
        for r in rows:
            src = r.get("id.orig_h") or r.get("tx_hosts") or ""
            if not src:
                continue
            raw[src]["files"].append({
                "mime": r.get("mime_type"),
                "size": self._int(r.get("total_bytes")),
                "sha256": r.get("sha256"),
                "source": r.get("source"),
            })

    def _ingest_suricata(self, raw, alerts):
        for evt in alerts:
            if evt.get("event_type") != "alert":
                continue
            src = evt.get("src_ip")
            dst = evt.get("dest_ip")
            a   = evt.get("alert", {})
            sig = a.get("signature", "")
            # Suricata's broader bucket — "A Network Trojan was
            # detected", "Attempted Information Leak", etc. Useful
            # for classification when signature wording is generic.
            cat = a.get("category", "")
            sev = a.get("severity", 3)

            for ip in (src, dst):
                if ip:
                    raw[ip]["suricata_sigs"].append({
                        "signature": sig,
                        "category":  cat,
                        "severity":  sev,
                        "src":  f"{evt.get('src_ip')}:{evt.get('src_port')}",
                        "dst":  f"{evt.get('dest_ip')}:{evt.get('dest_port')}",
                        "ts":   evt.get("timestamp"),
                    })

    # ─── Profile builder ──────────────────────────────────────────────────────

    def _build_profile(self, ip: str, data: dict) -> dict:
        # Pre-compute the lowered Suricata haystack used by both
        # _classify and _score_to_class. The legacy implementation built
        # this twice — once in each function — so the per-IP cost was
        # 2× the iteration over data["suricata_sigs"].
        sigs_lower = [(s.get("signature", "") or "").lower()
                      for s in data["suricata_sigs"]]
        cats_lower = [(s.get("category", "") or "").lower()
                      for s in data["suricata_sigs"]]
        haystack = " ".join(sigs_lower + cats_lower)

        # ── Behaviour classification ──
        behaviour_class, signals, risk = self._classify(
            ip, data, haystack, sigs_lower,
        )

        # ── GeoIP ──
        geo = self._geoip(ip)

        # ── Public cloud-provider tagging ──
        # Used by the dashboard to drop these rows from the Threat IPs
        # surface (they still appear in the IP Profiles page so an
        # operator can audit them). Empty string means "not a cloud IP".
        cloud_hit  = self._cloud.lookup(ip)
        cloud_prov = cloud_hit["provider"] if cloud_hit else ""
        cloud_cidr = cloud_hit["cidr"]     if cloud_hit else ""

        # ── Service list ──
        services = set(data["services"])
        for port in data["dst_ports"]:
            svc = _PORT_SERVICE.get(port)
            if svc:
                services.add(svc)

        direction = list(data["direction"]) or ["UNKNOWN"]
        if len(direction) == 2:
            direction = ["BOTH"]

        return {
            # ── Identity ──
            # Empty strings (not "Unknown" / "--") so the dashboard can
            # cleanly distinguish "no GeoIP info" from a genuine country
            # name. Private IPs and IPs not in the GeoLite2 DB land here.
            "ip":            ip,
            "country":       geo.get("country", ""),
            "country_code":  geo.get("country_code", ""),
            "city":          geo.get("city", ""),
            "asn":           geo.get("asn", ""),
            "org":           geo.get("org", ""),

            # ── Cloud-provider whitelist ──
            # Non-empty when the IP belongs to a public cloud range
            # (AWS / Azure / GCP / Cloudflare / DigitalOcean / Fastly /
            # Linode / Oracle / Vultr). The dashboard filters these out
            # of the Threat IPs view.
            "cloud_provider": cloud_prov,
            "cloud_cidr":     cloud_cidr,

            # ── Classification ──
            "behaviour_class": behaviour_class,
            "risk_score":      risk,
            "direction":       direction[0],
            "raw_behaviour_signals": signals,

            # ── Network activity ──
            "ports_targeted": sorted(data["dst_ports"]),
            "src_ports":      sorted(data["src_ports"]),
            "protocols":      sorted(data["protocols"] - {""}),
            "services":       sorted(services - {""}),
            "connection_count": data["connection_count"],
            "bytes_sent":     data["bytes_sent"],
            "bytes_recv":     data["bytes_recv"],
            "total_bytes":    data["bytes_sent"] + data["bytes_recv"],
            "packets_sent":   data["pkts_sent"],
            "conn_states":    data["conn_states"],

            # ── Timing ──
            "first_seen": data["first_seen"],
            "last_seen":  data["last_seen"],

            # ── Application layer ──
            "user_agents":   list(data["user_agents"]),
            "dns_queries":   sorted(data["dns_queries"]),
            "ssl_snis":      sorted(data["ssl_snis"]),
            "ja3_hashes":    sorted(data["ja3"]),
            "http_requests": data["http_requests"][:20],
            "smtp_activity": data["smtp"],
            "files_seen":    data["files"],

            # ── Alert evidence ──
            "suricata_alerts": data["suricata_sigs"][:30],
            "alert_count":     len(data["suricata_sigs"]),
        }

    # ─── Behaviour classifier ─────────────────────────────────────────────────

    def _classify(self, ip: str, data: dict,
                  haystack: str, sigs_lower: list[str]
                  ) -> tuple[str, list[str], int]:
        """Score *ip* and return (behaviour_class, signals, score).

        *haystack* and *sigs_lower* are pre-computed by :meth:`_build_profile`
        and threaded through to :meth:`_score_to_class` so neither function
        re-iterates ``data["suricata_sigs"]`` to lowercase signature text
        a second time.
        """
        signals: list[str] = []
        score   = 0

        n_dst_ports  = len(data["dst_ports"])
        n_conns      = data["connection_count"]
        n_http       = len(data["http_requests"])
        n_alerts     = len(data["suricata_sigs"])
        # High-severity alerts deserve their own bump on top of the
        # generic n_alerts boost below. Suricata severity 1 = high.
        n_high_sev   = sum(1 for s in data["suricata_sigs"]
                           if s.get("severity", 3) == 1)
        scanner_uas  = data["scanner_uas"]
        n_ssh        = sum(1 for r in data["http_requests"]
                          if "ssh" in str(r).lower())
        smtp_count   = len(data["smtp"])
        file_count   = len(data["files"])
        # haystack and sigs_lower are pre-computed in _build_profile and
        # threaded through; the legacy implementation built them here
        # AND again in _score_to_class — twice the iteration over
        # data["suricata_sigs"] for no reason.
        c2_port_hit  = bool(data["dst_ports"] & _C2_BEACON_PORTS)

        # ── Port scanning ──
        if n_dst_ports >= _PORTSCAN_THRESHOLD:
            signals.append(f"Contacted {n_dst_ports} unique destination ports")
            score += min(40, n_dst_ports)

        # ── Brute-force SSH / Telnet ──
        ssh_conns = sum(1 for p in data["dst_ports"] if p in (22, 23))
        if ssh_conns and n_conns > _BRUTE_SSH_THRESHOLD:
            failed_states = data["conn_states"].get("RSTO", 0) + \
                            data["conn_states"].get("REJ", 0)
            if failed_states > 3:
                signals.append(f"SSH/Telnet brute-force: {n_conns} conns, {failed_states} rejected")
                score += 35

        # ── Web scanner ──
        if scanner_uas:
            signals.append(f"Scanner UA detected: {', '.join(list(scanner_uas)[:3])}")
            score += 30
        http_statuses = [r["status"] for r in data["http_requests"]]
        n_404 = http_statuses.count("404")
        if n_404 > 10:
            signals.append(f"{n_404} HTTP 404 responses — directory/path scanning")
            score += 20
        if n_http > 50:
            signals.append(f"High HTTP request volume: {n_http}")
            score += 15

        # ── Botnet C2 ──
        if c2_port_hit:
            hit_ports = data["dst_ports"] & _C2_BEACON_PORTS
            signals.append(f"C2-associated port contact: {sorted(hit_ports)}")
            score += 40
        if _kw(haystack, ("c2", "cnc", "botnet", "rat", "trojan", "backdoor")):
            signals.append("Suricata: C2/RAT/Trojan signature matched")
            score += 45

        # ── Malware / exploit ──
        if _kw(haystack, ("exploit", "malware", "downloader", "dropper", "loader", "shellcode")):
            signals.append("Suricata: Exploit/Malware signature matched")
            score += 40
        if _kw(haystack, ("mirai", "mozi")):
            signals.append("Suricata: IoT botnet signature (Mirai/Mozi)")
            score += 35

        # ── Data exfiltration ──
        if data["bytes_sent"] > 5_000_000:
            mb = data["bytes_sent"] // 1_000_000
            signals.append(f"High outbound data volume: {mb} MB")
            score += 25
        if smtp_count > 5:
            signals.append(f"SMTP activity: {smtp_count} messages")
            score += 20
        if _kw(haystack, ("exfil", "keylogger", "stealer", "info leak")):
            signals.append("Suricata: Data exfiltration / keylogger signature")
            score += 45

        # ── Phishing / DDoS ──
        if _kw(haystack, ("phishing", "credential", "password")):
            signals.append("Suricata: Phishing / credential-theft signature")
            score += 35
        if _kw(haystack, ("ddos", "amplification", "flood")):
            signals.append("Suricata: DDoS / flood signature")
            score += 30

        # ── Reconnaissance ──
        if len(data["dns_queries"]) > 30:
            signals.append(f"DNS reconnaissance: {len(data['dns_queries'])} unique queries")
            score += 15
        if _kw(haystack, ("scan", "recon")):
            signals.append("Suricata: Scan / recon signature triggered")
            score += 20

        # ── Raw alert count + severity-1 bump ──
        # Even a single Suricata alert means SOMETHING flagged this IP —
        # bump small but non-zero so it can't sit at "Benign / Unknown"
        # in the score-based fall-through.
        if n_alerts > 0:
            score += min(20, n_alerts // 2 if n_alerts > 10 else 5 + n_alerts)
            if n_alerts > 10:
                signals.append(f"{n_alerts} Suricata alerts")
        if n_high_sev > 0:
            score += min(25, 10 + n_high_sev * 3)
            signals.append(f"{n_high_sev} high-severity Suricata alert(s)")
            signals.append(f"{n_alerts} Suricata alerts")

        # ── Clamp ──
        score = min(score, 100)

        # ── Label ──
        behaviour_class = self._score_to_class(
            score, signals, data, haystack, sigs_lower,
        )

        return behaviour_class, signals, score

    def _score_to_class(self, score: int, signals: list, data: dict,
                        haystack: str, sigs_lower: list[str]) -> str:
        suricata     = data["suricata_sigs"]
        has_high_sev = any(s.get("severity", 3) == 1 for s in suricata)

        n_ports  = len(data["dst_ports"])
        smtp     = len(data["smtp"])
        c2_hit   = bool(data["dst_ports"] & _C2_BEACON_PORTS)
        scan_uas = bool(data["scanner_uas"])

        # Specific Suricata signal classes — order matters (most
        # specific → least). Keyword sets cover both signature text
        # and Suricata category labels.
        if _kw(haystack, ("exfil", "stealer", "keylog", "info leak")):
            return "Data Exfiltration"
        if c2_hit or _kw(haystack, ("c2", "cnc", "rat", "trojan", "backdoor", "botnet")):
            return "Botnet C2 / RAT"
        if _kw(haystack, ("mirai", "mozi")):
            return "IoT Botnet (Mirai/Mozi)"
        if _kw(haystack, ("exploit", "malware", "downloader", "dropper", "loader", "shellcode")):
            return "Malware / Exploit Delivery"
        if _kw(haystack, ("phishing", "credential", "password")):
            return "Phishing / Credential Theft"
        if _kw(haystack, ("ddos", "amplification", "flood")):
            return "DDoS / Flood"
        if smtp > 5 or _kw(haystack, ("spam",)):
            return "Spam / SMTP Abuse"
        if n_ports >= _PORTSCAN_THRESHOLD or _kw(haystack, ("portscan",)):
            return "Port Scanner"
        if scan_uas or _kw(haystack, ("scan",)) or any("scan" in s for s in signals):
            return "Web Scanner / Crawler"
        if _kw(haystack, ("brute", "ssh login", "telnet login")) \
                or any("brute" in s.lower() or "ssh" in s.lower() for s in signals):
            return "Brute Forcer"
        if len(data["dns_queries"]) > 30 and score < 40:
            return "DNS Reconnaissance"

        # Score-based fall-through. A high-severity Suricata alert still
        # escalates to "Malicious (Unclassified)" regardless of score —
        # high-sev rules are explicitly tuned to be load-bearing. The
        # generic "any alert at all → Suspicious / Probing" floor was
        # removed at operator request: low-score IPs whose only signal
        # was a generic non-severe alert (no Pass-1 keyword in the
        # signature wording) now fall through to Benign / Unknown.
        # The +alert score bump in _classify is intentionally retained
        # so the risk_score column still reflects alert presence.
        if score >= 65 or has_high_sev:
            return "Malicious (Unclassified)"
        if score >= 30:
            return "Suspicious / Probing"
        return "Benign / Unknown"

    # ─── GeoIP ────────────────────────────────────────────────────────────────

    def _geoip(self, ip: str) -> dict:
        if not _GEOIP_OK or not self._geo:
            return {}
        try:
            resp = self._geo.city(ip)
            return {
                "country":      resp.country.name or "",
                "country_code": resp.country.iso_code or "",
                "city":         (resp.city.name or ""),
                "asn":          "",
                "org":          "",
            }
        except Exception:
            # Most commonly AddressNotFoundError for private / reserved
            # ranges. Empty dict so the caller's defaults stay empty.
            return {}

    def _open_geo(self):
        if not _GEOIP_OK:
            self.log.info("  │   geoip2 not installed — GeoIP disabled (pip install geoip2)")
            return None

        configured = self.cfg.get("geoip_db", "") or ""
        candidates = []
        if configured:
            candidates.append(Path(configured))
        candidates.extend([
            Path(__file__).resolve().parent.parent / "GeoLite2-City.mmdb",
            Path.home() / "GeoLite2-City.mmdb",
            Path("/usr/share/GeoIP/GeoLite2-City.mmdb"),
        ])

        db_path = next((c for c in candidates if c.is_file()), None)
        if db_path is None:
            self.log.info("  │   GeoLite2-City.mmdb not found — GeoIP disabled")
            return None

        try:
            reader = geoip2.database.Reader(str(db_path))
            self.log.info("  │   GeoIP loaded: %s", db_path)
            return reader
        except Exception as e:
            self.log.warning("  │   GeoIP open failed: %s", e)
            return None

    # ─── Utilities ────────────────────────────────────────────────────────────

    @staticmethod
    def _empty_profile() -> dict:
        return {
            "dst_ports":       set(),
            "src_ports":       set(),
            "dst_ips":         set(),
            "protocols":       set(),
            "services":        set(),
            "direction":       set(),
            "connection_count": 0,
            "bytes_sent":      0,
            "bytes_recv":      0,
            "pkts_sent":       0,
            "conn_states":     {},
            "http_requests":   [],
            "user_agents":     set(),
            "scanner_uas":     set(),
            "dns_queries":     set(),
            "ssl_snis":        set(),
            "ja3":             set(),
            "smtp":            [],
            "files":           [],
            "suricata_sigs":   [],
            "first_seen":      None,
            "last_seen":       None,
        }

    @staticmethod
    def _update_time(p: dict, ts):
        if not ts:
            return
        try:
            t = float(ts)
            dt = datetime.fromtimestamp(t, tz=_UTC).isoformat()
        except (ValueError, TypeError, OSError):
            dt = str(ts)
        if p["first_seen"] is None or dt < p["first_seen"]:
            p["first_seen"] = dt
        if p["last_seen"] is None or dt > p["last_seen"]:
            p["last_seen"] = dt

    @staticmethod
    def _int(v) -> int:
        try:
            return int(v)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _float(v) -> float:
        try:
            return float(v)
        except (TypeError, ValueError):
            return 0.0
