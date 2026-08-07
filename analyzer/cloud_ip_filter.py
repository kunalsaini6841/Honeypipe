"""
cloud_ip_filter.py
──────────────────
Whitelist for "noise" IPs that aren't real attackers — used by the
dashboard's "Hide Noise IPs" toggle. Covers cloud/hosting providers,
search-engine bots, internet scanners, threat-intel sensors,
uptime-monitoring services, and public DNS/NTP resolvers.

Three layered sources, all merged into a single ``lookup(ip)``:

  1. CIDR feed — public-cloud-provider-ip-ranges/data/providers/all.csv
     (63K rows, IPv4). Covers AWS, Azure, GCP, Cloudflare,
     DigitalOcean, Fastly, Linode, Oracle, Vultr. Category: "cloud".

  2. Curated noise IPs — hard-coded ranges for known scanners
     (Shodan, Censys, BinaryEdge, …), search bots (Baidu, …),
     monitoring (UptimeRobot, Pingdom, …), and DNS/NTP resolvers
     that aren't published in any cloud-compute feed but show up
     as benign noise in honeypot traffic.

  3. ASN keyword match — if GeoLite2-ASN.mmdb is installed and the IP's
     ASN organisation name contains one of a curated set of keywords
     (Hetzner, OVH, Alibaba, Shodan, Censys, GreyNoise, …) the IP is
     tagged. This covers operators that don't publish CIDR feeds.

Lookup priority: CIDR → ASN-keyword. CIDR is exact and fast (bisect,
O(log n)); ASN-keyword falls back to a maxminddb lookup + substring
scan if the CIDR check missed.

Each match carries a ``category`` ∈ {trusted_infra, cloud, cdn, dns,
bot, scanner, threat_intel, monitor, tor, public_sector,
attack_hosting} so the dashboard can show *why* an IP was hidden /
tagged.

The dashboard's "Hide Noise" toggle drops the first 10 categories.
``attack_hosting`` is the exception — IPs there carry a provider
label (Hetzner, OVH, DigitalOcean, Contabo, Leaseweb, …) but
STAY VISIBLE in the threat list, because attackers disproportionately
operate from cheap / mid-tier / bulletproof hosters. Tagging is for
analyst context; visibility is for triage.

``public_sector`` captures government / military / academic /
research-network IPs (e.g. US Department of Defense, universities,
NRENs like SURFnet / GARR / JANET). These typically run benign scans
for security research or operational monitoring; hiding them under
"Hide Noise" matches operator expectations.

``trusted_infra`` is a synthetic early-exit category for
non-routable / reserved address space (RFC1918, loopback, link-local,
multicast, reserved, unspecified, RFC 6598 CGNAT) — defence-in-depth
so these can never surface as threats even if upstream extractors
change.
"""
from __future__ import annotations

import bisect
import csv
import ipaddress
import logging
import threading
from pathlib import Path
from typing import Optional

try:
    import geoip2.database  # type: ignore
    _GEOIP_OK = True
except ImportError:
    _GEOIP_OK = False

log = logging.getLogger(__name__)

_CSV_REL = Path("public-cloud-provider-ip-ranges/data/providers/all.csv")

# RFC 6598 Carrier-Grade NAT reserved range. Python's
# ipaddress.IPv4Address.is_private treatment of this block has flipped
# across CPython versions (3.12.4 removed it), so we check explicitly.
# Note: this catches only the literal CGNAT reserved space — public
# residential telco IPs that sit behind a provider's CGNAT internally
# (e.g. Jio 49.x, Comcast 73.x) are NOT in this block and stay visible
# as real attacker candidates.
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


# Curated list of well-known noise IPs that aren't published in any
# cloud-compute feed but show up constantly in honeypot traffic. Each
# entry is (cidr, label, category). The same CloudIPFilter.lookup()
# returns these with both the descriptive label and the category so
# the operator can see WHY each was hidden, while the single "Hide
# Noise" toggle drops them all uniformly.
#
# Keep entries TIGHT — every line here hides traffic, so the bar is
# "this IP is overwhelmingly noise, almost never a real threat".
# Categories: dns, scanner, bot, monitor, threat_intel, tor.
_CURATED_NOISE: tuple[tuple[str, str, str], ...] = (
    # ── DNS / NTP resolvers ─────────────────────────────────────────
    # Google Public DNS
    ("8.8.8.8/32",          "Google DNS",       "dns"),
    ("8.8.4.4/32",          "Google DNS",       "dns"),
    # Cloudflare 1.1.1.1 (incl. family-safe and malware-filtering variants)
    ("1.1.1.1/32",          "Cloudflare DNS",   "dns"),
    ("1.0.0.1/32",          "Cloudflare DNS",   "dns"),
    ("1.1.1.2/32",          "Cloudflare DNS",   "dns"),
    ("1.0.0.2/32",          "Cloudflare DNS",   "dns"),
    ("1.1.1.3/32",          "Cloudflare DNS",   "dns"),
    ("1.0.0.3/32",          "Cloudflare DNS",   "dns"),
    # Quad9
    ("9.9.9.9/32",          "Quad9 DNS",        "dns"),
    ("9.9.9.10/32",         "Quad9 DNS",        "dns"),
    ("9.9.9.11/32",         "Quad9 DNS",        "dns"),
    ("149.112.112.112/32",  "Quad9 DNS",        "dns"),
    ("149.112.112.10/32",   "Quad9 DNS",        "dns"),
    ("149.112.112.11/32",   "Quad9 DNS",        "dns"),
    # OpenDNS / Cisco Umbrella
    ("208.67.222.222/32",   "OpenDNS",          "dns"),
    ("208.67.220.220/32",   "OpenDNS",          "dns"),
    ("208.67.222.123/32",   "OpenDNS",          "dns"),
    ("208.67.220.123/32",   "OpenDNS",          "dns"),
    # AdGuard DNS
    ("94.140.14.14/32",     "AdGuard DNS",      "dns"),
    ("94.140.15.15/32",     "AdGuard DNS",      "dns"),
    ("94.140.14.15/32",     "AdGuard DNS",      "dns"),
    ("94.140.15.16/32",     "AdGuard DNS",      "dns"),
    # CleanBrowsing
    ("185.228.168.168/32",  "CleanBrowsing DNS","dns"),
    ("185.228.169.168/32",  "CleanBrowsing DNS","dns"),
    ("185.228.168.10/32",   "CleanBrowsing DNS","dns"),
    ("185.228.169.11/32",   "CleanBrowsing DNS","dns"),
    # Comodo Secure DNS
    ("8.26.56.26/32",       "Comodo DNS",       "dns"),
    ("8.20.247.20/32",      "Comodo DNS",       "dns"),
    # Level3 / CenturyLink legacy resolvers (4.2.2.x)
    ("4.2.2.1/32",          "Level3 DNS",       "dns"),
    ("4.2.2.2/32",          "Level3 DNS",       "dns"),
    ("4.2.2.3/32",          "Level3 DNS",       "dns"),
    ("4.2.2.4/32",          "Level3 DNS",       "dns"),
    ("4.2.2.5/32",          "Level3 DNS",       "dns"),
    ("4.2.2.6/32",          "Level3 DNS",       "dns"),
    # Yandex DNS
    ("77.88.8.8/32",        "Yandex DNS",       "dns"),
    ("77.88.8.1/32",        "Yandex DNS",       "dns"),
    ("77.88.8.7/32",        "Yandex DNS",       "dns"),
    ("77.88.8.3/32",        "Yandex DNS",       "dns"),
    # NIST / time.nist.gov authoritative pool
    ("129.6.15.28/32",      "NIST NTP",         "dns"),
    ("129.6.15.29/32",      "NIST NTP",         "dns"),
    ("129.6.15.30/32",      "NIST NTP",         "dns"),
    # Google time servers (time.google.com)
    ("216.239.35.0/24",     "Google NTP",       "dns"),

    # ── Internet scanners ────────────────────────────────────────────
    # Shodan (https://www.shodan.io/) — publishes its scanner IPs.
    ("198.20.69.0/24",      "Shodan",           "scanner"),
    ("198.20.70.0/24",      "Shodan",           "scanner"),
    ("198.20.87.0/24",      "Shodan",           "scanner"),
    ("198.20.99.0/24",      "Shodan",           "scanner"),
    ("93.174.95.106/32",    "Shodan",           "scanner"),
    ("66.240.205.34/32",    "Shodan",           "scanner"),
    ("66.240.236.119/32",   "Shodan",           "scanner"),
    ("71.6.135.131/32",     "Shodan",           "scanner"),
    ("71.6.146.130/32",     "Shodan",           "scanner"),
    ("71.6.158.166/32",     "Shodan",           "scanner"),
    ("71.6.165.200/32",     "Shodan",           "scanner"),
    ("71.6.167.142/32",     "Shodan",           "scanner"),
    ("82.221.105.6/32",     "Shodan",           "scanner"),
    ("82.221.105.7/32",     "Shodan",           "scanner"),
    ("85.25.43.94/32",      "Shodan",           "scanner"),
    ("85.25.103.50/32",     "Shodan",           "scanner"),
    ("89.248.167.131/32",   "Shodan",           "scanner"),
    ("188.138.9.50/32",     "Shodan",           "scanner"),
    ("208.180.20.97/32",    "Shodan",           "scanner"),
    ("209.126.110.38/32",   "Shodan",           "scanner"),
    # Censys (https://censys.com/) — university + commercial scanners.
    ("162.142.125.0/24",    "Censys",           "scanner"),
    ("167.94.138.0/24",     "Censys",           "scanner"),
    ("167.94.145.0/24",     "Censys",           "scanner"),
    ("167.94.146.0/24",     "Censys",           "scanner"),
    ("167.248.133.0/24",    "Censys",           "scanner"),
    ("192.35.168.0/23",     "Censys",           "scanner"),
    ("199.45.154.0/24",     "Censys",           "scanner"),
    ("199.45.155.0/24",     "Censys",           "scanner"),
    # BinaryEdge (https://www.binaryedge.io/)
    ("5.255.250.0/24",      "BinaryEdge",       "scanner"),
    ("138.197.197.0/24",    "BinaryEdge",       "scanner"),
    # Onyphe (https://www.onyphe.io/)
    ("195.154.65.0/24",     "Onyphe",           "scanner"),
    ("195.154.122.0/24",    "Onyphe",           "scanner"),
    # Project Sonar / Rapid7 (https://www.rapid7.com/research/project-sonar/)
    ("71.6.216.0/24",       "Rapid7 Sonar",     "scanner"),
    ("104.143.5.146/32",    "Rapid7 Sonar",     "scanner"),
    ("146.185.25.187/32",   "Rapid7 Sonar",     "scanner"),
    ("209.59.118.0/24",     "Rapid7 Sonar",     "scanner"),
    # Stretchoid (researcher background scanner)
    ("192.241.193.0/24",    "Stretchoid",       "scanner"),
    ("192.241.207.0/24",    "Stretchoid",       "scanner"),
    # NetSystemsResearch (bulk port scanner; operates from Censys-
    # adjacent infrastructure, not from generic DigitalOcean ranges).
    # Narrow CIDR — the 167.99/16 prefix is DigitalOcean NYC3 and
    # tagging the whole /16 as scanner mis-labels every droplet there.
    ("167.94.146.0/24",     "NetSystemsResearch","scanner"),
    # Internet-measurement.com (Munich U + commercial bulk scanners)
    ("89.248.165.0/24",     "Internet-Measurement","scanner"),
    ("89.248.171.0/24",     "Internet-Measurement","scanner"),
    ("89.248.174.0/24",     "Internet-Measurement","scanner"),
    ("80.82.77.139/32",     "Internet-Measurement","scanner"),
    ("80.82.77.33/32",      "Internet-Measurement","scanner"),
    # ZoomEye (Knownsec) scanners
    ("220.181.0.0/16",      "ZoomEye",          "scanner"),
    # LeakIX scanners
    ("178.62.108.0/24",     "LeakIX",           "scanner"),
    # ipip.net / China research scanners
    ("116.62.0.0/16",       "ipip.net",         "scanner"),
    # Oracle Cloud APAC ranges that ship in MaxMind's GeoLite2-ASN
    # blob but NOT in the cloud-provider CSV snapshot. Tagged as
    # "cloud" to align with the rest of Oracle Cloud handling.
    ("152.69.0.0/16",       "Oracle",           "cloud"),  # Mumbai
    ("152.70.0.0/16",       "Oracle",           "cloud"),  # Hyderabad
    # ShadowServer Foundation (https://www.shadowserver.org/) — global
    # non-profit security scans. Publishes scan-source IPs.
    ("184.105.139.0/24",    "ShadowServer",     "scanner"),
    ("184.105.140.0/24",    "ShadowServer",     "scanner"),
    ("184.105.141.0/24",    "ShadowServer",     "scanner"),
    ("184.105.142.0/24",    "ShadowServer",     "scanner"),
    ("184.105.143.0/24",    "ShadowServer",     "scanner"),
    ("64.62.232.0/24",      "ShadowServer",     "scanner"),
    ("74.82.47.0/24",       "ShadowServer",     "scanner"),

    # ── Search-engine bots ──────────────────────────────────────────
    # Baidu (180.76.0.0/16 is Baidu's spider range)
    ("180.76.0.0/16",       "Baiduspider",      "bot"),
    # SemrushBot (SEO crawler — frequently scans 80/443/8080)
    ("46.229.168.0/24",     "SemrushBot",       "bot"),
    # AhrefsBot
    ("54.36.148.0/22",      "AhrefsBot",        "bot"),
    ("54.36.149.0/24",      "AhrefsBot",        "bot"),
    # Petalbot / Aspiegel (Huawei) — extremely chatty crawler
    ("114.119.128.0/18",    "PetalBot",         "bot"),
    # MJ12Bot
    ("144.76.0.0/16",       "MJ12Bot",          "bot"),

    # ── Uptime / availability monitoring ────────────────────────────
    # UptimeRobot (https://uptimerobot.com/inc/files/ips/IPv4.txt)
    ("69.162.124.224/28",   "UptimeRobot",      "monitor"),
    ("63.143.42.240/28",    "UptimeRobot",      "monitor"),
    ("216.245.221.80/28",   "UptimeRobot",      "monitor"),
    ("208.115.199.16/28",   "UptimeRobot",      "monitor"),
    ("208.115.220.224/28",  "UptimeRobot",      "monitor"),
    ("216.144.250.144/28",  "UptimeRobot",      "monitor"),
    ("146.185.143.16/28",   "UptimeRobot",      "monitor"),
    ("122.248.234.16/28",   "UptimeRobot",      "monitor"),
    ("188.226.183.96/28",   "UptimeRobot",      "monitor"),
    ("178.62.52.240/28",    "UptimeRobot",      "monitor"),
    # Pingdom probe servers
    ("178.255.152.0/24",    "Pingdom",          "monitor"),
    ("178.255.153.0/24",    "Pingdom",          "monitor"),
    ("178.255.154.0/24",    "Pingdom",          "monitor"),
    ("178.255.155.0/24",    "Pingdom",          "monitor"),
    ("185.93.3.0/24",       "Pingdom",          "monitor"),
    ("185.39.146.0/24",     "Pingdom",          "monitor"),
    # StatusCake (https://www.statuscake.com/kb/knowledge-base/what-are-the-ips-i-need-to-whitelist/)
    ("46.235.20.171/32",    "StatusCake",       "monitor"),
    ("79.143.95.81/32",     "StatusCake",       "monitor"),
    ("185.70.197.91/32",    "StatusCake",       "monitor"),
    ("185.70.198.111/32",   "StatusCake",       "monitor"),
    # Site24x7 / ManageEngine
    ("173.249.40.21/32",    "Site24x7",         "monitor"),
    ("104.196.32.41/32",    "Site24x7",         "monitor"),

    # ── Threat-intel sensor networks ────────────────────────────────
    # GreyNoise sensors deploy across cloud — most caught by ASN; this
    # is the curated set of long-stable scan-source IPs.
    ("104.131.7.20/32",     "GreyNoise",        "threat_intel"),
    ("159.65.140.0/24",     "GreyNoise",        "threat_intel"),
)


# ASN organisation-name keywords used to whitelist by ASN ownership.
# Looked up via GeoLite2-ASN.mmdb. The first keyword whose lowercase
# form appears as a substring of the IP's autonomous-system org name
# wins, and its canonical label + category are returned.
#
# Order matters: more specific keywords first (e.g. "shodan" before
# any generic provider; "softlayer" before "ibm") so the canonical
# label is the right one.
_ASN_PROVIDER_KEYWORDS: tuple[tuple[str, str, str], ...] = (
    # ── Scanners / threat-intel (most specific first) ──────────────
    ("shodan",        "Shodan",          "scanner"),
    ("censys",        "Censys",          "scanner"),
    ("binaryedge",    "BinaryEdge",      "scanner"),
    ("onyphe",        "Onyphe",          "scanner"),
    ("rapid7",        "Rapid7",          "scanner"),
    ("project sonar", "Rapid7 Sonar",    "scanner"),
    ("netsystems",    "NetSystemsResearch","scanner"),
    ("net-systems",   "NetSystemsResearch","scanner"),
    ("internet-measurement","Internet-Measurement","scanner"),
    ("internet measurement","Internet-Measurement","scanner"),
    ("stretchoid",    "Stretchoid",      "scanner"),
    ("leakix",        "LeakIX",          "scanner"),
    ("zoomeye",       "ZoomEye",         "scanner"),
    ("knownsec",      "ZoomEye",         "scanner"),
    ("driftnet",      "Driftnet",        "scanner"),
    ("cyber.casa",    "Cyber.casa",      "scanner"),
    ("quadmetrics",   "Quadmetrics",     "scanner"),
    ("internet-census","Internet-Census","scanner"),
    ("shadowserver",  "ShadowServer",    "scanner"),
    ("fullhunt",      "FullHunt",        "scanner"),
    ("netcraft",      "NetCraft",        "scanner"),
    ("greynoise",     "GreyNoise",       "threat_intel"),
    ("bad packets",   "Bad Packets",     "threat_intel"),
    ("alienvault",    "AlienVault",      "threat_intel"),
    ("criminal ip",   "CriminalIP",      "threat_intel"),
    ("criminalip",    "CriminalIP",      "threat_intel"),

    # ── Uptime / availability monitoring ───────────────────────────
    ("uptimerobot",   "UptimeRobot",     "monitor"),
    ("uptime robot",  "UptimeRobot",     "monitor"),
    ("pingdom",       "Pingdom",         "monitor"),
    ("solarwinds",    "Pingdom",         "monitor"),
    ("statuscake",    "StatusCake",      "monitor"),
    ("site24x7",      "Site24x7",        "monitor"),
    ("manageengine",  "Site24x7",        "monitor"),
    ("zoho corp",     "Site24x7",        "monitor"),
    ("datadog",       "Datadog",         "monitor"),
    ("new relic",     "New Relic",       "monitor"),

    # ── Tor exits / privacy networks ───────────────────────────────
    ("tor exit",      "Tor",             "tor"),
    ("torservers",    "Tor",             "tor"),

    # ── Public-sector: government / military / academic / NRENs ────
    # Caught BEFORE the generic cloud keywords so a more-specific
    # public-sector tag wins. Government and military are usually
    # legitimate (security research, operational monitoring); academic
    # captures both university IT and the many security-research
    # scanners that operate from .edu allocations.
    # NOTE: "university" is broad on purpose — matches "University of X"
    # for any X. False positives are acceptable here (academic IPs
    # are mostly noise on a honeypot anyway); the risk-floor model
    # doesn't apply because this is name-based, not behaviour-based.
    ("department of defense", "US Department of Defense", "public_sector"),
    ("us army",       "US Army",         "public_sector"),
    ("us navy",       "US Navy",         "public_sector"),
    ("us air force",  "US Air Force",    "public_sector"),
    ("us marine",     "US Marine Corps", "public_sector"),
    ("ministry of defence", "Ministry of Defence", "public_sector"),
    ("ministry of defense", "Ministry of Defense", "public_sector"),
    ("federal government",  "Federal Government",  "public_sector"),
    # Academic / research-and-education networks
    ("education and research", "Academic Research Network", "public_sector"),
    ("research and education", "Academic Research Network", "public_sector"),
    ("research network",       "Research Network",          "public_sector"),
    ("university",             "University",                "public_sector"),
    ("universitaet",           "University",                "public_sector"),
    ("universität",            "University",                "public_sector"),
    ("université",             "University",                "public_sector"),
    ("universiteit",           "University",                "public_sector"),  # Dutch
    ("università",             "University",                "public_sector"),  # Italian
    ("universidad",            "University",                "public_sector"),  # Spanish
    ("universidade",           "University",                "public_sector"),  # Portuguese
    ("polytechnic",            "Polytechnic",               "public_sector"),
    ("institute of technology","Institute of Technology",   "public_sector"),
    # Notable NRENs (National Research and Education Networks).
    # Modern operator names matter — JANET is run by Jisc since
    # ~2016, SURFnet rebranded to SURF B.V. in 2021. We keep the
    # legacy names too for older MaxMind snapshots.
    ("jisc",          "JANET (UK NREN)",       "public_sector"),
    ("janet",         "JANET (UK NREN)",       "public_sector"),
    ("surf b.v",      "SURFnet (NL NREN)",     "public_sector"),
    ("surfnet",       "SURFnet (NL NREN)",     "public_sector"),
    ("funet",         "FUNET (FI NREN)",       "public_sector"),
    ("garr",          "GARR (IT NREN)",        "public_sector"),
    ("cesnet",        "CESNET (CZ NREN)",      "public_sector"),
    ("sunet",         "SUNET (SE NREN)",       "public_sector"),
    ("rediris",       "RedIRIS (ES NREN)",     "public_sector"),
    ("grnet",         "GRNET (GR NREN)",       "public_sector"),
    ("renater",       "RENATER (FR NREN)",     "public_sector"),
    ("nordunet",      "NORDUnet (Nordic NREN)","public_sector"),

    # ── Hyperscalers — ASN catches Amazon Retail (AS16509) etc. that the
    # CSV doesn't list as AWS, and any new prefixes added after the
    # CSV snapshot. Apple is here because Applebot uses 17.0.0.0/8.
    ("amazon",        "AWS",             "cloud"),
    ("microsoft",     "Azure",           "cloud"),
    ("google",        "Google",          "cloud"),
    ("cloudflare",    "CloudFlare",      "cdn"),
    ("akamai",        "Akamai",          "cdn"),
    ("fastly",        "Fastly",          "cdn"),
    ("oracle",        "Oracle",          "cloud"),
    ("apple",         "Apple",           "bot"),
    ("yandex",        "Yandex",          "bot"),
    ("baidu",         "Baidu",           "bot"),
    # Major hosting backbones — legitimate enterprise infra; hide.
    ("aliyun",        "Alibaba Cloud",   "cloud"),
    ("alibaba",       "Alibaba Cloud",   "cloud"),
    ("tencent",       "Tencent Cloud",   "cloud"),
    ("softlayer",     "IBM Cloud",       "cloud"),
    ("ibm",           "IBM Cloud",       "cloud"),
    ("ntt communications", "NTT",        "cloud"),
    ("rackspace",     "Rackspace",       "cloud"),
    # Mid-tier / small / bulletproof hosters — attackers
    # disproportionately operate from these (cheap VPS, weak abuse
    # handling). Tagged with the provider name for analyst context
    # but kept VISIBLE in the threat list. The dashboard's
    # "Hide Noise" toggle does not drop the attack_hosting category.
    ("hetzner",       "Hetzner",         "attack_hosting"),
    ("ovh",           "OVH",             "attack_hosting"),
    ("contabo",       "Contabo",         "attack_hosting"),
    ("hostwinds",     "Hostwinds",       "attack_hosting"),
    ("leaseweb",      "Leaseweb",        "attack_hosting"),
    ("scaleway",      "Scaleway",        "attack_hosting"),
    ("kamatera",      "Kamatera",        "attack_hosting"),
    ("hivelocity",    "Hivelocity",      "attack_hosting"),
    ("psychz",        "Psychz Networks", "attack_hosting"),
    ("datacamp",      "DataCamp",        "attack_hosting"),
    ("colocrossing",  "ColoCrossing",    "attack_hosting"),
    # ASN orgs already covered by CSV (also tagged attack_hosting
    # there) — added so an ASN-only match still gets the right
    # label if the CIDR list is stale.
    ("linode",        "Linode",          "attack_hosting"),
    ("digital ocean", "DigitalOcean",    "attack_hosting"),
    ("digitalocean",  "DigitalOcean",    "attack_hosting"),
    ("vultr",         "Vultr",           "attack_hosting"),
    ("choopa",        "Vultr",           "attack_hosting"),
)


class CloudIPFilter:
    """Singleton wrapper — load the CIDR list once, share it process-wide."""

    _instance: Optional["CloudIPFilter"] = None
    _init_lock = threading.Lock()

    def __init__(self, csv_path: Path, asn_db_path: Optional[Path] = None):
        self.csv_path = Path(csv_path)
        self.asn_db_path = Path(asn_db_path) if asn_db_path else None
        # Parallel arrays so bisect can search just the starts.
        self._starts: list[int] = []
        self._ends: list[int] = []
        self._providers: list[str] = []
        self._cidrs: list[str] = []
        self._categories: list[str] = []
        self._loaded = False
        self._asn_reader = None  # Opened lazily by _open_asn().
        # Cache ASN lookups so the same IP across many PCAPs is one DB
        # read. Bounded so a long-running API doesn't grow unbounded.
        self._asn_cache: dict[str, Optional[dict]] = {}
        self._asn_cache_max = 50_000
        self._load()
        self._open_asn()

    @classmethod
    def get(cls, project_root: Optional[Path] = None) -> "CloudIPFilter":
        """Return the process-wide singleton. First caller resolves the
        CSV path (default: <project_root>/public-cloud-provider-ip-ranges/
        data/providers/all.csv) plus the optional GeoLite2-ASN.mmdb
        for ASN-keyword whitelisting. Subsequent callers reuse the
        instance."""
        with cls._init_lock:
            if cls._instance is not None:
                return cls._instance
            root = Path(project_root) if project_root else Path(__file__).resolve().parent.parent
            asn_db = cls._find_asn_db(root)
            cls._instance = cls(root / _CSV_REL, asn_db)
            return cls._instance

    @staticmethod
    def _find_asn_db(root: Path) -> Optional[Path]:
        """Look for GeoLite2-ASN.mmdb in the standard locations the
        rest of the pipeline uses for GeoLite2-City. Returns None if
        absent — ASN-keyword matching just stays disabled."""
        candidates = [
            root / "GeoLite2-ASN.mmdb",
            Path.home() / "GeoLite2-ASN.mmdb",
            Path("/usr/share/GeoIP/GeoLite2-ASN.mmdb"),
        ]
        return next((c for c in candidates if c.is_file()), None)

    def _load(self) -> None:
        rows: list[tuple[int, int, str, str, str]] = []

        # Source 1: cloud provider CSV — categorised based on the
        # provider's role in the threat-model:
        #   • Major CDNs (Cloudflare / Akamai / Fastly) → "cdn"
        #   • Mid-tier / small VPS hosters known for attacker abuse
        #     (DigitalOcean / Linode / Vultr) → "attack_hosting"
        #     (tagged but kept visible in the threat list)
        #   • Everything else (AWS / Azure / Google / Oracle / …) →
        #     "cloud" (hidden by the noise toggle)
        n_csv = 0
        if self.csv_path.exists():
            try:
                with open(self.csv_path, "r", encoding="utf-8", newline="") as f:
                    reader = csv.DictReader(f)
                    for r in reader:
                        cidr = (r.get("cidr_block") or "").strip()
                        provider = (r.get("cloud_provider") or "").strip()
                        if not cidr or not provider:
                            continue
                        try:
                            net = ipaddress.ip_network(cidr, strict=False)
                        except ValueError:
                            continue
                        # IPv4 only — the data file ships IPv4. Skip
                        # anything else defensively in case the upstream
                        # feed changes.
                        if not isinstance(net, ipaddress.IPv4Network):
                            continue
                        prov_lo = provider.lower()
                        if "cloudflare" in prov_lo or "fastly" in prov_lo or "akamai" in prov_lo:
                            cat = "cdn"
                        elif ("digitalocean" in prov_lo or "digital ocean" in prov_lo
                                or "linode" in prov_lo or "vultr" in prov_lo):
                            cat = "attack_hosting"
                        else:
                            cat = "cloud"
                        rows.append((
                            int(net.network_address),
                            int(net.broadcast_address),
                            provider, cidr, cat,
                        ))
                        n_csv += 1
            except OSError as e:
                log.warning("Cloud-IP whitelist read failed (%s) — CSV skipped.", e)
        else:
            log.warning(
                "Cloud-IP whitelist CSV not found at %s — relying on "
                "curated list only.", self.csv_path,
            )

        # Source 2: curated noise IPs (DNS, scanners, bots, monitors)
        # that don't show up in any cloud-compute feed but are benign.
        n_curated = 0
        for cidr, provider, cat in _CURATED_NOISE:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            if not isinstance(net, ipaddress.IPv4Network):
                continue
            rows.append((
                int(net.network_address),
                int(net.broadcast_address),
                provider, cidr, cat,
            ))
            n_curated += 1

        if not rows:
            return

        rows.sort(key=lambda x: x[0])
        self._starts     = [r[0] for r in rows]
        self._ends       = [r[1] for r in rows]
        self._providers  = [r[2] for r in rows]
        self._cidrs      = [r[3] for r in rows]
        self._categories = [r[4] for r in rows]
        self._loaded = True
        log.info(
            "Noise-IP whitelist loaded: %d CIDRs (%d cloud-csv, %d curated)",
            len(rows), n_csv, n_curated,
        )

    def _open_asn(self) -> None:
        """Open GeoLite2-ASN.mmdb if available. Failure is non-fatal —
        ASN-keyword matching just stays disabled and the filter falls
        back to CIDR + curated only."""
        if not _GEOIP_OK:
            log.info("geoip2 not installed — ASN-keyword whitelist disabled")
            return
        if self.asn_db_path is None or not self.asn_db_path.is_file():
            log.info(
                "GeoLite2-ASN.mmdb not found (looked in <project>/, "
                "~/, /usr/share/GeoIP/). ASN-keyword whitelist disabled. "
                "Download free at https://dev.maxmind.com/geoip/geolite2-free-geolocation-data"
            )
            return
        try:
            self._asn_reader = geoip2.database.Reader(str(self.asn_db_path))
            log.info(
                "ASN-keyword whitelist enabled (DB %s, %d keywords)",
                self.asn_db_path, len(_ASN_PROVIDER_KEYWORDS),
            )
        except Exception as e:  # noqa: BLE001
            log.warning("Could not open ASN DB %s: %s", self.asn_db_path, e)
            self._asn_reader = None

    def _lookup_asn(self, ip: str) -> Optional[dict]:
        """Look up *ip* in GeoLite2-ASN. Returns {"asn", "org"} or None.
        Cached so repeated lookups (same IP across many PCAPs) are free."""
        if self._asn_reader is None:
            return None
        cached = self._asn_cache.get(ip)
        if cached is not None or ip in self._asn_cache:
            return cached
        try:
            resp = self._asn_reader.asn(ip)
            out = {
                "asn": f"AS{resp.autonomous_system_number}" if resp.autonomous_system_number else "",
                "org": resp.autonomous_system_organization or "",
            }
        except Exception:
            out = None
        # Eviction-on-overflow: simplest LRU-ish behaviour without the
        # cost of an OrderedDict. Drop ~10% when full so we amortise.
        if len(self._asn_cache) >= self._asn_cache_max:
            for k in list(self._asn_cache.keys())[: self._asn_cache_max // 10]:
                self._asn_cache.pop(k, None)
        self._asn_cache[ip] = out
        return out

    def _match_org_keyword(self, org: str) -> Optional[tuple[str, str]]:
        """Return (canonical_provider, category) if any keyword appears in
        *org* (substring, case-insensitive), else None."""
        if not org:
            return None
        org_lo = org.lower()
        for kw, canonical, category in _ASN_PROVIDER_KEYWORDS:
            if kw in org_lo:
                return canonical, category
        return None

    def lookup(self, ip: str) -> Optional[dict]:
        """Return whitelist info for *ip*, or None if not whitelisted.

        Result schema (extra keys depending on match type):

          Non-routable / reserved → {"provider", "cidr", "category": "trusted_infra"}
          CIDR / curated match    → {"provider", "cidr", "category"}
          ASN-keyword match       → {"provider", "cidr": "", "category",
                                      "asn", "org"}

        ``category`` ∈ {trusted_infra, cloud, cdn, dns, bot, scanner,
        threat_intel, monitor, tor, public_sector, attack_hosting}.
        The first 10 are hidden by the dashboard's noise toggle;
        ``attack_hosting`` is tagged but stays visible (mid/small/
        bulletproof hosters used by attackers). IPv6 and unparseable
        strings return None.
        """
        if not ip:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if not isinstance(addr, ipaddress.IPv4Address):
            return None

        # ── 0) Trusted infrastructure (non-routable / reserved space) ──
        # RFC1918 private, loopback, link-local, multicast, reserved,
        # unspecified, plus RFC 6598 CGNAT (100.64.0.0/10) which Python's
        # stdlib classification flips on across versions — checked
        # explicitly so behaviour is stable. Defence-in-depth: even if
        # intel_extractor.py or ip_profiler.py stops filtering these
        # upstream, they can never surface as threats once they hit
        # this filter.
        if (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_multicast or addr.is_reserved
                or addr.is_unspecified
                or addr in _CGNAT_NET):
            return {
                "provider": "Non-routable",
                "cidr":     f"{addr}/32",
                "category": "trusted_infra",
            }

        # ── 1) CIDR / curated check (fast path) ──
        if self._loaded:
            n = int(addr)
            idx = bisect.bisect_right(self._starts, n) - 1
            if idx >= 0 and n <= self._ends[idx]:
                return {
                    "provider": self._providers[idx],
                    "cidr":     self._cidrs[idx],
                    "category": self._categories[idx],
                }

        # ── 2) ASN-keyword fallback ──
        if self._asn_reader is not None:
            asn_info = self._lookup_asn(ip)
            if asn_info:
                matched = self._match_org_keyword(asn_info["org"])
                if matched:
                    canonical, category = matched
                    return {
                        "provider": canonical,
                        "cidr":     "",
                        "category": category,
                        "asn":      asn_info["asn"],
                        "org":      asn_info["org"],
                    }
        return None

    def provider_for(self, ip: str) -> str:
        """Convenience: empty string if not a noise IP, else provider name."""
        hit = self.lookup(ip)
        return hit["provider"] if hit else ""

    def category_for(self, ip: str) -> str:
        """Convenience: empty string if not noise, else category tag."""
        hit = self.lookup(ip)
        return hit["category"] if hit else ""

    def is_cloud(self, ip: str) -> bool:
        """Back-compat: True iff *ip* matches ANY noise list (cloud,
        scanner, bot, monitor, …). Name preserved for legacy callers."""
        return self.lookup(ip) is not None
