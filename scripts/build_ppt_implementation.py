#!/usr/bin/env python3
"""Build an 8-slide implementation walkthrough for HoneyPipe v7.

Focuses on HOW each piece works: IP extract+filter, domain extract+
classify, URL extract, Zeek file hashing, Elasticsearch storage,
forensic search, historical PCAP review.

Outputs: ./HoneyPipe_v7_Implementation.pptx
"""
from pathlib import Path

from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN

# ── Theme ──────────────────────────────────────────────────────────
BG       = RGBColor(0x0E, 0x12, 0x18)
PANEL    = RGBColor(0x16, 0x1B, 0x24)
PANEL2   = RGBColor(0x1C, 0x22, 0x2D)
BORDER   = RGBColor(0x2A, 0x30, 0x3C)
TEXT_HI  = RGBColor(0xE6, 0xEC, 0xF2)
TEXT_LO  = RGBColor(0x8A, 0x97, 0xA8)
AMBER    = RGBColor(0xF5, 0xB0, 0x36)
CYAN     = RGBColor(0x4E, 0xC9, 0xD7)
RED      = RGBColor(0xE0, 0x5A, 0x5A)
GREEN    = RGBColor(0x6F, 0xC1, 0x7C)
BLUE     = RGBColor(0x5A, 0x8E, 0xD4)
PURPLE   = RGBColor(0xA8, 0x7E, 0xE0)

SLIDE_W = Inches(13.333)
SLIDE_H = Inches(7.5)


def chrome(slide, title, subtitle=None, page=None):
    bg = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, SLIDE_W, SLIDE_H)
    bg.fill.solid(); bg.fill.fore_color.rgb = BG
    bg.line.fill.background(); bg.shadow.inherit = False

    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, SLIDE_W, Inches(0.07))
    bar.fill.solid(); bar.fill.fore_color.rgb = AMBER
    bar.line.fill.background()

    tx = slide.shapes.add_textbox(Inches(0.5), Inches(0.22),
                                  SLIDE_W - Inches(1.0), Inches(0.6))
    p = tx.text_frame.paragraphs[0]
    r = p.add_run(); r.text = title
    r.font.size = Pt(26); r.font.bold = True; r.font.color.rgb = TEXT_HI

    if subtitle:
        tx2 = slide.shapes.add_textbox(Inches(0.5), Inches(0.78),
                                       SLIDE_W - Inches(1.0), Inches(0.4))
        p2 = tx2.text_frame.paragraphs[0]
        r2 = p2.add_run(); r2.text = subtitle
        r2.font.size = Pt(13); r2.font.color.rgb = TEXT_LO

    if page is not None:
        tx3 = slide.shapes.add_textbox(SLIDE_W - Inches(1.3), SLIDE_H - Inches(0.4),
                                       Inches(1.0), Inches(0.3))
        p3 = tx3.text_frame.paragraphs[0]; p3.alignment = PP_ALIGN.RIGHT
        r3 = p3.add_run(); r3.text = f"{page} / 8"
        r3.font.size = Pt(10); r3.font.color.rgb = TEXT_LO


def card(slide, x, y, w, h, title=None, lines=None, fill=PANEL,
         title_color=TEXT_HI, body_size=11, line_color=BORDER,
         title_size=13):
    box = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h)
    box.fill.solid(); box.fill.fore_color.rgb = fill
    box.line.color.rgb = line_color; box.line.width = Pt(0.75)
    box.shadow.inherit = False

    tx = slide.shapes.add_textbox(x + Inches(0.16), y + Inches(0.11),
                                  w - Inches(0.32), h - Inches(0.22))
    tf = tx.text_frame; tf.word_wrap = True

    if title:
        p = tf.paragraphs[0]
        r = p.add_run(); r.text = title
        r.font.size = Pt(title_size); r.font.bold = True
        r.font.color.rgb = title_color
        p.space_after = Pt(3)

    for i, line in enumerate(lines or []):
        if title:
            p = tf.add_paragraph()
        else:
            p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        if isinstance(line, tuple):
            # (label, value) styled inline pair
            label, val = line
            ra = p.add_run(); ra.text = label
            ra.font.size = Pt(body_size); ra.font.color.rgb = TEXT_LO
            rb = p.add_run(); rb.text = " " + val
            rb.font.size = Pt(body_size); rb.font.color.rgb = TEXT_HI
            rb.font.name = "Courier New"
        elif line.startswith(">"):
            p.level = 1
            r = p.add_run(); r.text = "– " + line[1:].strip()
            r.font.size = Pt(body_size); r.font.color.rgb = TEXT_HI
        elif line.startswith("$"):
            r = p.add_run(); r.text = line[1:].strip()
            r.font.size = Pt(body_size - 1); r.font.color.rgb = CYAN
            r.font.name = "Courier New"
        else:
            r = p.add_run(); r.text = "• " + line
            r.font.size = Pt(body_size); r.font.color.rgb = TEXT_HI
        p.space_after = Pt(2)


def pill(slide, x, y, w, h, text, color):
    bd = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h)
    bd.fill.solid(); bd.fill.fore_color.rgb = color
    bd.line.fill.background()
    tx = slide.shapes.add_textbox(x, y + Inches(0.04), w, h - Inches(0.08))
    p = tx.text_frame.paragraphs[0]; p.alignment = PP_ALIGN.CENTER
    r = p.add_run(); r.text = text
    r.font.size = Pt(11); r.font.bold = True; r.font.color.rgb = BG


def arrow(slide, x, y, w=Inches(0.3), h=Inches(0.3)):
    a = slide.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, x, y, w, h)
    a.fill.solid(); a.fill.fore_color.rgb = TEXT_LO
    a.line.fill.background()


# ── Slide 1: cover ─────────────────────────────────────────────────
def slide1(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    chrome(s, "", page=None)

    tx = s.shapes.add_textbox(Inches(0.8), Inches(2.0),
                              SLIDE_W - Inches(1.6), Inches(2.5))
    tf = tx.text_frame
    p = tf.paragraphs[0]
    r = p.add_run(); r.text = "HoneyPipe v7"
    r.font.size = Pt(52); r.font.bold = True; r.font.color.rgb = TEXT_HI

    p2 = tf.add_paragraph()
    r2 = p2.add_run(); r2.text = "Implementation Walkthrough"
    r2.font.size = Pt(24); r2.font.color.rgb = AMBER

    p3 = tf.add_paragraph()
    r3 = p3.add_run()
    r3.text = "How we extract, classify, store and surface threat data — section by section"
    r3.font.size = Pt(14); r3.font.color.rgb = TEXT_LO

    # Topic strip
    topics = [
        ("IP extraction & filtering",  CYAN),
        ("Domain ML classification",   AMBER),
        ("URL extraction",             GREEN),
        ("Zeek file hashing",          RED),
        ("Elasticsearch storage",      BLUE),
        ("Forensic search",            PURPLE),
        ("Historical PCAP review",     CYAN),
    ]
    cw = Inches(1.65); gap = Inches(0.12)
    total = len(topics) * cw + (len(topics) - 1) * gap
    x0 = (SLIDE_W - total) / 2
    for i, (lbl, col) in enumerate(topics):
        x = x0 + i * (cw + gap)
        pill(s, x, Inches(5.4), cw, Inches(0.42), lbl, col)

    # Trailer line
    tx2 = s.shapes.add_textbox(Inches(0.8), Inches(6.4),
                               SLIDE_W - Inches(1.6), Inches(0.4))
    p4 = tx2.text_frame.paragraphs[0]; p4.alignment = PP_ALIGN.CENTER
    r4 = p4.add_run()
    r4.text = "Suricata · Zeek · scikit-learn Random Forest · MaxMind GeoIP · Flask · Elasticsearch"
    r4.font.size = Pt(12); r4.font.color.rgb = TEXT_LO


# ── Slide 2: IP extraction + filtering ─────────────────────────────
def slide2(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    chrome(s, "IP Extraction & Noise Filtering",
           "How every PCAP yields a list of attacker IPs — and how we cut the noise",
           page=2)

    # Top: extraction pipeline
    card(s, Inches(0.5), Inches(1.4), Inches(7.6), Inches(2.4),
         title="Extracting IPs (analyzer/intel_extractor.py)",
         title_color=CYAN,
         lines=[
             "Stage 1 — scan_pcap_raw(): scapy walks every packet, pulls src/dst IPs",
             "Stage 2 — extract_from_zeek(): unions Stage 1 with IPs in Zeek's conn.log",
             "_is_private() drops RFC1918 + loopback (10/8, 172.16/12, 192.168/16, 127/8)",
             "Deduplicates while preserving first_seen / last_seen / packet counts",
             "Output: ip_profiles[] — every external IP that touched the honeypot",
         ])

    # Right top: filtering categories
    card(s, Inches(8.2), Inches(1.4), Inches(4.6), Inches(2.4),
         title="Filter categories (cloud_ip_filter.py)",
         title_color=AMBER,
         lines=[
             ("cloud",          "AWS / Azure / GCP / DO"),
             ("cdn",            "Cloudflare / Fastly / Akamai"),
             ("scanner",        "Shodan / Censys / BinaryEdge"),
             ("bot",            "GoogleBot / Bingbot"),
             ("monitor",        "UptimeRobot / Pingdom"),
             ("threat_intel",   "GreyNoise / SecurityTrails"),
             ("attack_hosting", "Hetzner / OVH / Vultr — tag, KEEP"),
         ])

    # Bottom: scoring + flagging
    card(s, Inches(0.5), Inches(3.9), Inches(7.6), Inches(3.3),
         title="Scoring + flagging (analyzer/ip_profiler.py)",
         title_color=RED,
         lines=[
             "Aggregates Zeek conn + Suricata alerts per IP",
             "Risk score 0–100, behaviour class (10 types: Botnet C2/RAT, Port Scanner, Brute Forcer, …)",
             "MaxMind GeoLite2 → country / city / ASN / org",
             "Persistence enrichment from ip_history table (days_active, max_risk across days)",
             "Scanner-subnet flags: /24 (≥5 IPs), /16 (≥20 IPs), /8 (≥1000 IPs) — no risk≥65 member",
             "Dashboard 🛡 Hide Noise drops all 11 noise categories + scanner subnets",
             "Residential telco IPs (MTNL, Chinanet, …) are NEVER filtered — that's real attacker signal",
         ])

    # Bottom right: numbers
    card(s, Inches(8.2), Inches(3.9), Inches(4.6), Inches(3.3),
         title="Real numbers (2026-05-25)",
         title_color=GREEN,
         lines=[
             ("Unique IPs profiled:", "75,984"),
             ("High-risk (≥65):",     "~7,720"),
             ("After 🛡 Hide Noise:", "real attackers only"),
             "",
             "10 behaviour classes:",
             ">Botnet C2 / RAT",
             ">Port Scanner",
             ">Web Scanner / Crawler",
             ">Brute Forcer",
             ">IoT Botnet (Mirai/Mozi)",
             ">Malware / Exploit Delivery",
             ">Suspicious / Probing",
             ">Spam Source · Exfil · Benign",
         ])


# ── Slide 3: Domain extraction + ML classification ─────────────────
def slide3(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    chrome(s, "Domain Extraction & ML Classification",
           "Two stages: pull every domain from the traffic, then score it with a Random Forest",
           page=3)

    # Left: extraction
    card(s, Inches(0.5), Inches(1.4), Inches(5.5), Inches(5.7),
         title="Extracting domains",
         title_color=CYAN,
         lines=[
             "Zeek dns.log query field → A/AAAA/MX lookups",
             "Zeek http.log host header → contacted endpoints",
             "Zeek ssl.log SNI → TLS-encrypted destinations",
             "Raw scapy scan → domains embedded in payloads",
             "tldextract validates against the Public Suffix List",
             "Deduplicated, lowercased, trailing-dot stripped",
             "",
             "Whitelist short-circuit: known-benign domains",
             "(google.com, cloudflare.com, …) skip ML entirely",
             "and get TRUSTED + a 'whitelisted' flag.",
         ])

    # Right: 11 features + classifier
    card(s, Inches(6.2), Inches(1.4), Inches(6.6), Inches(3.4),
         title="11 lexical features (analyzer/domain_classifier.py)",
         title_color=AMBER,
         lines=[
             ("1.  len",          "domain label length"),
             ("2.  digit_r",      "digit ratio"),
             ("3.  hyphen_r",     "hyphen ratio"),
             ("4.  vowel_r",      "vowel ratio"),
             ("5.  entropy",      "Shannon entropy of the label"),
             ("6.  consonant",    "longest consonant run"),
             ("7.  subdomains",   "depth of subdomain chain"),
             ("8.  tld_tier",     "TLD reputation tier (1–3)"),
             ("9.  benign_ngram", "overlap with benign trigrams"),
             ("10. num_labels",   "fraction of all-digit labels"),
             ("11. max_char_r",   "repeated-char ratio"),
         ], body_size=10)

    card(s, Inches(6.2), Inches(4.9), Inches(6.6), Inches(2.2),
         title="Inference path",
         title_color=GREEN,
         lines=[
             "ThreadPoolExecutor (8 workers) extracts features in parallel",
             "Vector → models/domain_rf.pkl (sklearn Random Forest)",
             "Single batch predict_proba call → label + confidence",
             "Output: TRUSTED / SUSPICIOUS / MALICIOUS + risk_score 0–100",
             "Flags: high_entropy, dga_like, suspicious_tld, …",
         ], body_size=11)


# ── Slide 4: URL extraction ────────────────────────────────────────
def slide4(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    chrome(s, "URL Extraction",
           "Two complementary sources catch URLs that single-source extraction would miss",
           page=4)

    # Two source columns
    card(s, Inches(0.5), Inches(1.4), Inches(6.1), Inches(2.6),
         title="Source 1 — Zeek HTTP log",
         title_color=CYAN,
         lines=[
             "Zeek parses HTTP requests on the wire",
             "Reconstructs full URL from host + uri",
             "Tagged source = zeek_http",
             "$ http://5.181.1.81/jdkfgjhksfgh.x86",
             "Captures malware-delivery endpoints + C2 callbacks",
         ])

    card(s, Inches(6.7), Inches(1.4), Inches(6.1), Inches(2.6),
         title="Source 2 — Raw payload scan",
         title_color=AMBER,
         lines=[
             "scapy walks raw TCP/UDP payload bytes",
             "Regex hunts http:// / https:// / ftp:// / dotted-IP URLs",
             "Decodes URL-encoded characters",
             "Tagged source = raw_payload",
             "Catches non-HTTP and encrypted-channel droppers",
         ])

    # Dedup logic
    card(s, Inches(0.5), Inches(4.1), Inches(8.0), Inches(3.0),
         title="Dedup + display logic",
         title_color=GREEN,
         lines=[
             "Key = url.toLowerCase().trim().replace(trailing slashes, '')",
             "Same URL from both sources → one row, sources = [zeek_http, raw_payload]",
             "Source aggregation across PCAPs → _pcaps list per URL",
             "Count occurrences for the table's 'Hits' column",
             "Output: _allURLs[] — every distinct external URL seen, with source provenance",
             "Dashboard URL tab: filter by source, search, export to CSV",
         ])

    # Why it matters
    card(s, Inches(8.7), Inches(4.1), Inches(4.1), Inches(3.0),
         title="Why two sources?",
         title_color=RED,
         lines=[
             "HTTP-only extraction misses:",
             ">URLs in encrypted TLS payloads (after handshake)",
             ">URLs embedded in non-HTTP protocols (IRC bots, …)",
             ">URLs inside base64-encoded blobs",
             "",
             "Raw-only extraction misses:",
             ">Reconstructed URLs from chunked / fragmented HTTP",
             ">Header-driven host context",
         ])


# ── Slide 5: Zeek file hashing ─────────────────────────────────────
def slide5(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    chrome(s, "Malicious File Extraction & Hashing",
           "Zeek pulls every transferred file off the wire, fingerprints it with three hashes",
           page=5)

    # Left: how it works
    card(s, Inches(0.5), Inches(1.4), Inches(7.0), Inches(5.7),
         title="How Zeek extracts files (zeek_scripts/ + zeek_runner.py)",
         title_color=AMBER,
         lines=[
             "Zeek's File Analysis Framework reassembles bytes from HTTP, FTP, SMB, SMTP, …",
             "Custom Zeek scripts enable extract_files/ output directory",
             "Hash plug-ins populate md5, sha1, sha256 per file as it's seen",
             "files.log captures: ts, fuid, mime_type, filename, total_bytes,",
             ">tx_hosts (sender), rx_hosts (receiver), md5/sha1/sha256",
             "",
             "Dashboard Zeek tab → 'files' sub-tab:",
             ">Each row = one file transferred over the wire",
             ">Click filename to download the extracted blob",
             ">Hashes are clickable — copy for VirusTotal / Hybrid Analysis lookups",
             "",
             "Why we report the hash even with no file on disk:",
             ">Zeek hashes the bytes as they stream past; the extracted file may be evicted",
             ">but the hash is recorded permanently in files.log",
             ">Hash alone is enough for IOC sharing / threat-intel correlation",
         ])

    # Right: sample row
    card(s, Inches(7.7), Inches(1.4), Inches(5.1), Inches(5.7),
         title="Sample files.log row",
         title_color=CYAN,
         lines=[
             ("ts:",          "1715938524.123"),
             ("source:",      "HTTP"),
             ("mime_type:",   "application/x-executable"),
             ("filename:",    "jdkfgjhksfgh.x86"),
             ("total_bytes:", "147,968"),
             ("tx_hosts:",    "5.181.1.81"),
             ("rx_hosts:",    "<honeypot>"),
             "",
             ("md5:",    "a1b2c3...e4f5"),
             ("sha1:",   "f0d2c4...b817"),
             ("sha256:", "8c1f0a...2e9d"),
             "",
             "Use these hashes to:",
             ">Pivot in VT / MISP / OpenCTI",
             ">Block at firewall / EDR",
             ">Detect re-delivery across days",
         ], body_size=10)


# ── Slide 6: Elasticsearch storage ─────────────────────────────────
def slide6(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    chrome(s, "Elasticsearch Storage",
           "Every PCAP's findings are bulk-published to date-stamped operational indices",
           page=6)

    # Write path
    card(s, Inches(0.5), Inches(1.4), Inches(6.0), Inches(5.7),
         title="Write path (analyzer/es_writer.py)",
         title_color=BLUE,
         lines=[
             "Triggered by ReportWriter after disk + SQLite writes",
             "OperationalESWriter.publish_report() bulk-indexes 6 sections in parallel",
             "Stable doc _id (job_id + ip / domain / signature / …) → idempotent re-runs",
             "Capture-day @timestamp derived from earliest IP first_seen",
             "Index name suffix: -YYYY.MM.DD",
             "",
             "Fail-soft:",
             ">If ES is down, disk + SQLite still complete",
             ">scripts/es_backfill.py can republish from report.json later",
             "",
             "Index template + ILM:",
             ">elk/logstash/templates/*.json",
             ">30-day retention, auto rollover",
         ])

    # Right: index breakdown
    card(s, Inches(6.7), Inches(1.4), Inches(6.1), Inches(5.7),
         title="11 daily indices per processing day",
         title_color=AMBER,
         lines=[
             ("honeypipe-ops-jobs-*",     "PCAP metadata + summary"),
             ("honeypipe-ops-ips-*",      "1 doc per IP per PCAP"),
             ("honeypipe-ops-urls-*",     "1 doc per unique URL"),
             ("honeypipe-ops-domains-*",  "1 doc per classified domain"),
             ("honeypipe-ops-alerts-*",   "1 doc per Suricata alert"),
             ("honeypipe-ops-zeek-conn-*", "TCP connection rows"),
             ("honeypipe-ops-zeek-dns-*",  "DNS lookups"),
             ("honeypipe-ops-zeek-http-*", "HTTP requests"),
             ("honeypipe-ops-zeek-ssl-*",  "TLS handshakes"),
             ("honeypipe-ops-zeek-smtp-*", "Mail traffic"),
             ("honeypipe-ops-zeek-files-*", "File hashes (md5/sha1/sha256)"),
             "",
             "Each IP doc is enriched at write-time with:",
             ">cloud_provider / cloud_category",
             ">persistence (days_active, max_risk_seen)",
             ">scanner_subnet_24 / _16 / _8 flags",
         ], body_size=10)


# ── Slide 7: Forensic tab + how data flows back to the UI ──────────
def slide7(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    chrome(s, "Forensic Tab — Searching the Index",
           "How indexed data surfaces in the UI when you need to hunt across time",
           page=7)

    # Left: query flow
    card(s, Inches(0.5), Inches(1.4), Inches(6.5), Inches(5.7),
         title="Query flow (api.py /api/forensic/*)",
         title_color=PURPLE,
         lines=[
             "Dashboard → 🔎 Forensic mode toggle",
             "User picks date range + free-text query",
             "Flask: /api/forensic/search builds an ES query:",
             ">range filter on @timestamp",
             ">must filter on the user's text (multi-field match)",
             ">excludes Zeek '_dissectfailure' + Suricata stats events",
             "Pagination via from + size (capped at 10,000 docs)",
             "Timeline bar chart aggregates docs by day",
             "",
             "Disk fallback:",
             ">/api/forensic/health probes the cluster on entry",
             ">If ES is unreachable, _forensic_disk_search() walks",
             ">  output/**/report.json and returns mock hits",
             ">User sees a banner: 'showing mock data'",
         ])

    # Right: what you can do with it
    card(s, Inches(7.2), Inches(1.4), Inches(5.6), Inches(2.7),
         title="What the Forensic UI gives you",
         title_color=CYAN,
         lines=[
             "Search across all 11 ops indices in one query",
             "Free-text matches in IP, domain, signature, URL, hash",
             "Time-range picker: today / 7d / 30d / custom",
             "Per-doc detail viewer",
             "Daily timeline bar chart",
             "Export selection to CSV",
         ])

    card(s, Inches(7.2), Inches(4.2), Inches(5.6), Inches(2.9),
         title="Why this matters",
         title_color=GREEN,
         lines=[
             "Operational tab = one day at a time (fast triage)",
             "Forensic tab = all-time (incident response)",
             "Same indexed data, two different lenses",
             "",
             "Sample queries:",
             ">'176.65.148.58' across last 30 days",
             ">'.exe' delivered over HTTP in any day",
             ">hash a1b2c3… → every PCAP that saw it",
         ])


# ── Slide 8: Historical PCAP review ────────────────────────────────
def slide8(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    chrome(s, "Viewing Previous PCAP Analyses",
           "Three layers cooperate so analysts can review any past day's threats",
           page=8)

    # Three layers in a row
    layers = [
        ("DISK", "output/live/<DATE>/", PANEL2, GREEN,
         [
             "Every PCAP analysis is stored under",
             ">output/live/<YYYY-MM-DD>/pcaps/<job>/report.json",
             "Daily aggregate at",
             ">output/live/<DATE>/report.json",
             "Survives ES outages — disk is canonical",
             "Read via /api/jobs/<id>",
         ]),
        ("SQLITE INDEX", "output/index.sqlite", PANEL2, AMBER,
         [
             "jobs table — every PCAP listed",
             "ip_history table — cross-PCAP persistence",
             "WAL mode, 60s busy_timeout",
             "Used to list PCAPs without re-reading reports",
             "Powers the PCAP Jobs sidebar count",
         ]),
        ("ELASTICSEARCH", "honeypipe-ops-*", PANEL2, BLUE,
         [
             "Date-stamped indices per section",
             "Supports time-range queries instantly",
             "30-day ILM rotation",
             "Used by Forensic tab + future analytics",
             "Disk fallback when cluster is down",
         ]),
    ]

    cw = (SLIDE_W - Inches(1.0) - Inches(0.3) * 2) / 3
    y = Inches(1.4); h = Inches(3.4)
    for i, (label, sub, fill, accent, lines) in enumerate(layers):
        x = Inches(0.5) + i * (cw + Inches(0.3))
        pill(s, x, y, cw, Inches(0.45), label, accent)
        st = s.shapes.add_textbox(x, y + Inches(0.5), cw, Inches(0.35))
        p = st.text_frame.paragraphs[0]
        r = p.add_run(); r.text = sub
        r.font.size = Pt(10); r.font.color.rgb = TEXT_LO
        r.font.name = "Courier New"
        card(s, x, y + Inches(0.9), cw, h - Inches(0.9),
             lines=lines, body_size=11, fill=fill)

    # Bottom band: dashboard flow
    card(s, Inches(0.5), Inches(5.0), SLIDE_W - Inches(1.0), Inches(2.2),
         title="How a user reviews yesterday's threats in the UI",
         title_color=AMBER,
         lines=[
             "1. Open the dashboard → Operational tab is selected by default",
             "2. Use the 📅 date picker (◀ / Apply / ▶ / Today) — pick e.g. 2026-05-25",
             "3. Single call to /api/day/<DATE>/aggregate fans out 111 reports server-side (parallel reads) and returns one bundle",
             "4. Dashboard cards, sidebar badges, threat strip, behaviour breakdown all repopulate for that day",
             "5. Click a tab (IPs / Domains / Alerts / Zeek / URLs) → that section's data is already in memory",
             "6. For long-range hunting, switch to 🔎 Forensic tab and search ES across all days",
         ], body_size=11)


def main():
    prs = Presentation()
    prs.slide_width  = SLIDE_W
    prs.slide_height = SLIDE_H

    slide1(prs)
    slide2(prs)
    slide3(prs)
    slide4(prs)
    slide5(prs)
    slide6(prs)
    slide7(prs)
    slide8(prs)

    # scripts/ lives one level below the project root.
    out = Path(__file__).resolve().parents[1] / "HoneyPipe_v7_Implementation.pptx"
    prs.save(out)
    print("WROTE", out)


if __name__ == "__main__":
    main()
