#!/usr/bin/env python3
"""Build an 8-slide overview deck for HoneyPipe v7.

Outputs: ./HoneyPipe_v7_Overview.pptx
"""
from pathlib import Path

from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN

# ── Theme ──────────────────────────────────────────────────────────
BG          = RGBColor(0x0E, 0x12, 0x18)   # near-black
PANEL       = RGBColor(0x16, 0x1B, 0x24)   # card bg
BORDER      = RGBColor(0x2A, 0x30, 0x3C)
TEXT_HI     = RGBColor(0xE6, 0xEC, 0xF2)   # primary text
TEXT_LO     = RGBColor(0x8A, 0x97, 0xA8)   # subdued
AMBER       = RGBColor(0xF5, 0xB0, 0x36)
CYAN        = RGBColor(0x4E, 0xC9, 0xD7)
RED         = RGBColor(0xE0, 0x5A, 0x5A)
GREEN       = RGBColor(0x6F, 0xC1, 0x7C)
BLUE        = RGBColor(0x5A, 0x8E, 0xD4)

SLIDE_W = Inches(13.333)
SLIDE_H = Inches(7.5)


def _page_chrome(slide, title, subtitle=None, page_num=None, total=8):
    """Apply the dark bg + title strip used by every slide."""
    # Background
    bg = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, SLIDE_W, SLIDE_H)
    bg.fill.solid(); bg.fill.fore_color.rgb = BG
    bg.line.fill.background()
    bg.shadow.inherit = False

    # Accent bar (amber) at top
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, SLIDE_W, Inches(0.07))
    bar.fill.solid(); bar.fill.fore_color.rgb = AMBER
    bar.line.fill.background()

    # Title
    tx = slide.shapes.add_textbox(Inches(0.5), Inches(0.25),
                                  SLIDE_W - Inches(1.0), Inches(0.7))
    tf = tx.text_frame; tf.word_wrap = True
    p = tf.paragraphs[0]
    r = p.add_run(); r.text = title
    r.font.size = Pt(28); r.font.bold = True; r.font.color.rgb = TEXT_HI

    if subtitle:
        tx2 = slide.shapes.add_textbox(Inches(0.5), Inches(0.85),
                                       SLIDE_W - Inches(1.0), Inches(0.4))
        tf2 = tx2.text_frame
        p2 = tf2.paragraphs[0]
        r2 = p2.add_run(); r2.text = subtitle
        r2.font.size = Pt(13); r2.font.color.rgb = TEXT_LO

    if page_num:
        tx3 = slide.shapes.add_textbox(SLIDE_W - Inches(1.3), SLIDE_H - Inches(0.45),
                                       Inches(1.0), Inches(0.3))
        p3 = tx3.text_frame.paragraphs[0]
        p3.alignment = PP_ALIGN.RIGHT
        r3 = p3.add_run(); r3.text = f"{page_num} / {total}"
        r3.font.size = Pt(10); r3.font.color.rgb = TEXT_LO


def _card(slide, x, y, w, h, body_lines, color=PANEL, title=None,
          title_color=TEXT_HI, body_size=12, line_color=BORDER):
    """A bordered card with optional title + bullet lines."""
    box = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h)
    box.fill.solid(); box.fill.fore_color.rgb = color
    box.line.color.rgb = line_color
    box.line.width = Pt(0.75)
    box.shadow.inherit = False

    pad_x, pad_y = Inches(0.18), Inches(0.12)
    tx = slide.shapes.add_textbox(x + pad_x, y + pad_y,
                                  w - 2 * pad_x, h - 2 * pad_y)
    tf = tx.text_frame; tf.word_wrap = True

    if title:
        p = tf.paragraphs[0]
        r = p.add_run(); r.text = title
        r.font.size = Pt(14); r.font.bold = True; r.font.color.rgb = title_color
        p.space_after = Pt(4)
        tf.add_paragraph()  # spacer

    for i, line in enumerate(body_lines):
        if i == 0 and not title:
            p = tf.paragraphs[0]
        else:
            p = tf.add_paragraph()
        # Lines starting with ">" are sub-bullets
        if line.startswith(">"):
            p.level = 1
            line = line[1:].strip()
        elif line.startswith("•"):
            line = line[1:].strip()
        r = p.add_run(); r.text = "• " + line if p.level == 0 else "– " + line
        r.font.size = Pt(body_size); r.font.color.rgb = TEXT_HI
        p.space_after = Pt(2)


# ── Slide builders ─────────────────────────────────────────────────

def slide_1_title(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    _page_chrome(s, "", page_num=None)

    # Big title block centered
    tx = s.shapes.add_textbox(Inches(0.8), Inches(2.4),
                              SLIDE_W - Inches(1.6), Inches(1.5))
    tf = tx.text_frame; tf.word_wrap = True
    p = tf.paragraphs[0]; p.alignment = PP_ALIGN.LEFT
    r = p.add_run(); r.text = "HoneyPipe v7"
    r.font.size = Pt(54); r.font.bold = True; r.font.color.rgb = TEXT_HI

    p2 = tf.add_paragraph(); p2.alignment = PP_ALIGN.LEFT
    r2 = p2.add_run(); r2.text = "Automated PCAP Threat Intelligence Pipeline"
    r2.font.size = Pt(22); r2.font.color.rgb = AMBER

    p3 = tf.add_paragraph(); p3.alignment = PP_ALIGN.LEFT
    r3 = p3.add_run()
    r3.text = "Suricata · Zeek · ML Domain Classifier · Flask Dashboard · Elasticsearch"
    r3.font.size = Pt(14); r3.font.color.rgb = TEXT_LO

    # Stat strip
    stats = [
        ("Python LOC",     "10,227",  CYAN),
        ("Analyzer modules", "12+",   AMBER),
        ("Behaviour classes", "10",   GREEN),
        ("ES indices/day",   "11",    BLUE),
    ]
    cw = Inches(2.6); gap = Inches(0.2); total = 4 * cw + 3 * gap
    x0 = (SLIDE_W - total) / 2
    for i, (lbl, val, col) in enumerate(stats):
        x = x0 + i * (cw + gap)
        y = Inches(4.7); h = Inches(1.4)
        box = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, cw, h)
        box.fill.solid(); box.fill.fore_color.rgb = PANEL
        box.line.color.rgb = BORDER; box.line.width = Pt(0.75)
        tx = s.shapes.add_textbox(x + Inches(0.15), y + Inches(0.15),
                                  cw - Inches(0.3), h - Inches(0.3))
        tf = tx.text_frame
        p = tf.paragraphs[0]; p.alignment = PP_ALIGN.LEFT
        r = p.add_run(); r.text = val
        r.font.size = Pt(36); r.font.bold = True; r.font.color.rgb = col
        p2 = tf.add_paragraph()
        r2 = p2.add_run(); r2.text = lbl
        r2.font.size = Pt(12); r2.font.color.rgb = TEXT_LO


def slide_2_what_is_it(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    _page_chrome(s, "What is HoneyPipe v7?",
                 "An automated pipeline that turns raw honeypot PCAPs into actionable threat intelligence",
                 page_num=2)

    # Left column: problem / solution
    _card(s, Inches(0.5), Inches(1.5), Inches(6.2), Inches(2.7),
          title="Problem it solves",
          body_lines=[
              "Honeypots collect terabytes of PCAPs daily",
              "Manual triage with Wireshark + Suricata + Zeek is slow",
              "Same attacker IPs hit again and again — but state is lost between PCAPs",
              "No single pane of glass for IDS alerts + ML domain scoring + IP behaviour",
          ])

    _card(s, Inches(0.5), Inches(4.3), Inches(6.2), Inches(2.8),
          title="What it delivers",
          body_lines=[
              "Drop a PCAP in PCAP_data/ → full analysis report in ~minutes",
              "Risk-scored IP profiles (0–100) across 10 behaviour classes",
              "ML-classified domains (Trusted / Suspicious / Malicious)",
              "Cross-PCAP persistence: same attacker tracked across days",
              "Live dashboard + REST API + Elasticsearch search",
          ])

    # Right column: who uses it
    _card(s, Inches(6.9), Inches(1.5), Inches(5.9), Inches(5.6),
          title="Who uses it",
          body_lines=[
              "SOC analysts triaging honeypot captures",
              "Threat intel teams hunting for repeat-offender IPs",
              "Security researchers studying attacker behaviour",
              "Incident responders building IOC lists",
              "",
              "How it ships:",
              "> CLI (main.py) — batch PCAP analysis",
              "> Flask REST API (api.py) — dashboard backend",
              "> Web UI (dashboard.html) — operational + forensic tabs",
              "> Elasticsearch — long-term search + retention (30d ILM)",
          ])


def slide_3_pipeline(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    _page_chrome(s, "The PCAP Analysis Pipeline",
                 "Four parallel-where-possible steps per PCAP, end-to-end in main.py",
                 page_num=3)

    # Four step cards in a row
    steps = [
        ("STEP 1", "Capture analysis (parallel)",
         ["Suricata → alerts.json (IDS signatures)",
          "Zeek → conn/dns/http/ssl/smtp/files logs",
          "Scapy raw scan → stage-1 IP/domain extraction",
          "Timeout: 210s (Suricata + Zeek + 30s safety)"],
         CYAN),
        ("STEP 2", "Intel merge + IP profiling (parallel)",
         ["IntelExtractor merges scapy + Zeek output",
          "Produces intel dict: ips, domains, urls, base64",
          "IPProfiler scores every IP (10 behaviour classes)",
          "MaxMind GeoIP enrich (country / ASN / city)"],
         AMBER),
        ("STEP 3", "ML domain classification",
         ["11 lexical features (entropy, DGA hints, TLD tier)",
          "Threaded feature extraction (8 workers)",
          "Single sklearn Random Forest batch inference",
          "Output: Trusted / Suspicious / Malicious + confidence"],
         GREEN),
        ("STEP 4", "Report writer + storage",
         ["report.json (full) + summary.json (slim) + CSV + TXT",
          "SQLite index (jobs / ip_rows / domain_rows)",
          "ip_history upsert → cross-PCAP persistence",
          "ES bulk publish → honeypipe-ops-* indices"],
         RED),
    ]

    cw = (SLIDE_W - Inches(1.0) - Inches(0.4) * 3) / 4
    y = Inches(1.45); h = Inches(4.6)
    for i, (label, title, lines, col) in enumerate(steps):
        x = Inches(0.5) + i * (cw + Inches(0.4))

        # Step label badge
        bd = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, cw, Inches(0.45))
        bd.fill.solid(); bd.fill.fore_color.rgb = col
        bd.line.fill.background()
        tx = s.shapes.add_textbox(x, y + Inches(0.05), cw, Inches(0.4))
        p = tx.text_frame.paragraphs[0]; p.alignment = PP_ALIGN.CENTER
        r = p.add_run(); r.text = label
        r.font.size = Pt(13); r.font.bold = True; r.font.color.rgb = BG

        _card(s, x, y + Inches(0.55), cw, h - Inches(0.55),
              title=title, body_lines=lines, body_size=11)

        # Arrow to next step
        if i < 3:
            ax = x + cw + Inches(0.05)
            ay = y + h / 2 - Inches(0.15)
            arr = s.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, ax, ay,
                                     Inches(0.3), Inches(0.3))
            arr.fill.solid(); arr.fill.fore_color.rgb = TEXT_LO
            arr.line.fill.background()

    # Bottom strip: trigger + concurrency
    _card(s, Inches(0.5), Inches(6.2), SLIDE_W - Inches(1.0), Inches(1.0),
          body_lines=[
              "Trigger: Watchdog observes PCAP_data/ + PCAP_uploads/ → new file fires the 4-step pipeline above.",
              "Concurrency: multiprocessing.Pool (cpu_count − 2 workers) for batch boot, threading inside each job for Suricata+Zeek+Scapy.",
          ], body_size=11)


def slide_4_storage(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    _page_chrome(s, "Storage Architecture",
                 "Three layers — disk is the source of truth, SQLite indexes, Elasticsearch searches",
                 page_num=4)

    layers = [
        ("DISK",
         "output/live/<DATE>/pcaps/<job>/",
         [
             "report.json — full per-PCAP analysis (~3–5 MB each)",
             "summary.json — slim header for fast listings",
             "report.csv / report.txt — exports",
             "zeek/ suricata/ intel/ subfolders — raw artifacts",
             "Day aggregate at output/live/<DATE>/report.json",
         ], GREEN),
        ("SQLITE INDEX",
         "output/index.sqlite (WAL mode, 60s busy_timeout)",
         [
             "jobs — per-PCAP metadata + summary",
             "ip_rows — IP aggregates",
             "domain_rows — domain ML results",
             "ip_history — cross-PCAP persistence (the TDP table)",
             "Retry-on-lock for worker contention",
         ], AMBER),
        ("ELASTICSEARCH",
         "honeypipe-ops-<section>-YYYY.MM.DD (30-day ILM)",
         [
             "11 indices/day: jobs, ips, urls, domains, alerts, zeek-{conn,dns,http,ssl,smtp,files}",
             "Capture-day keyed (@timestamp from PCAP)",
             "Forensic indices (honeypipe-*) for long-tail search",
             "Bulk-published from report_writer after disk write",
             "Fail-soft: disk is canonical when ES is down",
         ], BLUE),
    ]

    cw = (SLIDE_W - Inches(1.0) - Inches(0.4) * 2) / 3
    y = Inches(1.45); h = Inches(5.5)
    for i, (label, sub, lines, col) in enumerate(layers):
        x = Inches(0.5) + i * (cw + Inches(0.4))
        # Header badge
        bd = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, cw, Inches(0.5))
        bd.fill.solid(); bd.fill.fore_color.rgb = col
        bd.line.fill.background()
        tx = s.shapes.add_textbox(x + Inches(0.15), y + Inches(0.05),
                                  cw - Inches(0.3), Inches(0.45))
        p = tx.text_frame.paragraphs[0]
        r = p.add_run(); r.text = label
        r.font.size = Pt(15); r.font.bold = True; r.font.color.rgb = BG

        # Sub
        st = s.shapes.add_textbox(x, y + Inches(0.55), cw, Inches(0.45))
        p2 = st.text_frame.paragraphs[0]
        r2 = p2.add_run(); r2.text = sub
        r2.font.size = Pt(10); r2.font.color.rgb = TEXT_LO
        r2.font.name = "Courier New"

        _card(s, x, y + Inches(1.05), cw, h - Inches(1.05),
              body_lines=lines, body_size=12)


def slide_5_features(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    _page_chrome(s, "Dashboard Features",
                 "Two modes: Operational (today's threats) and Forensic (search the whole index)",
                 page_num=5)

    _card(s, Inches(0.5), Inches(1.45), Inches(6.2), Inches(5.6),
          title="Operational — daily threat view",
          title_color=AMBER,
          body_lines=[
              "Single-day picker — pick a processing day, see only that day",
              "Five overview cards: IPs / Suspicious domains / Alerts / Base64 / URLs",
              "IP Profiles — 10 behaviour classes, risk 0–100, scanner-subnet flags",
              "Threat IPs — high-risk dedupe view with country & ASN",
              "Domains — Trusted / Suspicious / Malicious + confidence + flags",
              "Suricata Alerts — severity 1/2/3, signature, src/dst",
              "Zeek Logs — 6 sub-tabs (conn/dns/http/ssl/smtp/files)",
              "URLs Extracted — deduped across all PCAPs",
              "Noise filters: Hide Cloud / Hide Noise / Hide India toggles",
              "Behaviour breakdown bar chart",
              "Per-IP drawer: signals, alerts, ports, persistence (days active)",
          ])

    _card(s, Inches(6.9), Inches(1.45), Inches(5.9), Inches(2.7),
          title="Forensic — search the index",
          title_color=CYAN,
          body_lines=[
              "Custom date range (from / to)",
              "Free-text search across all indexed events",
              "Pagination (up to 10k docs)",
              "Timeline bar chart by day",
              "Falls back to disk-mock when ES is down",
          ])

    _card(s, Inches(6.9), Inches(4.25), Inches(5.9), Inches(2.8),
          title="Supporting features",
          title_color=GREEN,
          body_lines=[
              "PCAP Upload page — drag-drop, validates, triggers pipeline",
              "Case Folders — group analyses by case",
              "ML Model Report — domain classifier metrics",
              "Reports & Downloads — CSV / JSON / TXT exports",
              "Live event log via Server-Sent Events",
              "Per-section refresh + manual job re-run",
          ])


def slide_6_recent_advances(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    _page_chrome(s, "Recent Advances Shipped",
                 "Concrete improvements landed in the codebase",
                 page_num=6)

    advances = [
        ("TDP Phase 1 — Persistent IP profiles",
         "ip_history table tracks every attacker across PCAPs: days_active, pcap_count, max_risk, countries, ASNs. A repeat C2 from last week shows up flagged on today's view.",
         AMBER),
        ("Scanner-subnet detection (/24, /16, /8)",
         "Heuristic flags coordinated scan clusters: ≥5 IPs in a /24 (low-risk), ≥20 in /16, ≥1000 in /8. Hide-Noise drops them so real attackers surface.",
         RED),
        ("Phase B–E — Elasticsearch integration",
         "Operational ES write path (honeypipe-ops-* per-day indices), 7 read endpoints under /api/ops/*, dashboard reads ES for forensic mode + 30-day ILM retention.",
         BLUE),
        ("Single-day operational picker",
         "Replaces all-time view with per-processing-day folder model. Date picker + ◀▶ + Apply + Today match the output/live/<DATE>/ layout.",
         CYAN),
        ("Bulk /api/day/<DATE>/aggregate endpoint",
         "Cut the dashboard's 333-request fan-out (N PCAPs × 3 sections) down to 1 HTTP call. Server-side ThreadPoolExecutor reads all reports in parallel via the LRU report cache.",
         GREEN),
        ("ES ↔ disk fallback (Forensic-style)",
         "When ES is unreachable the dashboard auto-falls-back to the on-disk reports. Same pattern as the Forensic tab. Operational tab keeps working in air-gapped runs.",
         AMBER),
        ("Noise-by-category filtering",
         "Per-IP cloud_category tags (cloud / cdn / scanner / bot / monitor / threat_intel / tor / attack_hosting / trusted_infra / public_sector). Hide-Noise drops 11 categories — attack_hosting (Hetzner, OVH, …) stays visible.",
         RED),
        ("Hide India toggle (residential-noise control)",
         "Optional standalone filter for high-volume residential telco hits. Documented trade-off: also drops India-resident botnet C2 clusters when engaged.",
         BLUE),
    ]

    # Two columns of 4 cards
    cw = (SLIDE_W - Inches(1.0) - Inches(0.4)) / 2
    ch = Inches(1.30)
    y0 = Inches(1.45)
    for i, (title, body, col) in enumerate(advances):
        row = i % 4; colidx = i // 4
        x = Inches(0.5) + colidx * (cw + Inches(0.4))
        y = y0 + row * (ch + Inches(0.12))

        box = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, cw, ch)
        box.fill.solid(); box.fill.fore_color.rgb = PANEL
        box.line.color.rgb = BORDER; box.line.width = Pt(0.75)
        # Left color stripe
        st = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, x, y, Inches(0.12), ch)
        st.fill.solid(); st.fill.fore_color.rgb = col
        st.line.fill.background()

        tx = s.shapes.add_textbox(x + Inches(0.25), y + Inches(0.08),
                                  cw - Inches(0.35), ch - Inches(0.16))
        tf = tx.text_frame; tf.word_wrap = True
        p = tf.paragraphs[0]
        r = p.add_run(); r.text = title
        r.font.size = Pt(12.5); r.font.bold = True; r.font.color.rgb = TEXT_HI
        p2 = tf.add_paragraph()
        r2 = p2.add_run(); r2.text = body
        r2.font.size = Pt(10); r2.font.color.rgb = TEXT_LO


def slide_7_limitations(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    _page_chrome(s, "Known Limitations & Constraints",
                 "Visible in code/comments — these shape the roadmap",
                 page_num=7)

    items = [
        ("Capture-day vs processing-day axis mismatch",
         "ES indices key on PCAP capture-day (@timestamp from packets), but the dashboard picker selects processing-day (output/live/<DATE>/). A PCAP captured April 15 and analysed May 25 lives in two different days. ES queries can return 0 on a valid disk day.",
         "Add a processing_day field to ES docs + index by it."),
        ("IP payload size",
         "Even after server-side dedup, /api/day/<DATE>/ips returns ~79 MB for ~76k unique IPs on a busy day. ports_targeted (1.4 KB/row) + _pcaps list (0.6 KB/row) dominate. Browser parse + render slows.",
         "Split into table-projection + lazy drawer fetch."),
        ("Per-tab refresh still slow on heavy days",
         "Switching to IPs or Zeek for the first time on a 100-PCAP day forces a multi-second fetch — ES queries are fine, but Flask's single-process JSON serialisation is the bottleneck.",
         "Stream NDJSON or use orjson; pre-warm cache."),
        ("Domain ML single-domain bottleneck on fallback",
         "Threaded feature extraction (8 workers, 5s timeout) usually keeps up, but on PCAPs with 1000+ domains a timeout falls back to serial classification.",
         "Async retries + larger thread pool."),
        ("ports_targeted field bloat",
         "Day-level aggregation concatenates every targeted port per IP. On heavy days that's 100+ ports/IP → 5+ KB per row in the export CSV.",
         "Bucket to top-N ports or summarise as CIDR-style ranges."),
        ("Flask development server",
         "app.run(threaded=True) is fine for local use, but Python GIL caps concurrent JSON throughput. No production WSGI yet.",
         "Deploy under gunicorn/uvicorn with workers."),
    ]

    cw = (SLIDE_W - Inches(1.0) - Inches(0.3)) / 2
    ch = Inches(1.75); y0 = Inches(1.45)
    for i, (title, problem, fix) in enumerate(items):
        col = i % 2; row = i // 2
        x = Inches(0.5) + col * (cw + Inches(0.3))
        y = y0 + row * (ch + Inches(0.12))

        box = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, cw, ch)
        box.fill.solid(); box.fill.fore_color.rgb = PANEL
        box.line.color.rgb = BORDER; box.line.width = Pt(0.75)

        tx = s.shapes.add_textbox(x + Inches(0.18), y + Inches(0.12),
                                  cw - Inches(0.36), ch - Inches(0.24))
        tf = tx.text_frame; tf.word_wrap = True
        p = tf.paragraphs[0]
        r = p.add_run(); r.text = title
        r.font.size = Pt(12); r.font.bold = True; r.font.color.rgb = AMBER

        p2 = tf.add_paragraph(); p2.space_before = Pt(3)
        r2 = p2.add_run(); r2.text = problem
        r2.font.size = Pt(10); r2.font.color.rgb = TEXT_HI

        p3 = tf.add_paragraph(); p3.space_before = Pt(4)
        rA = p3.add_run(); rA.text = "→ Fix: "
        rA.font.size = Pt(10); rA.font.bold = True; rA.font.color.rgb = GREEN
        rB = p3.add_run(); rB.text = fix
        rB.font.size = Pt(10); rB.font.color.rgb = TEXT_LO


def slide_8_roadmap(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    _page_chrome(s, "Roadmap — Proposed Improvements",
                 "What we could do next, and why it would matter",
                 page_num=8)

    proposals = [
        ("Re-index ES by processing_day",
         "Add a processing_day field on every ES doc (= parent_case). Switch /api/ops/* filters to query on it.",
         "Benefit: Operational tab can finally read from ES (currently always falls back to disk). Removes the capture-day vs processing-day confusion forever.",
         RED),
        ("Light IPs endpoint + lazy drawer fetch",
         "Split /api/day/<DATE>/ips into a table-projection (~10 fields, ~15 MB) and /api/ip/<DATE>/<IP> for the drawer.",
         "Benefit: IP Profiles tab opens in <1s instead of 4–6s. Drawer pays the cost only when an IP is clicked.",
         AMBER),
        ("Production WSGI deployment",
         "Wrap Flask behind gunicorn with workers + threads. Add reverse proxy for static + SSE.",
         "Benefit: Lifts the Python GIL ceiling on /api/* throughput. Same code, multi-x concurrent users supported.",
         BLUE),
        ("Server-side pagination + streaming NDJSON",
         "Endpoints accept page/size and stream chunks (Transfer-Encoding: chunked) instead of buffering full JSON.",
         "Benefit: First page renders almost instantly even on million-row days. Browser doesn't choke on a 200 MB parse.",
         CYAN),
        ("Auto-pipeline daily PCAP intake",
         "Cron / systemd timer pulls PCAPs from the honeypot at midnight, runs main.py, publishes report by 1 AM.",
         "Benefit: Today's dashboard shows yesterday's threats without anyone needing to run a script.",
         GREEN),
        ("IP enrichment cache (offline)",
         "Pre-resolve country/ASN/org from local MaxMind once per day, drop the ip-api.com fallback (rate-limited).",
         "Benefit: Threat IPs page resolves geo instantly with no external dependency.",
         AMBER),
        ("Alerting / webhooks",
         "When a daily report shows >N high-risk IPs or a flagged Botnet C2 cluster, fire Slack/email webhook.",
         "Benefit: Analysts don't have to poll. Honeypot becomes a real-time sensor.",
         RED),
        ("Schema migration: processing-stage tracking",
         "Track per-PCAP analysis lag (capture_ts → ingest_ts → analysed_ts) so SLAs can be measured.",
         "Benefit: Visible pipeline-health metric. Catches stuck jobs before they snowball.",
         BLUE),
    ]

    cw = (SLIDE_W - Inches(1.0) - Inches(0.3)) / 2
    ch = Inches(1.35); y0 = Inches(1.45)
    for i, (title, what, benefit, col) in enumerate(proposals):
        c = i % 2; row = i // 2
        x = Inches(0.5) + c * (cw + Inches(0.3))
        y = y0 + row * (ch + Inches(0.08))

        box = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, cw, ch)
        box.fill.solid(); box.fill.fore_color.rgb = PANEL
        box.line.color.rgb = BORDER; box.line.width = Pt(0.75)
        # Color stripe
        st = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, x, y, Inches(0.10), ch)
        st.fill.solid(); st.fill.fore_color.rgb = col
        st.line.fill.background()

        tx = s.shapes.add_textbox(x + Inches(0.22), y + Inches(0.08),
                                  cw - Inches(0.32), ch - Inches(0.16))
        tf = tx.text_frame; tf.word_wrap = True
        p = tf.paragraphs[0]
        r = p.add_run(); r.text = title
        r.font.size = Pt(12); r.font.bold = True; r.font.color.rgb = TEXT_HI

        p2 = tf.add_paragraph(); p2.space_before = Pt(2)
        r2 = p2.add_run(); r2.text = what
        r2.font.size = Pt(9.5); r2.font.color.rgb = TEXT_LO

        p3 = tf.add_paragraph(); p3.space_before = Pt(3)
        rA = p3.add_run(); rA.text = "Benefit — "
        rA.font.size = Pt(9.5); rA.font.bold = True; rA.font.color.rgb = GREEN
        rB = p3.add_run(); rB.text = benefit
        rB.font.size = Pt(9.5); rB.font.color.rgb = TEXT_HI


def main():
    prs = Presentation()
    prs.slide_width  = SLIDE_W
    prs.slide_height = SLIDE_H

    slide_1_title(prs)
    slide_2_what_is_it(prs)
    slide_3_pipeline(prs)
    slide_4_storage(prs)
    slide_5_features(prs)
    slide_6_recent_advances(prs)
    slide_7_limitations(prs)
    slide_8_roadmap(prs)

    # scripts/ lives one level below the project root.
    out = Path(__file__).resolve().parents[1] / "HoneyPipe_v7_Overview.pptx"
    prs.save(out)
    print("WROTE", out)


if __name__ == "__main__":
    main()
