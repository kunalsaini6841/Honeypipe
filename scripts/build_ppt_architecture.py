#!/usr/bin/env python3
"""One-slide HoneyPipe v7 architecture flow diagram.

Outputs: ./HoneyPipe_v7_Architecture.pptx
"""
from pathlib import Path

from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR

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


def rect(slide, x, y, w, h, fill=PANEL, line_color=BORDER, line_w=Pt(0.75), rounded=True):
    shape_type = MSO_SHAPE.ROUNDED_RECTANGLE if rounded else MSO_SHAPE.RECTANGLE
    box = slide.shapes.add_shape(shape_type, x, y, w, h)
    box.fill.solid(); box.fill.fore_color.rgb = fill
    box.line.color.rgb = line_color
    box.line.width = line_w
    box.shadow.inherit = False
    return box


def text(slide, x, y, w, h, lines, size=11, color=TEXT_HI, bold=False,
         center=False, mono=False):
    """lines = list of (text, size?, color?, bold?, mono?) tuples or strings."""
    tx = slide.shapes.add_textbox(x, y, w, h)
    tf = tx.text_frame; tf.word_wrap = True
    tf.margin_left = tf.margin_right = Emu(0)
    tf.margin_top = tf.margin_bottom = Emu(0)
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        if center: p.alignment = PP_ALIGN.CENTER
        if isinstance(line, str):
            r = p.add_run(); r.text = line
            r.font.size = Pt(size); r.font.color.rgb = color
            r.font.bold = bold
            if mono: r.font.name = "Courier New"
        else:
            # tuple: (text, size_override, color_override, bold_override, mono_override)
            t, *rest = line
            sz   = rest[0] if len(rest) > 0 and rest[0] is not None else size
            col  = rest[1] if len(rest) > 1 and rest[1] is not None else color
            bo   = rest[2] if len(rest) > 2 and rest[2] is not None else bold
            mn   = rest[3] if len(rest) > 3 and rest[3] is not None else mono
            r = p.add_run(); r.text = t
            r.font.size = Pt(sz); r.font.color.rgb = col
            r.font.bold = bo
            if mn: r.font.name = "Courier New"
        p.space_after = Pt(1)
    return tx


def arrow(slide, x1, y1, x2, y2, color=AMBER, weight=Pt(2.0)):
    """Straight connector arrow from (x1,y1) to (x2,y2)."""
    c = slide.shapes.add_connector(2, x1, y1, x2, y2)   # 2 = straight
    c.line.color.rgb = color
    c.line.width = weight
    # Add arrowhead (XML poke — python-pptx doesn't expose this directly)
    from pptx.oxml.ns import qn
    lnEl = c.line._get_or_add_ln()
    tailEnd = lnEl.find(qn('a:tailEnd'))
    if tailEnd is None:
        from lxml import etree
        tailEnd = etree.SubElement(lnEl, qn('a:tailEnd'))
    tailEnd.set('type', 'triangle')
    tailEnd.set('w', 'med')
    tailEnd.set('h', 'med')


def pill(slide, x, y, w, h, label, color):
    """A solid colored rounded badge with white-on-color text."""
    box = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h)
    box.fill.solid(); box.fill.fore_color.rgb = color
    box.line.fill.background()
    box.shadow.inherit = False
    tx = slide.shapes.add_textbox(x, y, w, h)
    tf = tx.text_frame
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = tf.margin_right = Emu(0)
    p = tf.paragraphs[0]; p.alignment = PP_ALIGN.CENTER
    r = p.add_run(); r.text = label
    r.font.size = Pt(10); r.font.bold = True; r.font.color.rgb = BG


def main():
    prs = Presentation()
    prs.slide_width = SLIDE_W
    prs.slide_height = SLIDE_H
    s = prs.slides.add_slide(prs.slide_layouts[6])

    # Background
    rect(s, 0, 0, SLIDE_W, SLIDE_H, fill=BG, line_color=BG, rounded=False)
    rect(s, 0, 0, SLIDE_W, Inches(0.07), fill=AMBER, line_color=AMBER, rounded=False)

    # Title
    text(s, Inches(0.5), Inches(0.18), SLIDE_W - Inches(1.0), Inches(0.55),
         lines=[("HoneyPipe v7 — Architecture Flow", 22, TEXT_HI, True, False)])
    text(s, Inches(0.5), Inches(0.62), SLIDE_W - Inches(1.0), Inches(0.32),
         lines=[("PCAP in  →  parallel analysis  →  three-layer storage  →  dashboard",
                 12, TEXT_LO, False, False)])

    # ── Layout grid ────────────────────────────────────────────────
    # Four vertical lanes:
    #   1) Input          (0.5 .. 2.6)
    #   2) Processing     (2.85 .. 7.85)
    #   3) Storage        (8.10 .. 10.50)
    #   4) UI             (10.75 .. 12.85)
    LANE = {
        "input":   (Inches(0.5),  Inches(2.10)),
        "proc":    (Inches(2.85), Inches(5.00)),
        "storage": (Inches(8.10), Inches(2.40)),
        "ui":      (Inches(10.75),Inches(2.10)),
    }
    Y_LANE_TOP    = Inches(1.20)
    Y_LANE_HEIGHT = Inches(5.40)

    # Lane background headers
    for key, color in [("input", CYAN), ("proc", AMBER),
                       ("storage", BLUE), ("ui", PURPLE)]:
        x, w = LANE[key]
        pill(s, x, Y_LANE_TOP, w, Inches(0.36),
             {"input":"INPUT","proc":"ANALYSIS PIPELINE",
              "storage":"STORAGE","ui":"DASHBOARD"}[key], color)

    # ── 1. INPUT lane ──────────────────────────────────────────────
    ix, iw = LANE["input"]
    y0 = Inches(1.70)
    rect(s, ix, y0, iw, Inches(1.05))
    text(s, ix + Inches(0.12), y0 + Inches(0.08), iw - Inches(0.24), Inches(0.95),
         lines=[
             ("PCAP source", 11, TEXT_HI, True, False),
             ("PCAP_data/", 9, CYAN, False, True),
             ("PCAP_uploads/", 9, CYAN, False, True),
             ("manual drop / live feed", 9, TEXT_LO, False, False),
         ])

    y1 = y0 + Inches(1.20)
    rect(s, ix, y1, iw, Inches(0.85))
    text(s, ix + Inches(0.12), y1 + Inches(0.10), iw - Inches(0.24), Inches(0.75),
         lines=[
             ("Watchdog observer", 11, TEXT_HI, True, False),
             ("watches both folders", 9, TEXT_LO, False, False),
             ("→ triggers main.py", 9, GREEN, False, False),
         ])

    y2 = y1 + Inches(1.00)
    rect(s, ix, y2, iw, Inches(1.55))
    text(s, ix + Inches(0.12), y2 + Inches(0.10), iw - Inches(0.24), Inches(1.45),
         lines=[
             ("main.py launcher", 11, TEXT_HI, True, False),
             ("multiprocessing.Pool", 9, TEXT_LO, False, True),
             ("cpu_count − 2 workers", 9, TEXT_LO, False, True),
             "",
             ("Per-PCAP wall-clock", 9, TEXT_HI, False, False),
             ("cap: 600 s", 9, AMBER, False, True),
         ])

    # ── 2. ANALYSIS PIPELINE lane (4 steps stacked) ───────────────
    px, pw = LANE["proc"]
    step_h = Inches(1.18)
    step_gap = Inches(0.12)
    py = Inches(1.70)

    steps = [
        ("STEP 1", "Capture analysis (parallel)", CYAN, [
            ("Suricata",   "→ alerts.json (IDS signatures)"),
            ("Zeek",       "→ conn/dns/http/ssl/smtp/files logs"),
            ("Scapy raw",  "→ stage-1 IP/domain extraction"),
        ]),
        ("STEP 2", "Intel merge + IP profiling (parallel)", AMBER, [
            ("IntelExtractor", "→ ips · domains · urls · base64"),
            ("IPProfiler",     "→ 10 behaviour classes · risk 0-100"),
            ("MaxMind GeoIP",  "→ country · ASN · org · city"),
        ]),
        ("STEP 3", "ML domain classification", GREEN, [
            ("11 lexical features", "(entropy, DGA hints, TLD tier, …)"),
            ("ThreadPool x8",        "feature extraction in parallel"),
            ("Random Forest",        "→ Trusted / Suspicious / Malicious"),
        ]),
        ("STEP 4", "Report writer + storage fan-out", RED, [
            ("report.json + summary.json",  "+ CSV + TXT"),
            ("SQLite index_db upsert",       "+ ip_history persistence"),
            ("Elasticsearch bulk publish",   "→ honeypipe-ops-*"),
        ]),
    ]

    step_anchors = []   # right-center of each step, used for arrows
    for idx, (label, title_text, color, rows) in enumerate(steps):
        y = py + idx * (step_h + step_gap)
        # Color stripe on the left edge
        rect(s, px, y, Inches(0.10), step_h, fill=color, line_color=color)
        # Main box
        rect(s, px + Inches(0.10), y, pw - Inches(0.10), step_h, fill=PANEL2)
        # Step badge
        pill(s, px + Inches(0.18), y + Inches(0.08),
             Inches(0.65), Inches(0.26), label, color)
        # Title
        text(s, px + Inches(0.92), y + Inches(0.08),
             pw - Inches(1.0), Inches(0.32),
             lines=[(title_text, 11.5, TEXT_HI, True, False)])
        # Sub-rows
        for ri, (lhs, rhs) in enumerate(rows):
            row_y = y + Inches(0.40) + ri * Inches(0.24)
            text(s, px + Inches(0.30), row_y,
                 Inches(1.5), Inches(0.22),
                 lines=[(lhs, 9.5, color, True, True)])
            text(s, px + Inches(1.85), row_y,
                 pw - Inches(2.0), Inches(0.22),
                 lines=[(rhs, 9.5, TEXT_LO, False, False)])

        # Arrow between consecutive steps
        if idx < len(steps) - 1:
            mid_x = px + pw / 2
            arrow(s, mid_x, y + step_h + Inches(0.005),
                  mid_x, y + step_h + step_gap - Inches(0.005),
                  color=TEXT_LO, weight=Pt(1.2))
        step_anchors.append((px + pw, y + step_h / 2))

    # ── 3. STORAGE lane ────────────────────────────────────────────
    sx, sw = LANE["storage"]
    layers = [
        ("DISK", GREEN, "output/live/<DATE>/", [
            "report.json (full per-PCAP)",
            "summary.json (slim header)",
            "CSV / TXT exports",
            "zeek/ suricata/ intel/",
        ]),
        ("SQLITE", AMBER, "output/index.sqlite", [
            "jobs table",
            "ip_rows, domain_rows",
            "ip_history (TDP persistence)",
            "WAL · 60s busy_timeout",
        ]),
        ("ELASTICSEARCH", BLUE, "honeypipe-ops-* per day", [
            "11 indices/day (ips, urls,",
            "  domains, alerts, jobs,",
            "  6× zeek-* per log type)",
            "30-day ILM rotation",
        ]),
    ]
    ly = Inches(1.70)
    for i, (label, col, sub, items) in enumerate(layers):
        h = Inches(1.62)
        y = ly + i * (h + Inches(0.05))
        # Side stripe
        rect(s, sx, y, Inches(0.10), h, fill=col, line_color=col)
        # Card
        rect(s, sx + Inches(0.10), y, sw - Inches(0.10), h, fill=PANEL2)
        # Header
        text(s, sx + Inches(0.20), y + Inches(0.06),
             sw - Inches(0.30), Inches(0.28),
             lines=[(label, 11, col, True, False)])
        text(s, sx + Inches(0.20), y + Inches(0.30),
             sw - Inches(0.30), Inches(0.24),
             lines=[(sub, 9, TEXT_LO, False, True)])
        for ri, item in enumerate(items):
            text(s, sx + Inches(0.22), y + Inches(0.56) + ri * Inches(0.22),
                 sw - Inches(0.32), Inches(0.22),
                 lines=[("• " + item, 9.5, TEXT_HI, False, False)])

    # ── 4. UI lane ────────────────────────────────────────────────
    ux, uw = LANE["ui"]
    # API box
    yu = Inches(1.70)
    rect(s, ux, yu, uw, Inches(1.0))
    text(s, ux + Inches(0.12), yu + Inches(0.08),
         uw - Inches(0.24), Inches(0.90),
         lines=[
             ("Flask REST API", 11, TEXT_HI, True, False),
             ("/api/day/<DATE>/", 9, CYAN, False, True),
             ("  aggregate · ips · zeek", 9, CYAN, False, True),
             ("/api/forensic/search", 9, CYAN, False, True),
         ])

    # Operational tab
    yo = yu + Inches(1.15)
    rect(s, ux, yo, uw, Inches(2.0))
    text(s, ux + Inches(0.12), yo + Inches(0.08),
         uw - Inches(0.24), Inches(1.92),
         lines=[
             ("Operational tab", 11, AMBER, True, False),
             ("single-day picker", 9.5, TEXT_LO, False, False),
             "",
             ("IPs · Threat IPs", 9.5, TEXT_HI, False, False),
             ("Domains · Alerts", 9.5, TEXT_HI, False, False),
             ("Zeek · URLs", 9.5, TEXT_HI, False, False),
             "",
             ("Hide Noise + India", 9, TEXT_LO, False, False),
             ("Behaviour breakdown", 9, TEXT_LO, False, False),
         ])

    # Forensic tab
    yf = yo + Inches(2.15)
    rect(s, ux, yf, uw, Inches(1.15))
    text(s, ux + Inches(0.12), yf + Inches(0.08),
         uw - Inches(0.24), Inches(1.07),
         lines=[
             ("Forensic tab", 11, PURPLE, True, False),
             ("time-range search", 9.5, TEXT_LO, False, False),
             ("ES-backed, multi-day", 9, TEXT_LO, False, False),
             ("disk fallback when", 9, TEXT_LO, False, False),
             ("ES is unreachable", 9, TEXT_LO, False, False),
         ])

    # ── Inter-lane connecting arrows ───────────────────────────────
    # Input → Step 1
    arrow(s,
          LANE["input"][0] + LANE["input"][1], Inches(3.5),
          LANE["proc"][0], Inches(2.30))

    # Step 4 → Storage (fan out to all 3 layers)
    step4_right_y = Inches(1.70) + 3 * (step_h + step_gap) + step_h / 2
    step4_x = LANE["proc"][0] + LANE["proc"][1]
    for i in range(3):
        target_y = ly + i * (Inches(1.62) + Inches(0.05)) + Inches(0.8)
        arrow(s, step4_x, step4_right_y,
              LANE["storage"][0], target_y, color=AMBER)

    # Storage → API (single arrow into the API box mid-point)
    api_in_y = yu + Inches(0.5)
    stor_x = LANE["storage"][0] + LANE["storage"][1]
    arrow(s, stor_x, Inches(3.5), LANE["ui"][0], api_in_y, color=BLUE)

    # API → Operational + Forensic (downward branches inside the UI lane)
    api_mid_x = LANE["ui"][0] + LANE["ui"][1] / 2
    arrow(s, api_mid_x, yu + Inches(1.0),
          api_mid_x, yo + Inches(0.05), color=AMBER, weight=Pt(1.3))
    arrow(s, api_mid_x, yo + Inches(2.0),
          api_mid_x, yf + Inches(0.05), color=PURPLE, weight=Pt(1.3))

    # ── Footer ─────────────────────────────────────────────────────
    text(s, Inches(0.5), SLIDE_H - Inches(0.5),
         SLIDE_W - Inches(1.0), Inches(0.30),
         lines=[("Per PCAP: Suricata + Zeek + Scapy in parallel  ·  "
                 "Intel + IPProfiler in parallel  ·  domain ML  ·  "
                 "fan-out to 3 storage layers  ·  dashboard reads "
                 "via Flask, with ES↔disk fallback for resilience.",
                 10, TEXT_LO, False, False)],
         center=True)

    # scripts/ lives one level below the project root.
    out = Path(__file__).resolve().parents[1] / "HoneyPipe_v7_Architecture.pptx"
    prs.save(out)
    print("WROTE", out)


if __name__ == "__main__":
    main()
