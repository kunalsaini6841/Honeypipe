#!/usr/bin/env python3
"""Single-slide vertical flowchart of the HoneyPipe v7 data pipeline.
Saves a .pptx, then shells out to LibreOffice to convert to .pdf.

Output: ./HoneyPipe_v7_Pipeline_Flowchart.pdf
"""
import subprocess
from pathlib import Path

# scripts/ lives one level below the project root — resolve outputs
# relative to it so this works from any checkout.
_PROJECT_ROOT = Path(__file__).resolve().parents[1]

from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR

# Theme
BG      = RGBColor(0x0E, 0x12, 0x18)
PANEL   = RGBColor(0x16, 0x1B, 0x24)
PANEL2  = RGBColor(0x1C, 0x22, 0x2D)
BORDER  = RGBColor(0x2A, 0x30, 0x3C)
TEXT_HI = RGBColor(0xE6, 0xEC, 0xF2)
TEXT_LO = RGBColor(0x8A, 0x97, 0xA8)
AMBER   = RGBColor(0xF5, 0xB0, 0x36)
CYAN    = RGBColor(0x4E, 0xC9, 0xD7)
RED     = RGBColor(0xE0, 0x5A, 0x5A)
GREEN   = RGBColor(0x6F, 0xC1, 0x7C)
BLUE    = RGBColor(0x5A, 0x8E, 0xD4)
PURPLE  = RGBColor(0xA8, 0x7E, 0xE0)

# A4 landscape, scaled for one tall flowchart slide
SLIDE_W = Inches(13.333)
SLIDE_H = Inches(9.5)


def rect(slide, x, y, w, h, fill=PANEL, line_color=BORDER, line_w=Pt(0.75)):
    box = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h)
    box.fill.solid(); box.fill.fore_color.rgb = fill
    box.line.color.rgb = line_color; box.line.width = line_w
    box.shadow.inherit = False
    return box


def text(slide, x, y, w, h, lines, size=11, color=TEXT_HI, bold=False,
         center=False, mono=False, line_spacing=Pt(2)):
    tx = slide.shapes.add_textbox(x, y, w, h)
    tf = tx.text_frame; tf.word_wrap = True
    tf.margin_left = tf.margin_right = Emu(0)
    tf.margin_top = tf.margin_bottom = Emu(0)
    tf.vertical_anchor = MSO_ANCHOR.TOP
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        if center: p.alignment = PP_ALIGN.CENTER
        p.space_after = line_spacing
        if isinstance(line, tuple):
            t, *rest = line
            sz   = rest[0] if len(rest) > 0 and rest[0] is not None else size
            col  = rest[1] if len(rest) > 1 and rest[1] is not None else color
            bo   = rest[2] if len(rest) > 2 and rest[2] is not None else bold
            mn   = rest[3] if len(rest) > 3 and rest[3] is not None else mono
        else:
            t, sz, col, bo, mn = line, size, color, bold, mono
        r = p.add_run(); r.text = t
        r.font.size = Pt(sz); r.font.color.rgb = col
        r.font.bold = bo
        if mn: r.font.name = "Courier New"
    return tx


def arrow_down(slide, x, top_y, bottom_y, color=AMBER, weight=Pt(2.2)):
    c = slide.shapes.add_connector(2, x, top_y, x, bottom_y)
    c.line.color.rgb = color
    c.line.width = weight
    from pptx.oxml.ns import qn
    from lxml import etree
    ln = c.line._get_or_add_ln()
    tail = ln.find(qn('a:tailEnd'))
    if tail is None:
        tail = etree.SubElement(ln, qn('a:tailEnd'))
    tail.set('type', 'triangle'); tail.set('w', 'med'); tail.set('h', 'med')


def stage_block(slide, x, y, w, h, label, label_color, title, body_lines,
                body_size=11):
    """A flowchart node: solid color header + content box."""
    # Header pill
    pill = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE,
                                  x, y, w, Inches(0.40))
    pill.fill.solid(); pill.fill.fore_color.rgb = label_color
    pill.line.fill.background()
    tx = slide.shapes.add_textbox(x, y + Inches(0.05), w, Inches(0.30))
    p = tx.text_frame.paragraphs[0]; p.alignment = PP_ALIGN.CENTER
    r = p.add_run(); r.text = label
    r.font.size = Pt(12); r.font.bold = True; r.font.color.rgb = BG

    # Body card
    rect(slide, x, y + Inches(0.42), w, h - Inches(0.42), fill=PANEL2)
    text(slide, x + Inches(0.18), y + Inches(0.50),
         w - Inches(0.36), Inches(0.30),
         lines=[(title, 13, TEXT_HI, True, False)])
    text(slide, x + Inches(0.18), y + Inches(0.85),
         w - Inches(0.36), h - Inches(0.95),
         lines=body_lines, size=body_size, color=TEXT_HI)


def main():
    prs = Presentation()
    prs.slide_width = SLIDE_W
    prs.slide_height = SLIDE_H
    s = prs.slides.add_slide(prs.slide_layouts[6])

    # Page background + accent bar
    rect(s, 0, 0, SLIDE_W, SLIDE_H, fill=BG, line_color=BG)
    bar = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, SLIDE_W, Inches(0.06))
    bar.fill.solid(); bar.fill.fore_color.rgb = AMBER
    bar.line.fill.background()

    # Title
    text(s, Inches(0.5), Inches(0.18), SLIDE_W - Inches(1.0), Inches(0.5),
         lines=[("HoneyPipe v7 — Data Pipeline Flowchart", 24, TEXT_HI, True, False)])
    text(s, Inches(0.5), Inches(0.62), SLIDE_W - Inches(1.0), Inches(0.3),
         lines=[("PCAP → analysis → 3-layer storage → dashboard, with ES-first read fallback",
                 12, TEXT_LO, False, False)])

    # ── Single column flow, centered ──
    col_x = Inches(3.5)
    col_w = Inches(6.3)
    y = Inches(1.10)

    # 1. Input
    stage_block(s, col_x, y, col_w, Inches(0.95),
                "INGEST", CYAN, "PCAP arrives",
                [("PCAP_data/   or   PCAP_uploads/", 11, CYAN, False, True)])
    arrow_down(s, col_x + col_w / 2, y + Inches(0.95), y + Inches(1.15),
               color=TEXT_LO)
    y = y + Inches(1.15)

    # 2. Watchdog
    stage_block(s, col_x, y, col_w, Inches(0.95),
                "DETECT", CYAN, "Watchdog observer",
                ["inotify file event → triggers main.py"])
    arrow_down(s, col_x + col_w / 2, y + Inches(0.95), y + Inches(1.15),
               color=TEXT_LO)
    y = y + Inches(1.15)

    # 3. Pool worker
    stage_block(s, col_x, y, col_w, Inches(1.10),
                "DISPATCH", CYAN, "multiprocessing.Pool (spawn, 14 workers)",
                ["one PCAP per worker · md5 dedup check first",
                 "spawn (not fork) avoids XGBoost OpenMP deadlock"])
    arrow_down(s, col_x + col_w / 2, y + Inches(1.10), y + Inches(1.30),
               color=TEXT_LO)
    y = y + Inches(1.30)

    # 4. STEP 1
    stage_block(s, col_x, y, col_w, Inches(1.35),
                "STEP 1", AMBER, "Capture analysis (parallel)",
                [("• Suricata",  11, AMBER, True, False),
                 "       → alerts.json (IDS signatures)",
                 ("• Zeek",      11, AMBER, True, False),
                 "       → conn / dns / http / ssl / smtp / files",
                 "         + md5 / sha1 / sha256",
                 ("• Scapy raw scan",  11, AMBER, True, False),
                 "       → stage-1 IP & domain extraction"])
    arrow_down(s, col_x + col_w / 2, y + Inches(1.35), y + Inches(1.55),
               color=AMBER)
    y = y + Inches(1.55)

    # 5. STEP 2
    stage_block(s, col_x, y, col_w, Inches(1.20),
                "STEP 2", AMBER, "Intel merge + IP profiling (parallel)",
                [("• IntelExtractor", 11, AMBER, True, False),
                 "       → dedup ips, domains, urls, base64",
                 ("• IPProfiler",     11, AMBER, True, False),
                 "       → 10 behaviour classes · risk 0–100 · GeoIP",
                 "       → cloud_ip_filter tag + scanner-subnet flags"])
    arrow_down(s, col_x + col_w / 2, y + Inches(1.20), y + Inches(1.40),
               color=AMBER)
    y = y + Inches(1.40)

    # 6. STEP 3 — ML classifier
    stage_block(s, col_x, y, col_w, Inches(1.05),
                "STEP 3", GREEN, "Domain ML classification",
                ["XGBoost · 16 lexical features · cached per process",
                 "→ TRUSTED / SUSPICIOUS / MALICIOUS",
                 "  + confidence + risk_score + flags"])
    arrow_down(s, col_x + col_w / 2, y + Inches(1.05), y + Inches(1.25),
               color=GREEN)
    y = y + Inches(1.25)

    # 7. STEP 4 — ReportWriter
    stage_block(s, col_x, y, col_w, Inches(0.95),
                "STEP 4", RED, "Report writer + storage fan-out",
                ["assemble report.json, summary.json, CSV/TXT → fan out 3 ways"])

    # ── Fan-out arrows to 3 storage boxes ──
    fanout_y = y + Inches(0.95)
    storage_y = fanout_y + Inches(0.45)
    storage_h = Inches(1.45)
    sw = Inches(3.9)
    gap = Inches(0.20)
    sx0 = (SLIDE_W - 3 * sw - 2 * gap) / 2

    # Trunk down to the fan-out point
    arrow_down(s, col_x + col_w / 2, fanout_y, fanout_y + Inches(0.30),
               color=RED, weight=Pt(2.5))

    storage = [
        ("DISK", GREEN, "output/live/<DATE>/",
         ["report.json + summary.json",
          "CSV / TXT exports",
          "raw zeek/ suricata/ intel/",
          "canonical source of truth"]),
        ("SQLITE", AMBER, "output/index.sqlite",
         ["jobs · ip_rows · domain_rows",
          "ip_history (TDP persistence)",
          "WAL · 60 s busy_timeout",
          "fast cross-day lookups"]),
        ("ELASTICSEARCH", BLUE, "honeypipe-ops-*",
         ["11 daily indices per day",
          "ips · urls · domains ·",
          "alerts · jobs · zeek-{type}",
          "30-day ILM rotation"]),
    ]
    for i, (lbl, col, sub, lines) in enumerate(storage):
        x = sx0 + i * (sw + gap)
        # connecting arrow from trunk fan-out
        cx = x + sw / 2
        from pptx.oxml.ns import qn
        from lxml import etree
        c = s.shapes.add_connector(2, col_x + col_w / 2,
                                   fanout_y + Inches(0.32),
                                   cx, storage_y - Inches(0.02))
        c.line.color.rgb = RED; c.line.width = Pt(1.6)
        ln = c.line._get_or_add_ln()
        tail = ln.find(qn('a:tailEnd'))
        if tail is None:
            tail = etree.SubElement(ln, qn('a:tailEnd'))
        tail.set('type', 'triangle'); tail.set('w', 'med'); tail.set('h', 'med')

        # header pill
        pill = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE,
                                  x, storage_y, sw, Inches(0.40))
        pill.fill.solid(); pill.fill.fore_color.rgb = col
        pill.line.fill.background()
        tx = s.shapes.add_textbox(x, storage_y + Inches(0.05),
                                  sw, Inches(0.30))
        p = tx.text_frame.paragraphs[0]; p.alignment = PP_ALIGN.CENTER
        r = p.add_run(); r.text = lbl
        r.font.size = Pt(12); r.font.bold = True; r.font.color.rgb = BG

        rect(s, x, storage_y + Inches(0.42), sw, storage_h, fill=PANEL2)
        text(s, x + Inches(0.18), storage_y + Inches(0.50),
             sw - Inches(0.36), Inches(0.30),
             lines=[(sub, 10, TEXT_LO, False, True)])
        text(s, x + Inches(0.18), storage_y + Inches(0.80),
             sw - Inches(0.36), storage_h - Inches(0.35),
             lines=[("• " + l, 10.5, TEXT_HI, False, False) for l in lines])

    # ── Read-path arrow from storage to dashboard ──
    read_y = storage_y + storage_h + Inches(0.55)
    # converge arrows from all 3 storage boxes to the dashboard box
    dash_x = Inches(2.5)
    dash_w = SLIDE_W - Inches(5.0)
    dash_y = read_y
    dash_h = Inches(0.85)
    rect(s, dash_x, dash_y, dash_w, dash_h, fill=PANEL2, line_color=PURPLE,
         line_w=Pt(1.5))
    text(s, dash_x, dash_y + Inches(0.10), dash_w, Inches(0.30),
         lines=[("REST API + DASHBOARD", 12, PURPLE, True, False)],
         center=True)
    text(s, dash_x + Inches(0.2), dash_y + Inches(0.40),
         dash_w - Inches(0.4), Inches(0.40),
         lines=[("/api/day/<DATE>/{aggregate,ips,zeek}  ·  /api/forensic/search  ·  ES first → disk fallback",
                 10, TEXT_HI, False, True)], center=True)

    # 3 arrows up from each storage to the dashboard box
    from pptx.oxml.ns import qn
    from lxml import etree
    for i in range(3):
        x = sx0 + i * (sw + gap) + sw / 2
        c = s.shapes.add_connector(2,
                                   x, storage_y + storage_h + Inches(0.42) + Inches(0.02),
                                   x, dash_y - Inches(0.02))
        c.line.color.rgb = PURPLE; c.line.width = Pt(1.4)
        ln = c.line._get_or_add_ln()
        tail = ln.find(qn('a:tailEnd'))
        if tail is None:
            tail = etree.SubElement(ln, qn('a:tailEnd'))
        tail.set('type', 'triangle'); tail.set('w', 'med'); tail.set('h', 'med')

    # ── Legend at the bottom ──
    legend_y = dash_y + dash_h + Inches(0.18)
    text(s, Inches(0.5), legend_y, SLIDE_W - Inches(1.0), Inches(0.30),
         lines=[("Write path: PCAP → 4 analysis steps → fan-out to disk + SQLite + ES.  "
                 "Read path: dashboard queries ES; on ES failure, transparently falls back to disk.",
                 10, TEXT_LO, False, False)], center=True)

    pptx_path = _PROJECT_ROOT / "HoneyPipe_v7_Pipeline_Flowchart.pptx"
    prs.save(pptx_path)
    print("WROTE", pptx_path)

    # Convert PPTX → PDF via LibreOffice (headless)
    out_dir = pptx_path.parent
    subprocess.run(
        ["soffice", "--headless", "--convert-to", "pdf",
         "--outdir", str(out_dir), str(pptx_path)],
        check=True,
    )
    pdf_path = pptx_path.with_suffix(".pdf")
    print("WROTE", pdf_path)


if __name__ == "__main__":
    main()
