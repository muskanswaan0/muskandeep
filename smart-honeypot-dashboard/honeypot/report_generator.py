"""
report_generator.py
Produces downloadable CSV and PDF threat-intelligence reports from the
captured honeypot data, suitable for academic submission or SOC handoff.
"""

import csv
import io
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

from honeypot.database import get_all_attacks, get_stats


def generate_csv() -> io.BytesIO:
    attacks = get_all_attacks()
    buf = io.StringIO()
    fieldnames = ["id", "timestamp", "src_ip", "src_port", "dst_port", "service",
                  "username", "password", "payload", "user_agent", "country",
                  "city", "lat", "lon", "isp", "threat_score", "threat_level", "is_demo"]
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in attacks:
        writer.writerow(row)

    byte_buf = io.BytesIO(buf.getvalue().encode("utf-8"))
    byte_buf.seek(0)
    return byte_buf


def generate_pdf() -> io.BytesIO:
    stats = get_stats()
    attacks = get_all_attacks()
    buf = io.BytesIO()

    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=1.5 * cm, bottomMargin=1.5 * cm)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("TitleBig", parent=styles["Title"], fontSize=20, spaceAfter=6)
    subtitle_style = ParagraphStyle("Subtitle", parent=styles["Normal"], fontSize=10,
                                     textColor=colors.HexColor("#555555"), spaceAfter=20)
    heading_style = ParagraphStyle("H2", parent=styles["Heading2"], spaceBefore=16, spaceAfter=8,
                                    textColor=colors.HexColor("#1a1a2e"))
    body_style = styles["Normal"]

    elements = []
    elements.append(Paragraph("Smart Honeypot &amp; Threat Intelligence Report", title_style))
    elements.append(Paragraph(
        f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}", subtitle_style))

    # --- Summary section ---
    elements.append(Paragraph("Executive Summary", heading_style))
    summary_data = [
        ["Total Attack Attempts", str(stats["total_attacks"])],
        ["Unique Source IPs", str(stats["unique_ips"])],
        ["Services Targeted", str(len(stats["by_service"]))],
    ]
    t = Table(summary_data, colWidths=[8 * cm, 6 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef1f8")),
        ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#1a1a2e")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cccccc")),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
    ]))
    elements.append(t)

    # --- By service ---
    elements.append(Paragraph("Attacks by Targeted Service", heading_style))
    svc_rows = [["Service", "Attempts"]] + [[r["service"].upper(), str(r["c"])] for r in stats["by_service"]]
    t2 = Table(svc_rows, colWidths=[8 * cm, 6 * cm])
    t2.setStyle(_table_style_with_header())
    elements.append(t2)

    # --- Top attacking IPs ---
    elements.append(Paragraph("Top Attacking IP Addresses", heading_style))
    ip_rows = [["Source IP", "Attempts", "Max Threat Score", "Country"]]
    for r in stats["top_ips"]:
        ip_rows.append([r["src_ip"], str(r["c"]), str(r["max_score"]), r.get("country") or "Unknown"])
    t3 = Table(ip_rows, colWidths=[4.5 * cm, 3 * cm, 3.5 * cm, 3 * cm])
    t3.setStyle(_table_style_with_header())
    elements.append(t3)

    # --- Top credentials tried ---
    elements.append(Paragraph("Most Common Credentials Attempted", heading_style))
    cred_rows = [["Username", "Password", "Attempts"]]
    for r in stats["top_credentials"]:
        cred_rows.append([r["username"] or "-", r["password"] or "-", str(r["c"])])
    t4 = Table(cred_rows, colWidths=[4.5 * cm, 4.5 * cm, 5 * cm])
    t4.setStyle(_table_style_with_header())
    elements.append(t4)

    # --- Threat level distribution ---
    elements.append(Paragraph("Threat Level Distribution", heading_style))
    lvl_rows = [["Threat Level", "Count"]] + [[r["threat_level"].upper(), str(r["c"])] for r in stats["threat_levels"]]
    t5 = Table(lvl_rows, colWidths=[8 * cm, 6 * cm])
    t5.setStyle(_table_style_with_header())
    elements.append(t5)

    # --- Countries ---
    if stats["by_country"]:
        elements.append(Paragraph("Top Source Countries", heading_style))
        c_rows = [["Country", "Attempts"]] + [[r["country"], str(r["c"])] for r in stats["by_country"]]
        t6 = Table(c_rows, colWidths=[8 * cm, 6 * cm])
        t6.setStyle(_table_style_with_header())
        elements.append(t6)

    # --- Raw log appendix (capped) ---
    elements.append(PageBreak())
    elements.append(Paragraph("Appendix: Recent Attack Log (most recent 40)", heading_style))
    log_rows = [["Timestamp", "Src IP", "Service", "User", "Pass", "Score"]]
    for r in attacks[:40]:
        log_rows.append([
            (r["timestamp"] or "")[:19],
            r["src_ip"],
            r["service"],
            r.get("username") or "-",
            r.get("password") or "-",
            str(r.get("threat_score", 0)),
        ])
    t7 = Table(log_rows, colWidths=[3.6 * cm, 3 * cm, 2 * cm, 2.5 * cm, 2.5 * cm, 1.6 * cm], repeatRows=1)
    t7.setStyle(_table_style_with_header(font_size=7))
    elements.append(t7)

    elements.append(Spacer(1, 20))
    elements.append(Paragraph(
        "Report generated automatically by the Smart Honeypot & Live Threat Intelligence Dashboard.",
        ParagraphStyle("footer", parent=body_style, fontSize=8, textColor=colors.grey)))

    doc.build(elements)
    buf.seek(0)
    return buf


def _table_style_with_header(font_size=9):
    return TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a1a2e")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), font_size),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f6fa")]),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ])
