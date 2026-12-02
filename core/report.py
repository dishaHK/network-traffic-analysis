from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

NAVY = colors.HexColor("#0b3a5a")
SEV_COLOR = {"High": "#c62828", "Medium": "#b26a00", "Low": "#1565c0"}


def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def _table(rows, header=None, widths=None):
    data = ([header] if header else []) + rows
    table = Table(data, colWidths=widths, hAlign="LEFT")
    style = [
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1 if header else 0), (-1, -1), [colors.white, colors.HexColor("#f2f6fa")]),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c9d4e0")),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                  ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold")]
    table.setStyle(TableStyle(style))
    return table


def build_pdf(title, s):
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=16 * mm, title=title)
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=styles["Title"], textColor=NAVY, alignment=0)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], textColor=NAVY, spaceBefore=12)
    body = styles["BodyText"]
    cell = ParagraphStyle("cell", parent=body, fontSize=8.5, leading=11)

    total = s.get("total_packets", 0)
    avg = round(s.get("total_bytes", 0) / total) if total else 0
    story = [
        Paragraph(escape(title), h1),
        Paragraph(datetime.now().strftime("Generated %d %b %Y, %H:%M"), body),
        Spacer(1, 8),
        Paragraph("Overview", h2),
        _table([["Total packets", f"{total:,}"],
                ["Total data", fmt_bytes(s.get("total_bytes", 0))],
                ["Duration", f"{s.get('duration', 0)} seconds"],
                ["Average packet size", f"{avg} bytes"]], widths=[55 * mm, 60 * mm]),
        Paragraph("Security alerts", h2),
    ]

    alerts = s.get("alerts", [])
    if alerts:
        rows = []
        for a in alerts[:30]:
            sev = a.get("severity", "Medium")
            rows.append([
                Paragraph(escape(str(a.get("time", ""))), cell),
                Paragraph(f'<font color="{SEV_COLOR.get(sev, "#000000")}"><b>{escape(sev)}</b></font>', cell),
                Paragraph(escape(str(a.get("type", ""))), cell),
                Paragraph(escape(str(a.get("message", ""))), cell),
                Paragraph(escape(str(a.get("mitre") or "-")), cell),
            ])
        story.append(_table(rows, header=["Time", "Severity", "Type", "Details", "MITRE"],
                            widths=[17 * mm, 18 * mm, 24 * mm, 93 * mm, 22 * mm]))
    else:
        story.append(Paragraph("No suspicious activity was detected.", body))

    sections = [("Protocols", "protocols", "Protocol"), ("Top destination ports", "ports", "Port"),
                ("Top sources", "talkers", "IP address"), ("Top destinations", "destinations", "IP address")]
    for heading, key, label in sections:
        data = s.get(key)
        if data:
            story.append(Paragraph(heading, h2))
            story.append(_table([[k, f"{v:,}"] for k, v in data.items()],
                                header=[label, "Packets"], widths=[80 * mm, 35 * mm]))

    doc.build(story)
    return buf.getvalue()