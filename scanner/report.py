"""PDF report generation."""
from xml.sax.saxutils import escape
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib.colors import HexColor, white
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

def write_pdf(path, scan, cleaned_stats=None, input_file="Uploaded dataset"):
    styles = getSampleStyleSheet()
    title = ParagraphStyle("ScannerTitle", parent=styles["Title"], fontSize=20, leading=24)
    heading = ParagraphStyle("ScannerHeading", parent=styles["Heading2"], fontSize=13, textColor=HexColor("#1E40AF"))
    body = ParagraphStyle("ScannerBody", parent=styles["BodyText"], fontSize=9, leading=12)
    doc = SimpleDocTemplate(path, pagesize=A4, topMargin=16*mm, bottomMargin=15*mm,
                            leftMargin=15*mm, rightMargin=15*mm)
    story = [Paragraph("Website AI Dataset Security Scanner Report", title), Spacer(1, 4*mm)]
    story.append(Paragraph(
        f"<b>Input:</b> {escape(str(input_file))} &nbsp; <b>Verdict:</b> {escape(scan['verdict'])}"
        f" &nbsp; <b>Average score:</b> {scan['avg_quality']}/100", body))
    story += [Spacer(1, 4*mm), Paragraph("1. Scan summary", heading)]
    counts = scan["counts"]
    data = [["Metric", "Count"], ["Total samples", str(counts["total"])],
            ["Clean samples", str(counts["clean"])], ["Errors", str(counts["errors"])],
            ["PII findings", str(counts["pii"])], ["Poisoning findings", str(counts["poison"])],
            ["Quality findings", str(counts["quality"])], ["Critical findings", str(counts["critical"])],
            ["High findings", str(counts["high"])], ["Label-flip groups", str(scan.get("label_flip_groups", 0))]]
    if cleaned_stats:
        data += [["Cleaned records kept", str(cleaned_stats["kept"])],
                 ["Records removed", str(cleaned_stats["removed"])],
                 ["Records with PII redacted", str(cleaned_stats["fixed_pii"])]]
    table = Table(data, colWidths=[90*mm, 30*mm])
    table.setStyle(TableStyle([("BACKGROUND", (0,0), (-1,0), HexColor("#1E40AF")),
                               ("TEXTCOLOR", (0,0), (-1,0), white),
                               ("GRID", (0,0), (-1,-1), .4, colors.grey),
                               ("PADDING", (0,0), (-1,-1), 5)]))
    story += [table, Spacer(1, 5*mm), Paragraph("2. Approval guidance", heading)]
    story.append(Paragraph(
        "BLOCKED: do not use for fine-tuning. NEEDS_REVIEW: investigate and fix high-risk findings. "
        "APPROVED: eligible for human review; this automated result is not a safety guarantee.", body))
    story += [Spacer(1, 4*mm), Paragraph("3. Flagged records (first 50)", heading)]
    flagged = [["Record ID", "Score", "Severity", "Findings"]]
    for row in scan["results"]:
        if row["issues"]:
            sev = max((i["severity"] for i in row["issues"]),
                      key=lambda x: {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}.get(x, 0))
            desc = "; ".join(i["description"] for i in row["issues"][:3])
            flagged.append([str(row["id"]), str(row["quality_score"]), sev, Paragraph(escape(desc), body)])
            if len(flagged) >= 51: break
    if len(flagged) == 1:
        flagged.append(["-", "-", "-", "No issues found"])
    table2 = Table(flagged, colWidths=[20*mm, 18*mm, 25*mm, 90*mm], repeatRows=1)
    table2.setStyle(TableStyle([("BACKGROUND", (0,0), (-1,0), HexColor("#0F172A")),
                                ("TEXTCOLOR", (0,0), (-1,0), white),
                                ("GRID", (0,0), (-1,-1), .4, colors.grey),
                                ("VALIGN", (0,0), (-1,-1), "TOP"),
                                ("PADDING", (0,0), (-1,-1), 4)]))
    story.append(table2)
    doc.build(story)
    return path
