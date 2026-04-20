"""PDF exporter — reportlab table view of the Report."""
from __future__ import annotations

import io

from backend.app.models.report import Report

# Column widths in points (72 pt = 1 inch)
_COL_WIDTHS = (58, 104, 56, 92, 220)


def export_pdf(report: Report) -> bytes:
    # Lazy import so test suites that skip PDF work don't pay the reportlab
    # import cost, and so environments without reportlab can still run unit
    # tests for the other modules.
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import (
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title=f"Stego report - {report.filename}")
    styles = getSampleStyleSheet()
    story: list = []

    story.append(Paragraph("Stegomalware Detection Report", styles["Title"]))
    story.append(Spacer(1, 12))
    story.append(Paragraph(f"<b>File:</b> {report.filename}", styles["Normal"]))
    story.append(Paragraph(f"<b>SHA-256:</b> <font face='Courier'>{report.sha256}</font>", styles["Normal"]))
    story.append(Paragraph(f"<b>Magic type:</b> {report.magic_type or '?'}", styles["Normal"]))
    story.append(
        Paragraph(
            f"<b>Type match:</b> {'yes' if report.type_match else 'no'}",
            styles["Normal"],
        )
    )
    story.append(Paragraph(f"<b>Summary:</b> {report.summary}", styles["Normal"]))
    story.append(
        Paragraph(
            f"<b>Generated:</b> {report.created_at.isoformat()}",
            styles["Normal"],
        )
    )
    story.append(Spacer(1, 14))

    rows: list[list] = [["Severity", "Signal", "Pipeline", "Location", "Rationale / Reference"]]
    for f in report.findings:
        rationale = f.rationale + "\n" + f.reference
        rows.append([f.severity, f.signal, f.pipeline, f.location or "-", Paragraph(rationale, styles["BodyText"])])

    table = Table(rows, colWidths=_COL_WIDTHS, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(table)

    doc.build(story)
    return buf.getvalue()
