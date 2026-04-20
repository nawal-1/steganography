"""CSV exporter — flat one-finding-per-row view over the Report."""
from __future__ import annotations

import csv
import io
import json

from backend.app.models.report import Report

CSV_FIELDS = (
    "sha256",
    "filename",
    "magic_type",
    "type_match",
    "pipeline",
    "signal",
    "severity",
    "location",
    "rationale",
    "reference",
    "evidence_json",
)


def export_csv(report: Report) -> bytes:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    writer.writeheader()
    for f in report.findings:
        writer.writerow(
            {
                "sha256": report.sha256,
                "filename": report.filename,
                "magic_type": report.magic_type or "",
                "type_match": "true" if report.type_match else "false",
                "pipeline": f.pipeline,
                "signal": f.signal,
                "severity": f.severity,
                "location": f.location or "",
                "rationale": f.rationale,
                "reference": f.reference,
                "evidence_json": json.dumps(f.evidence),
            }
        )
    return buf.getvalue().encode("utf-8")
