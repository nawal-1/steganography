"""JSON exporter — the source-of-truth serialisation."""
from __future__ import annotations

import json

from backend.app.models.report import Report


def export_json(report: Report, *, indent: int = 2) -> bytes:
    return json.dumps(report.model_dump(mode="json"), indent=indent).encode("utf-8")
