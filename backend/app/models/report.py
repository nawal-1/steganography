"""
Report — the top-level document returned by a scan.

Acceptance criterion 3.5.5 requires the log to carry sha256, magic_type, and
type_match. Those are modelled as required top-level fields so that any
exporter (JSON/CSV/PDF) automatically satisfies the criterion.

Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.app.models.finding import Finding, Severity

_SEVERITY_ORDER: dict[Severity, int] = {"info": 0, "warning": 1, "critical": 2}
_SEVERITY_WEIGHT: dict[Severity, int] = {"info": 1, "warning": 3, "critical": 5}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class Report(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sha256: str
    filename: str = Field(..., min_length=1)
    magic_type: str | None
    type_match: bool
    findings: list[Finding]
    summary: str
    created_at: datetime

    @field_validator("sha256")
    @classmethod
    def _sha256_must_be_lowercase_hex(cls, v: str) -> str:
        if not _SHA256_RE.match(v):
            raise ValueError("sha256 must be 64 lowercase hex characters")
        return v

    def is_flagged(self) -> bool:
        """True if any finding has severity >= warning."""
        return any(f.severity in ("warning", "critical") for f in self.findings)

    def severity_score(self) -> int:
        """Weighted sum: info=1, warning=3, critical=5 (see PLAN §5.2)."""
        return sum(_SEVERITY_WEIGHT[f.severity] for f in self.findings)

    def overall_severity(self) -> Severity:
        """Max severity across findings; 'info' if list is empty."""
        if not self.findings:
            return "info"
        return max(self.findings, key=lambda f: _SEVERITY_ORDER[f.severity]).severity
