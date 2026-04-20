"""
Finding — the atomic result emitted by every detector.

Acceptance criterion 3.5.7 mandates rationale + literature reference on
every finding. The `from_ref` classmethod is the only sanctioned way for a
detector to build one; it pulls rationale and citation from the central
references module so there is no way to emit an unexplained finding.

Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from backend.app.utils import references

Pipeline = Literal["static", "identity", "dynamic"]
Severity = Literal["info", "warning", "critical"]


class Finding(BaseModel):
    model_config = ConfigDict(frozen=False, extra="forbid")

    pipeline: Pipeline
    signal: str = Field(..., min_length=1)
    severity: Severity
    location: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(..., min_length=1)
    reference: str = Field(..., min_length=1)

    @classmethod
    def from_ref(
        cls,
        *,
        pipeline: Pipeline,
        signal: str,
        severity: Severity,
        evidence: dict[str, Any] | None = None,
        location: str | None = None,
    ) -> "Finding":
        """Build a Finding whose rationale/reference come from references.py.

        Every detector MUST go through this constructor. It enforces the
        explainability contract at the type-system level: you cannot build a
        Finding without a known signal key that has a registered citation.
        """
        ref = references.get(signal)
        return cls(
            pipeline=pipeline,
            signal=signal,
            severity=severity,
            location=location,
            evidence=evidence or {},
            rationale=ref.rationale,
            reference=ref.citation,
        )
