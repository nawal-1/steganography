"""
Combined pipeline orchestrator.

Runs Identity + Static + (optionally) Dynamic and builds a single
`Report`. Dynamic is only invoked when a `VirusTotalClient` is passed
in and enabled; otherwise the report contains identity + static only.

Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

from datetime import datetime, timezone

from backend.app.models.finding import Finding
from backend.app.models.report import Report
from backend.app.pipelines.identity.identity import run_identity
from backend.app.pipelines.static.runner import run_static
from backend.app.pipelines.dynamic.virustotal import VirusTotalClient


async def run_combined(
    file_bytes: bytes,
    filename: str,
    *,
    vt_client: VirusTotalClient | None = None,
) -> Report:
    """Run every enabled pipeline and return a merged Report."""
    ident = run_identity(file_bytes, filename)

    findings: list[Finding] = []
    findings.extend(ident.findings)
    findings.extend(run_static(file_bytes))

    if vt_client is not None and vt_client.enabled:
        findings.extend(await vt_client.lookup_hash(ident.sha256))

    return _build_report(filename, findings, ident.sha256, ident.magic_type, ident.type_match)


def _build_report(
    filename: str,
    findings: list[Finding],
    sha256: str,
    magic_type: str,
    type_match: bool,
) -> Report:
    n_info = sum(1 for f in findings if f.severity == "info")
    n_warn = sum(1 for f in findings if f.severity == "warning")
    n_crit = sum(1 for f in findings if f.severity == "critical")
    summary = f"{len(findings)} findings ({n_crit} critical, {n_warn} warning, {n_info} info)"
    return Report(
        sha256=sha256,
        filename=filename,
        magic_type=magic_type,
        type_match=type_match,
        findings=findings,
        summary=summary,
        created_at=datetime.now(timezone.utc),
    )
