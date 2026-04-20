"""
Static pipeline orchestrator.

Runs the five sub-detectors in a fixed order and returns a single
flattened list of Findings so the combined pipeline (and the scan
routes) can treat the static pipeline as one unit.

Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

from backend.app.models.finding import Finding
from backend.app.pipelines.static.binwalk_wrapper import run_binwalk
from backend.app.pipelines.static.chi_square_lsb import run_chi_square_lsb
from backend.app.pipelines.static.entropy import run_entropy
from backend.app.pipelines.static.exif_sanity import run_exif_sanity
from backend.app.pipelines.static.lief_parser import run_lief_parser
from backend.app.pipelines.static.strings_scanner import run_strings


def run_static(file_bytes: bytes) -> list[Finding]:
    """Run every static sub-detector and concatenate findings in a stable order."""
    findings: list[Finding] = []
    findings.extend(run_lief_parser(file_bytes))
    findings.extend(run_exif_sanity(file_bytes))
    findings.extend(run_entropy(file_bytes))
    findings.extend(run_strings(file_bytes))
    findings.extend(run_binwalk(file_bytes))
    findings.extend(run_chi_square_lsb(file_bytes))
    return findings
