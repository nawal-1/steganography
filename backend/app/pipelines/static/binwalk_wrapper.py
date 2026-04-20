"""
Binwalk wrapper (Static pipeline).

Shells out to the system `binwalk` binary to look for embedded file
signatures (appended archives, concatenated payloads, etc.) and emits
one `embedded_object` Finding per signature past the primary file type.

Designed for Binwalk 3.x text output but also parses 2.x output
identically since both emit a fixed `DECIMAL  HEXADECIMAL  DESCRIPTION`
table between `---` separators.

Reference: Heffner, 2010 — Binwalk firmware analysis tool.
Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass

from backend.app.models.finding import Finding

BINWALK_BINARY = "binwalk"
BINWALK_TIMEOUT_SECONDS = 30

# Signatures whose descriptions almost always indicate an embedded
# executable/payload rather than a benign container confusion. These
# bump severity from warning -> critical.
_EXECUTABLE_PATTERNS = (
    "ELF",
    "PE32",
    "PE executable",
    "Mach-O",
    "DEX",
    "Java class",
    "DOS executable",
    "MS-DOS",
    "shell script",
    "bash script",
)

# Matches a signature line: leading spaces, decimal offset, hex offset, description.
_SIG_LINE = re.compile(
    r"^\s*(\d+)\s+(0x[0-9a-fA-F]+)\s+(.+?)\s*$",
    re.MULTILINE,
)
# The header line is always "DECIMAL ... HEXADECIMAL ... DESCRIPTION".
_HEADER_LINE_MARKER = "DECIMAL"


@dataclass(frozen=True)
class BinwalkSignature:
    offset: int
    hex_offset: str
    description: str


def parse_binwalk_output(output: str) -> list[BinwalkSignature]:
    """Parse binwalk stdout into a list of BinwalkSignature records."""
    if not output.strip():
        return []

    results: list[BinwalkSignature] = []
    for match in _SIG_LINE.finditer(output):
        decimal = int(match.group(1))
        hex_off = match.group(2)
        desc = match.group(3).strip()
        # Skip the "DECIMAL ... HEXADECIMAL ... DESCRIPTION" header.
        if desc.upper().startswith("HEXADECIMAL"):
            continue
        results.append(BinwalkSignature(offset=decimal, hex_offset=hex_off, description=desc))
    return results


def _invoke_binwalk(path: str) -> str:
    """Run `binwalk <path>` and return combined stdout.

    Split out so unit tests can patch it without touching real subprocess.
    """
    proc = subprocess.run(
        [BINWALK_BINARY, path],
        capture_output=True,
        text=True,
        timeout=BINWALK_TIMEOUT_SECONDS,
    )
    return proc.stdout or ""


def _severity_for(description: str) -> str:
    if any(pat.lower() in description.lower() for pat in _EXECUTABLE_PATTERNS):
        return "critical"
    return "warning"


def run_binwalk(file_bytes: bytes) -> list[Finding]:
    """Write ``file_bytes`` to a temp file, invoke binwalk, parse, emit findings.

    Swallows timeouts and missing-binary errors: the detector degrades to
    "no findings" rather than raising, so an environment without binwalk
    does not break the combined pipeline. The other static detectors can
    still do their work.
    """
    tmp_path: str | None = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="stegcheck_", suffix=".bin")
        try:
            os.write(fd, file_bytes)
        finally:
            os.close(fd)

        try:
            output = _invoke_binwalk(tmp_path)
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return []

        signatures = parse_binwalk_output(output)
        if len(signatures) <= 1:
            return []  # primary signature only; nothing embedded

        findings: list[Finding] = []
        for sig in signatures[1:]:  # skip the primary carrier signature
            findings.append(
                Finding.from_ref(
                    pipeline="static",
                    signal="embedded_object",
                    severity=_severity_for(sig.description),
                    location=f"{sig.offset}-",
                    evidence={
                        "offset": sig.offset,
                        "hex_offset": sig.hex_offset,
                        "description": sig.description,
                    },
                )
            )
        return findings
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
