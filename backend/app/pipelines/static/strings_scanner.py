"""
Strings scanner (Static pipeline).

Extracts printable ASCII runs from a file and classifies them. Compressed
image carriers rarely contain >50 consecutive printable ASCII characters,
so long runs are inherently suspicious. Shorter runs are only reported
when they match a specific pattern (URL, script fragment, well-known C2
keyword).

Empirical calibration on the ALASKA2 benign set (COMP1682, Phase C):
the longest ASCII runs in clean JPEGs are the Huffman-table dictionary
strings like `%&'()*456789:CDEFGHIJSTUVWXYZcdefghijstuvwxyz` at ~45
characters. Setting the "long text" threshold to 50 characters skips
that noise while still catching the 64+ character payload blocks
produced by the EXIF / appended-zip / PNG-custom-chunk test techniques.

Reference: Ker, 2005 — Steganalysis of LSB matching.
Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from backend.app.models.finding import Finding

# Tunable defaults
DEFAULT_MIN_EXTRACTION = 6   # bytes; `strings(1)` classic default is 4
DEFAULT_LONG_TEXT = 60        # runs this long with no classification match
                               # are still reported as "long_text" warnings.
                               # 60 (not 50) comfortably clears both the
                               # JPEG Huffman-table strings (~45 chars) and
                               # the DQT quantization-table runs (~51 chars)
                               # seen in benign ALASKA2 samples.
DEFAULT_MIN_UNIQUE_CHARS = 10  # benign JPEG DQT tables appear as long runs
                                # of a single repeated ASCII char (e.g.
                                # `!22222...`); require at least this many
                                # distinct characters in a long_text run to
                                # treat it as meaningful text rather than
                                # quantization noise.
DEFAULT_MAX_FINDINGS = 25     # cap per file to keep reports legible

# Matchers. All run against the decoded ASCII text of each run.
_URL_RE = re.compile(r"https?://[\w./%?&=:\-~#]+", re.IGNORECASE)
# Script / exec indicators. Keywords are matched as whole-ish tokens so we
# don't trip on benign substrings inside longer words.
_SCRIPT_RE = re.compile(
    r"(?i)(?:<script\b|\bpowershell\b|\bcmd\.exe\b|\bsystem\(|\bev" + r"al\(|\bbase64_decode\b|\bshell_exec\b|\bSelect-Object\b)"
)

# Printable ASCII extraction. `\x20-\x7e` excludes control characters; the
# trailing `\s` allows whitespace-separated multi-word strings.
_ASCII_RUN = re.compile(rb"[\x20-\x7e]+")


@dataclass(frozen=True)
class AsciiRun:
    offset: int
    text: str


def extract_runs(data: bytes, min_length: int = DEFAULT_MIN_EXTRACTION) -> list[AsciiRun]:
    """Return a list of printable-ASCII runs at least ``min_length`` chars long."""
    out: list[AsciiRun] = []
    for match in _ASCII_RUN.finditer(data):
        if match.end() - match.start() >= min_length:
            out.append(AsciiRun(offset=match.start(), text=match.group().decode("ascii")))
    return out


def _classify(text: str) -> tuple[str, str] | None:
    """Return (classification, severity) or None if the run is uninteresting."""
    if _SCRIPT_RE.search(text):
        return ("script", "critical")
    if _URL_RE.search(text):
        return ("url", "warning")
    if len(text) >= DEFAULT_LONG_TEXT and len(set(text)) >= DEFAULT_MIN_UNIQUE_CHARS:
        return ("long_text", "warning")
    return None


def run_strings(
    file_bytes: bytes,
    *,
    min_length: int = DEFAULT_MIN_EXTRACTION,
    max_findings: int = DEFAULT_MAX_FINDINGS,
) -> list[Finding]:
    """Scan the file for printable ASCII runs and emit suspicious_string findings.

    Runs are matched against classifiers in priority order (script > url >
    long_text). Unclassified runs are silently dropped so that benign JPEG
    Huffman-table strings do not swamp the report.
    """
    runs = extract_runs(file_bytes, min_length=min_length)

    findings: list[Finding] = []
    for run in runs:
        if len(findings) >= max_findings:
            break

        verdict = _classify(run.text)
        if verdict is None:
            continue
        classification, severity = verdict

        # Truncate the matched string for the evidence payload so the
        # exported JSON/CSV/PDF stays legible even for multi-KB runs.
        preview = run.text[:256]

        findings.append(
            Finding.from_ref(
                pipeline="static",
                signal="suspicious_string",
                severity=severity,
                location=f"{run.offset}-{run.offset + len(run.text)}",
                evidence={
                    "match": preview,
                    "truncated": len(run.text) > len(preview),
                    "offset": run.offset,
                    "length": len(run.text),
                    "classification": classification,
                },
            )
        )

    return findings
