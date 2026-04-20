"""
Identity & Type pipeline.

Computes SHA-256, detects true file type via libmagic, and flags
extension-vs-magic mismatches. Returns both the structured identity summary
(used by `Report`'s top-level fields per acceptance criterion 3.5.5) and a
list of `Finding` objects (merged into the Combined report).

Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import PurePosixPath

import magic

from backend.app.models.finding import Finding

# Map of canonical magic-detected MIME type -> set of acceptable extensions.
# Keeping the mapping explicit rather than reverse-parsing extensions means
# a test failure points straight at a missing rule instead of a silent miss.
_ALLOWED_EXTENSIONS: dict[str, set[str]] = {
    "image/jpeg": {"jpg", "jpeg", "jpe", "jfif"},
    "image/png": {"png"},
}


@dataclass
class IdentityResult:
    sha256: str
    magic_type: str
    type_match: bool
    findings: list[Finding] = field(default_factory=list)


def _extension_of(filename: str) -> str:
    """Lowercase extension without the dot, or '' if none."""
    suffix = PurePosixPath(filename).suffix.lstrip(".").lower()
    return suffix


def run_identity(file_bytes: bytes, filename: str) -> IdentityResult:
    """Run the identity pipeline on an in-memory file.

    Parameters
    ----------
    file_bytes: the raw bytes of the upload.
    filename:   the *declared* filename (used only for its extension).

    Returns a fully-populated `IdentityResult`. Never raises on normal inputs.
    """
    sha256 = hashlib.sha256(file_bytes).hexdigest()
    magic_type = magic.Magic(mime=True).from_buffer(file_bytes)

    ext = _extension_of(filename)
    allowed = _ALLOWED_EXTENSIONS.get(magic_type, set())
    type_match = bool(ext) and ext in allowed

    findings: list[Finding] = [
        Finding.from_ref(
            pipeline="identity",
            signal="sha256",
            severity="info",
            evidence={"hash": sha256},
        ),
        Finding.from_ref(
            pipeline="identity",
            signal="magic_type",
            severity="info",
            evidence={"detected_type": magic_type},
        ),
    ]

    if not type_match:
        findings.append(
            Finding.from_ref(
                pipeline="identity",
                signal="extension_magic_mismatch",
                severity="warning",
                evidence={
                    "declared_extension": ext,
                    "detected_type": magic_type,
                    "allowed_extensions": sorted(allowed),
                },
            )
        )

    return IdentityResult(
        sha256=sha256,
        magic_type=magic_type,
        type_match=type_match,
        findings=findings,
    )
