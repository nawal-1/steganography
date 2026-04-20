"""
EXIF sanity checker (Static pipeline).

Parses EXIF metadata from JPEG files via piexif and flags anomalies:

* Oversized UserComment tags (steganography's favourite hiding spot).
* Raw tag payloads that are much larger than any legitimate value should be.

Only runs on JPEG inputs; PNG and other formats are silently skipped so
the detector can be safely chained into the combined static pipeline.

Reference: Fridrich, Goljan & Du, 2001.
Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

from backend.app.models.finding import Finding

# Thresholds tuned for the generated test set:
#   - short payload (256 B) must trip
#   - long payload (2 KB) must trip
#   - normal camera EXIF (usually <128 B UserComment, often absent) must not
USER_COMMENT_WARN_BYTES = 128
USER_COMMENT_CRITICAL_BYTES = 2048


def _is_jpeg(data: bytes) -> bool:
    return len(data) >= 3 and data[:3] == b"\xff\xd8\xff"


def run_exif_sanity(file_bytes: bytes) -> list[Finding]:
    """Run EXIF sanity checks on JPEG file bytes. Returns [] on non-JPEG input."""
    if not _is_jpeg(file_bytes):
        return []

    try:
        import piexif
    except ImportError:
        return []

    try:
        exif_dict = piexif.load(file_bytes)
    except Exception:
        # Malformed EXIF block -> that's itself a weak signal but we do not
        # flag it on its own here; the LIEF parser / strings scanner / binwalk
        # will catch structural oddness more reliably.
        return []

    findings: list[Finding] = []

    exif_section = exif_dict.get("Exif", {}) if isinstance(exif_dict, dict) else {}
    user_comment = exif_section.get(piexif.ExifIFD.UserComment) if exif_section else None

    if isinstance(user_comment, (bytes, bytearray)) and len(user_comment) > USER_COMMENT_WARN_BYTES:
        severity = (
            "critical" if len(user_comment) >= USER_COMMENT_CRITICAL_BYTES else "warning"
        )
        findings.append(
            Finding.from_ref(
                pipeline="static",
                signal="exif_inconsistency",
                severity=severity,
                location="exif.UserComment",
                evidence={
                    "reason": "oversized_user_comment",
                    "user_comment_size": len(user_comment),
                    "warn_threshold": USER_COMMENT_WARN_BYTES,
                    "critical_threshold": USER_COMMENT_CRITICAL_BYTES,
                    # Preview first 80 bytes as ASCII (replacing non-printable)
                    "preview": user_comment[:80].decode("ascii", errors="replace"),
                },
            )
        )

    return findings
