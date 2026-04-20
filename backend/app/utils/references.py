"""
Central literature references for every detector signal.

Acceptance criterion 3.5.7 and proposal section 5.2 require every Finding
to carry a one-sentence rationale AND a literature citation. Routing all
detectors through this module means:

    1. It is impossible to emit a Finding with an empty/hand-typed citation.
    2. The literature review (3.5.1) can be auto-generated from this dict.
    3. Switching a citation in one place updates every downstream export.

Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Reference:
    rationale: str
    citation: str
    url: str | None = None


# Keyed by `Finding.signal`. Every signal emitted by the pipelines MUST have
# an entry here. Tests in backend/tests/unit/test_references.py enforce this.
REFERENCES: dict[str, Reference] = {
    # -------- Identity & Type pipeline -------- #
    "sha256": Reference(
        rationale=(
            "SHA-256 uniquely identifies the exact byte sequence of a file and "
            "is the standard primary key for reputation lookups."
        ),
        citation="NIST FIPS 180-4, 2015",
        url="https://doi.org/10.6028/NIST.FIPS.180-4",
    ),
    "magic_type": Reference(
        rationale=(
            "Magic-byte inspection reveals the true file format independent of "
            "the declared extension and is a foundational triage step."
        ),
        citation="libmagic / file(1) manual, Darwin 2008",
    ),
    "extension_magic_mismatch": Reference(
        rationale=(
            "A mismatch between the file extension and the bytes on disk is a "
            "classic indicator of disguised or repackaged content."
        ),
        citation="Garfinkel, 2006 - Forensic feature extraction",
    ),
    # -------- Static pipeline -------- #
    "entropy_anomaly": Reference(
        rationale=(
            "Localised high entropy often indicates encrypted or compressed "
            "hidden payloads embedded in an otherwise redundant image region."
        ),
        citation="Westfeld & Pfitzmann, 2000 - Attacks on Steganographic Systems",
    ),
    "suspicious_string": Reference(
        rationale=(
            "Long printable ASCII runs - especially URL-like, base64-like, or "
            "script-like - rarely occur by chance in compressed image data."
        ),
        citation="Ker, 2005 - Steganalysis of LSB matching",
    ),
    "embedded_object": Reference(
        rationale=(
            "Binwalk signature scanning detects foreign file headers concatenated "
            "onto or embedded within a carrier file, a frequent stego technique."
        ),
        citation="Heffner, 2010 - Binwalk firmware analysis tool",
        url="https://github.com/ReFirmLabs/binwalk",
    ),
    "exif_inconsistency": Reference(
        rationale=(
            "Missing, contradictory or abnormally large EXIF tags can expose "
            "metadata-based data hiding or repackaging of an image."
        ),
        citation="Fridrich, Goljan & Du, 2001 - Reliable detection of LSB steganography",
    ),
    "unusual_chunk": Reference(
        rationale=(
            "Ancillary PNG chunks with non-standard type codes are a known "
            "vector for hiding arbitrary data inside an otherwise valid PNG."
        ),
        citation="ISO/IEC 15948:2004 - PNG specification, 11.3 (Additional chunks)",
    ),
    "chi_square_lsb": Reference(
        rationale=(
            "Chi-square analysis of pixel-value pair frequencies detects LSB "
            "steganography by testing whether adjacent values (2k, 2k+1) have "
            "been equalised by bit-flipping, a statistical signature invisible "
            "to byte-level or structural analysis."
        ),
        citation="Westfeld & Pfitzmann, 2000 - Attacks on Steganographic Systems",
    ),
    # -------- Dynamic pipeline -------- #
    "vt_reputation": Reference(
        rationale=(
            "A non-zero count of VirusTotal engines flagging a hash is strong "
            "external evidence that the file has been previously seen as malicious."
        ),
        citation="VirusTotal API v3 documentation, Google 2024",
        url="https://docs.virustotal.com/reference/overview",
    ),
    "vt_unknown": Reference(
        rationale=(
            "The absence of a VirusTotal record is neutral information, not a "
            "positive verdict; it is recorded for transparency and auditability."
        ),
        citation="VirusTotal API v3 documentation, Google 2024",
        url="https://docs.virustotal.com/reference/overview",
    ),
    "vt_cached": Reference(
        rationale=(
            "Local cache hits are surfaced so that the user can distinguish "
            "fresh external lookups from replayed prior results."
        ),
        citation="VirusTotal API v3 documentation, Google 2024",
    ),
}


def get(signal_key: str) -> Reference:
    """Look up a reference by signal key. Raises KeyError if missing."""
    return REFERENCES[signal_key]
