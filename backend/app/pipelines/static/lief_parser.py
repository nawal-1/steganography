"""
PNG/JPEG structural parser (Static pipeline).

The proposal calls this the "LIEF parser" but LIEF upstream has only
partial PNG/JPEG support, so this module walks the formats directly:

* PNG: iterate chunks, flag any whose type is not in the standard set.
* JPEG: iterate APPn segments, flag trailing bytes after EOI.

Each non-standard chunk or trailing blob becomes an `unusual_chunk`
Finding. The combined pipeline treats these as reliable signals for the
`png_custom_chunk` technique.

Reference: ISO/IEC 15948:2004 PNG specification, §11.3.
Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Iterator

from backend.app.models.finding import Finding

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_SOI = b"\xff\xd8"
JPEG_EOI = b"\xff\xd9"

# Standard PNG chunk types defined by the 2004 spec (critical + ancillary).
# Anything outside this set is "unusual" and worth flagging.
_STANDARD_PNG_CHUNKS = {
    # Critical chunks
    "IHDR", "PLTE", "IDAT", "IEND",
    # Ancillary chunks (standard)
    "tRNS", "cHRM", "gAMA", "iCCP", "sBIT", "sRGB",
    "tEXt", "zTXt", "iTXt", "bKGD", "hIST", "pHYs",
    "sPLT", "tIME",
    # Later additions that some decoders emit legitimately
    "eXIf", "acTL", "fcTL", "fdAT",  # APNG
    "cICP", "mDCv", "cLLi",
}


@dataclass(frozen=True)
class PngChunk:
    offset: int
    chunk_type: str
    length: int
    data: bytes


def iter_png_chunks(data: bytes) -> Iterator[PngChunk]:
    """Yield PNG chunks or return an empty iterator for non-PNG inputs."""
    if not data.startswith(PNG_SIGNATURE):
        return
    i = len(PNG_SIGNATURE)
    n = len(data)
    while i + 8 <= n:
        try:
            length = struct.unpack(">I", data[i : i + 4])[0]
        except struct.error:
            return
        chunk_type_bytes = data[i + 4 : i + 8]
        try:
            chunk_type = chunk_type_bytes.decode("ascii")
        except UnicodeDecodeError:
            return
        payload_start = i + 8
        payload_end = payload_start + length
        if payload_end + 4 > n:
            return  # truncated
        payload = data[payload_start:payload_end]
        yield PngChunk(offset=i, chunk_type=chunk_type, length=length, data=payload)
        i = payload_end + 4  # advance past CRC
        if chunk_type == "IEND":
            return


def _scan_png(data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    for chunk in iter_png_chunks(data):
        if chunk.chunk_type not in _STANDARD_PNG_CHUNKS:
            findings.append(
                Finding.from_ref(
                    pipeline="static",
                    signal="unusual_chunk",
                    severity="warning",
                    location=f"{chunk.offset}-{chunk.offset + 8 + chunk.length + 4}",
                    evidence={
                        "chunk_type": chunk.chunk_type,
                        "chunk_offset": chunk.offset,
                        "chunk_size": chunk.length,
                        "preview_hex": chunk.data[:16].hex(),
                    },
                )
            )
    return findings


def _scan_jpeg_trailer(data: bytes) -> list[Finding]:
    """Flag trailing bytes after the JPEG EOI marker (appended-payload pattern)."""
    if not data.startswith(JPEG_SOI):
        return []
    # Find the LAST EOI; appending sometimes leaves earlier FFD9 pairs intact.
    eoi_index = data.rfind(JPEG_EOI)
    if eoi_index == -1:
        return []
    trailer_start = eoi_index + 2
    if trailer_start >= len(data):
        return []
    trailing = data[trailer_start:]
    # Allow a few stray padding bytes (some encoders pad up to alignment);
    # anything bigger is structurally unusual.
    if len(trailing) < 4:
        return []
    return [
        Finding.from_ref(
            pipeline="static",
            signal="unusual_chunk",
            severity="warning",
            location=f"{trailer_start}-{len(data)}",
            evidence={
                "chunk_type": "jpeg_trailer",
                "chunk_offset": trailer_start,
                "chunk_size": len(trailing),
                "preview_hex": trailing[:16].hex(),
            },
        )
    ]


def run_lief_parser(file_bytes: bytes) -> list[Finding]:
    """Dispatch to the PNG or JPEG structural scanner based on magic bytes."""
    if file_bytes.startswith(PNG_SIGNATURE):
        return _scan_png(file_bytes)
    if file_bytes.startswith(JPEG_SOI):
        return _scan_jpeg_trailer(file_bytes)
    return []
