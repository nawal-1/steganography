"""
build_embedded_set.py — Phase B of the stegomalware detection toolkit.

Generates a reproducible, labelled set of 200 stego images (50 per technique)
from the benign ALASKA2 JPEGs in datasets/benign/selected/. Writes the stego
files to datasets/embedded/ and a ground_truth.csv alongside them.

Techniques:
    lsb_stegano      JPEG -> PNG (Pillow), embed payload via stegano.lsb.hide
    exif_embed       JPEG, write payload into EXIF UserComment via piexif
    appended_zip     JPEG + inert zip appended to end of file
    png_custom_chunk JPEG -> PNG, inject a custom ancillary 'stGo' chunk
                     (CRC32-correct per PNG spec) before IEND

All payloads come from datasets/payloads/ and are strictly inert placeholder
content. Never replace them with real malware.

Author: Nawal Ebnetaib Mohammed (COMP1682 dissertation)
"""

from __future__ import annotations

import csv
import io
import random
import struct
import sys
import zlib
from pathlib import Path
from typing import Iterator

# ---------------------------------------------------------------------------
# Paths and constants
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parent.parent
BENIGN_DIR = REPO_ROOT / "datasets" / "benign" / "selected"
PAYLOAD_DIR = REPO_ROOT / "datasets" / "payloads"
OUT_DIR = REPO_ROOT / "datasets" / "embedded"
GT_CSV = OUT_DIR / "ground_truth.csv"

PAYLOAD_SHORT = PAYLOAD_DIR / "payload_short.txt"
PAYLOAD_LONG = PAYLOAD_DIR / "payload_long.txt"
PAYLOAD_ZIP = PAYLOAD_DIR / "payload_inert.zip"

TECHNIQUES = ("lsb_stegano", "exif_embed", "appended_zip", "png_custom_chunk")
PER_TECHNIQUE = 50  # 4 * 50 = 200
SEED = 1682  # COMP1682; reproducible selection

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _select_sources(rng: random.Random) -> dict[str, list[Path]]:
    """Pick 200 distinct benign JPEGs, partitioned 50 per technique."""
    all_jpegs = sorted(
        p for p in BENIGN_DIR.iterdir() if p.suffix.lower() in {".jpg", ".jpeg"}
    )
    needed = PER_TECHNIQUE * len(TECHNIQUES)
    if len(all_jpegs) < needed:
        raise SystemExit(
            f"Need {needed} benign JPEGs, found only {len(all_jpegs)} in {BENIGN_DIR}"
        )
    picks = rng.sample(all_jpegs, needed)
    return {
        tech: picks[i * PER_TECHNIQUE : (i + 1) * PER_TECHNIQUE]
        for i, tech in enumerate(TECHNIQUES)
    }


def _out_name(source: Path, technique: str, idx: int, ext: str) -> Path:
    stem = f"{technique}_{idx:03d}_{source.stem}"
    return OUT_DIR / f"{stem}.{ext}"


def _expected_signals(technique: str) -> str:
    # Semicolon-separated dotted paths of Findings the benchmark will score
    # success against. Informational only — benchmark uses severity >= warning.
    return {
        "lsb_stegano": "static.entropy_anomaly;identity.extension_magic_mismatch",
        "exif_embed": "static.exif_inconsistency;static.suspicious_string",
        "appended_zip": "static.embedded_object;static.entropy_anomaly",
        "png_custom_chunk": "static.unusual_chunk",
    }[technique]


# ---------------------------------------------------------------------------
# Technique: LSB via `stegano`
# ---------------------------------------------------------------------------

def embed_lsb(source: Path, out: Path, payload_text: str) -> int:
    from PIL import Image
    from stegano import lsb

    img = Image.open(source).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    secret_img = lsb.hide(Image.open(buf), payload_text)
    secret_img.save(out, format="PNG")
    return len(payload_text.encode("utf-8"))


# ---------------------------------------------------------------------------
# Technique: EXIF UserComment embed via `piexif`
# ---------------------------------------------------------------------------

def embed_exif(source: Path, out: Path, payload_bytes: bytes) -> int:
    import piexif
    from PIL import Image

    try:
        exif_dict = piexif.load(str(source))
    except Exception:
        exif_dict = {"0th": {}, "Exif": {}, "GPS": {}, "1st": {}, "thumbnail": None}

    # UserComment requires an 8-byte charset prefix per EXIF spec.
    user_comment = b"ASCII\x00\x00\x00" + payload_bytes
    exif_dict.setdefault("Exif", {})[piexif.ExifIFD.UserComment] = user_comment
    exif_bytes = piexif.dump(exif_dict)

    img = Image.open(source)
    img.save(out, format="JPEG", exif=exif_bytes, quality=95)
    return len(payload_bytes)


# ---------------------------------------------------------------------------
# Technique: append inert zip to JPEG end-of-image marker
# ---------------------------------------------------------------------------

def embed_appended_zip(source: Path, out: Path, zip_bytes: bytes) -> int:
    with source.open("rb") as f:
        jpeg_bytes = f.read()
    with out.open("wb") as f:
        f.write(jpeg_bytes)
        f.write(zip_bytes)
    return len(zip_bytes)


# ---------------------------------------------------------------------------
# Technique: inject custom ancillary 'stGo' chunk into PNG before IEND
# ---------------------------------------------------------------------------

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    length = struct.pack(">I", len(data))
    crc = struct.pack(">I", zlib.crc32(chunk_type + data) & 0xFFFFFFFF)
    return length + chunk_type + data + crc


def _iter_png_chunks(png_bytes: bytes) -> Iterator[tuple[bytes, bytes]]:
    """Yield (chunk_type, full_chunk_bytes) for each chunk in the PNG."""
    if not png_bytes.startswith(PNG_SIGNATURE):
        raise ValueError("not a PNG")
    i = len(PNG_SIGNATURE)
    while i < len(png_bytes):
        length = struct.unpack(">I", png_bytes[i : i + 4])[0]
        chunk_type = png_bytes[i + 4 : i + 8]
        chunk_total_len = 4 + 4 + length + 4  # length + type + data + crc
        yield chunk_type, png_bytes[i : i + chunk_total_len]
        i += chunk_total_len


def embed_png_chunk(source: Path, out: Path, payload_bytes: bytes) -> int:
    from PIL import Image

    # Convert source JPEG to PNG in memory.
    img = Image.open(source).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    png_bytes = buf.getvalue()

    # Custom 'stGo' ancillary chunk. Per PNG spec, case of each letter has
    # meaning: lowercase 's' = ancillary, lowercase 't' = private,
    # uppercase 'G' = reserved-must-be-uppercase, lowercase 'o' = safe-to-copy.
    custom = _png_chunk(b"stGo", payload_bytes)

    pieces = [PNG_SIGNATURE]
    injected = False
    for ctype, full in _iter_png_chunks(png_bytes):
        if ctype == b"IEND" and not injected:
            pieces.append(custom)
            injected = True
        pieces.append(full)
    if not injected:
        raise RuntimeError(f"IEND not found in {source}")

    out.write_bytes(b"".join(pieces))
    return len(payload_bytes)


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    for p in (PAYLOAD_SHORT, PAYLOAD_LONG, PAYLOAD_ZIP):
        if not p.is_file():
            raise SystemExit(f"Missing payload: {p}")

    short_text = PAYLOAD_SHORT.read_text()
    long_text = PAYLOAD_LONG.read_text()
    short_bytes = short_text.encode("utf-8")
    long_bytes = long_text.encode("utf-8")
    zip_bytes = PAYLOAD_ZIP.read_bytes()

    rng = random.Random(SEED)
    selection = _select_sources(rng)

    rows: list[dict] = []
    counts = {t: 0 for t in TECHNIQUES}

    for technique, sources in selection.items():
        print(f"[{technique}] generating {len(sources)} images...", flush=True)
        for idx, src in enumerate(sources):
            if technique == "lsb_stegano":
                out = _out_name(src, technique, idx, "png")
                payload_text = short_text if idx % 2 == 0 else long_text
                payload_size = embed_lsb(src, out, payload_text)
            elif technique == "exif_embed":
                out = _out_name(src, technique, idx, "jpg")
                payload_bytes = short_bytes if idx % 2 == 0 else long_bytes
                payload_size = embed_exif(src, out, payload_bytes)
            elif technique == "appended_zip":
                out = _out_name(src, technique, idx, "jpg")
                payload_size = embed_appended_zip(src, out, zip_bytes)
            elif technique == "png_custom_chunk":
                out = _out_name(src, technique, idx, "png")
                payload_bytes = short_bytes if idx % 2 == 0 else long_bytes
                payload_size = embed_png_chunk(src, out, payload_bytes)
            else:
                raise RuntimeError(f"unknown technique {technique}")

            rows.append(
                {
                    "filename": out.name,
                    "source": src.name,
                    "technique": technique,
                    "payload_size": payload_size,
                    "expected_signals": _expected_signals(technique),
                }
            )
            counts[technique] += 1

    fieldnames = ["filename", "source", "technique", "payload_size", "expected_signals"]
    with GT_CSV.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print("\nDone.")
    for t, n in counts.items():
        print(f"  {t}: {n}")
    print(f"Total: {sum(counts.values())} files")
    print(f"Ground truth: {GT_CSV.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
