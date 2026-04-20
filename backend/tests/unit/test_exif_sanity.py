"""Unit tests for the EXIF sanity detector."""
from __future__ import annotations

import io

import pytest

from backend.app.pipelines.static.exif_sanity import run_exif_sanity
from backend.tests.fixtures.image_factory import tiny_jpeg, tiny_png


def _jpeg_with_exif(user_comment: bytes | None = None, make: str | None = "Canon") -> bytes:
    import piexif
    from PIL import Image

    exif_dict: dict = {"0th": {}, "Exif": {}, "GPS": {}, "1st": {}, "thumbnail": None}
    if make:
        exif_dict["0th"][piexif.ImageIFD.Make] = make.encode()
        exif_dict["0th"][piexif.ImageIFD.Model] = b"EOS 5D"
        exif_dict["0th"][piexif.ImageIFD.Software] = b"test-suite 1.0"
    if user_comment is not None:
        exif_dict["Exif"][piexif.ExifIFD.UserComment] = b"ASCII\x00\x00\x00" + user_comment

    img = Image.new("RGB", (8, 8), (120, 80, 200))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=piexif.dump(exif_dict), quality=90)
    return buf.getvalue()


def test_png_input_returns_empty_findings_without_crashing():
    assert run_exif_sanity(tiny_png()) == []


def test_jpeg_without_exif_returns_empty_findings():
    # Pillow's default JPEG save has no EXIF block.
    findings = run_exif_sanity(tiny_jpeg())
    assert [f for f in findings if f.signal == "exif_inconsistency"] == []


def test_jpeg_with_normal_exif_and_no_user_comment_is_clean():
    findings = run_exif_sanity(_jpeg_with_exif(user_comment=None))
    assert [f for f in findings if f.signal == "exif_inconsistency"] == []


def test_jpeg_with_oversized_user_comment_is_flagged():
    oversized = b"X" * 512  # well above the 128-byte "normal" size
    findings = run_exif_sanity(_jpeg_with_exif(user_comment=oversized))
    suspicious = [f for f in findings if f.signal == "exif_inconsistency"]
    assert suspicious
    assert suspicious[0].severity == "warning"
    assert suspicious[0].evidence["reason"] == "oversized_user_comment"
    assert suspicious[0].evidence["user_comment_size"] >= 512


def test_jpeg_with_huge_user_comment_is_flagged():
    huge = b"Y" * 4096
    findings = run_exif_sanity(_jpeg_with_exif(user_comment=huge))
    suspicious = [f for f in findings if f.signal == "exif_inconsistency"]
    assert suspicious
    assert suspicious[0].evidence["user_comment_size"] >= 4096


def test_every_finding_carries_rationale_and_reference():
    findings = run_exif_sanity(_jpeg_with_exif(user_comment=b"Z" * 600))
    for f in findings:
        assert f.rationale
        assert f.reference
        assert f.pipeline == "static"


def test_smoke_real_exif_embed_sample_is_flagged():
    from pathlib import Path

    samples = sorted(Path("datasets/embedded").glob("exif_embed_*.jpg"))
    if not samples:
        pytest.skip("embedded set not generated")
    data = samples[0].read_bytes()
    findings = [f for f in run_exif_sanity(data) if f.signal == "exif_inconsistency"]
    assert findings, "expected exif_sanity to detect oversized UserComment"


def test_smoke_real_benign_jpeg_produces_no_findings():
    from pathlib import Path

    samples = sorted(Path("datasets/benign/selected").glob("*.jpg"))
    if not samples:
        pytest.skip("benign set not present")
    data = samples[0].read_bytes()
    findings = [f for f in run_exif_sanity(data) if f.signal == "exif_inconsistency"]
    assert findings == []
