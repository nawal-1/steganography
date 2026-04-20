"""Unit tests for the Identity & Type pipeline."""
from __future__ import annotations

import hashlib

from backend.app.pipelines.identity.identity import IdentityResult, run_identity
from backend.tests.fixtures.image_factory import tiny_jpeg, tiny_png


def test_returns_identity_result_with_all_four_fields():
    result = run_identity(tiny_jpeg(), "cat.jpg")
    assert isinstance(result, IdentityResult)
    assert result.sha256
    assert result.magic_type
    assert isinstance(result.type_match, bool)
    assert isinstance(result.findings, list)


def test_sha256_matches_hashlib():
    data = tiny_jpeg()
    result = run_identity(data, "cat.jpg")
    assert result.sha256 == hashlib.sha256(data).hexdigest()


def test_sha256_is_lowercase_hex_64_chars():
    result = run_identity(tiny_jpeg(), "cat.jpg")
    assert len(result.sha256) == 64
    assert result.sha256 == result.sha256.lower()
    assert all(c in "0123456789abcdef" for c in result.sha256)


def test_jpeg_bytes_detect_as_image_jpeg():
    result = run_identity(tiny_jpeg(), "cat.jpg")
    assert result.magic_type == "image/jpeg"


def test_png_bytes_detect_as_image_png():
    result = run_identity(tiny_png(), "cat.png")
    assert result.magic_type == "image/png"


def test_matching_extension_yields_type_match_true():
    assert run_identity(tiny_jpeg(), "photo.jpg").type_match is True
    assert run_identity(tiny_jpeg(), "photo.jpeg").type_match is True
    assert run_identity(tiny_png(), "photo.png").type_match is True


def test_matching_extension_is_case_insensitive():
    assert run_identity(tiny_jpeg(), "PHOTO.JPG").type_match is True
    assert run_identity(tiny_png(), "PHOTO.PNG").type_match is True


def test_mismatched_extension_yields_type_match_false():
    # JPEG bytes, PNG extension
    assert run_identity(tiny_jpeg(), "photo.png").type_match is False
    # PNG bytes, JPEG extension
    assert run_identity(tiny_png(), "photo.jpg").type_match is False


def test_matching_extension_emits_sha256_and_magic_type_findings_only():
    result = run_identity(tiny_jpeg(), "photo.jpg")
    signals = {f.signal for f in result.findings}
    assert "sha256" in signals
    assert "magic_type" in signals
    assert "extension_magic_mismatch" not in signals


def test_mismatched_extension_emits_warning_finding():
    result = run_identity(tiny_jpeg(), "photo.png")
    mismatch = [f for f in result.findings if f.signal == "extension_magic_mismatch"]
    assert len(mismatch) == 1
    assert mismatch[0].severity == "warning"
    assert mismatch[0].pipeline == "identity"
    # Evidence must carry both sides of the mismatch for audit.
    ev = mismatch[0].evidence
    assert ev["declared_extension"] == "png"
    assert ev["detected_type"] == "image/jpeg"


def test_every_finding_has_rationale_and_reference():
    # Explainability contract (acceptance 3.5.7).
    result = run_identity(tiny_jpeg(), "photo.png")
    for f in result.findings:
        assert f.rationale
        assert f.reference


def test_sha256_finding_is_info_severity():
    result = run_identity(tiny_jpeg(), "photo.jpg")
    sha = next(f for f in result.findings if f.signal == "sha256")
    assert sha.severity == "info"
    assert sha.evidence["hash"] == result.sha256


def test_magic_type_finding_carries_detected_type_in_evidence():
    result = run_identity(tiny_jpeg(), "photo.jpg")
    mt = next(f for f in result.findings if f.signal == "magic_type")
    assert mt.evidence["detected_type"] == "image/jpeg"


def test_extensionless_filename_still_produces_findings_without_crash():
    result = run_identity(tiny_jpeg(), "no_extension_here")
    assert result.sha256
    assert result.magic_type == "image/jpeg"
    # With no extension we cannot compare, so type_match defaults to False
    # and we emit a mismatch warning (conservative).
    assert result.type_match is False
