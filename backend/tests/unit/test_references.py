"""Unit tests for the centralised literature references module."""
from __future__ import annotations

import pytest

from backend.app.utils import references


def test_every_reference_has_rationale_and_citation():
    # Explainability is graded (proposal 3.5.7); no entry may be half-filled.
    assert references.REFERENCES, "references dict must not be empty"
    for key, ref in references.REFERENCES.items():
        assert ref.rationale, f"{key!r} is missing a rationale"
        assert ref.citation, f"{key!r} is missing a citation"
        assert len(ref.rationale) >= 20, f"{key!r} rationale is suspiciously short"


def test_expected_signal_keys_are_present():
    # These are the signal keys the detectors will use, one per detector output.
    # Keeping them pinned here means a missing reference breaks the suite
    # immediately, rather than producing a Finding with an empty citation.
    required = {
        "sha256",
        "magic_type",
        "extension_magic_mismatch",
        "entropy_anomaly",
        "suspicious_string",
        "embedded_object",
        "exif_inconsistency",
        "unusual_chunk",
        "chi_square_lsb",
        "vt_reputation",
        "vt_unknown",
        "vt_cached",
    }
    missing = required - set(references.REFERENCES)
    assert not missing, f"missing reference entries: {sorted(missing)}"


def test_get_returns_reference_by_key():
    ref = references.get("entropy_anomaly")
    assert "entropy" in ref.rationale.lower()
    assert ref.citation  # non-empty


def test_get_unknown_key_raises():
    with pytest.raises(KeyError):
        references.get("this_signal_does_not_exist")
