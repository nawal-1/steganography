"""Unit tests for the LIEF/chunk parser detector."""
from __future__ import annotations

import pytest

from backend.app.pipelines.static.lief_parser import (
    iter_png_chunks,
    run_lief_parser,
)
from backend.tests.fixtures.image_factory import tiny_jpeg, tiny_png


def test_iter_png_chunks_walks_standard_chunks():
    png = tiny_png()
    chunk_types = [c.chunk_type for c in iter_png_chunks(png)]
    # Pillow always emits at least IHDR ... IDAT ... IEND.
    assert "IHDR" in chunk_types
    assert "IEND" in chunk_types


def test_iter_png_chunks_returns_empty_on_non_png():
    assert list(iter_png_chunks(tiny_jpeg())) == []


def test_clean_png_has_no_unusual_chunk_finding():
    findings = [f for f in run_lief_parser(tiny_png()) if f.signal == "unusual_chunk"]
    assert findings == []


def test_clean_jpeg_has_no_unusual_chunk_finding():
    findings = [f for f in run_lief_parser(tiny_jpeg()) if f.signal == "unusual_chunk"]
    assert findings == []


def test_custom_stgo_chunk_is_flagged_as_warning():
    from pathlib import Path

    samples = sorted(Path("datasets/embedded").glob("png_custom_chunk_*.png"))
    if not samples:
        pytest.skip("embedded set not generated")
    data = samples[0].read_bytes()
    findings = [f for f in run_lief_parser(data) if f.signal == "unusual_chunk"]
    assert findings
    assert findings[0].severity == "warning"
    assert findings[0].evidence["chunk_type"] == "stGo"
    assert "chunk_size" in findings[0].evidence


def test_every_finding_carries_rationale_and_reference():
    from pathlib import Path

    samples = sorted(Path("datasets/embedded").glob("png_custom_chunk_*.png"))
    if not samples:
        pytest.skip("embedded set not generated")
    data = samples[0].read_bytes()
    findings = run_lief_parser(data)
    for f in findings:
        assert f.rationale
        assert f.reference
        assert f.pipeline == "static"


def test_smoke_real_benign_png_would_be_clean_if_present():
    # No benign PNG set — exercise the tiny fixture instead.
    findings = [f for f in run_lief_parser(tiny_png()) if f.signal == "unusual_chunk"]
    assert findings == []


def test_smoke_real_benign_jpeg_has_no_unusual_chunks():
    from pathlib import Path

    samples = sorted(Path("datasets/benign/selected").glob("*.jpg"))[:5]
    if not samples:
        pytest.skip("benign set not present")
    for s in samples:
        findings = [f for f in run_lief_parser(s.read_bytes()) if f.signal == "unusual_chunk"]
        assert findings == [], f"unexpected unusual_chunk on {s.name}"


def test_malformed_png_returns_no_findings_without_crashing():
    bad = b"\x89PNG\r\n\x1a\n" + b"\x00" * 8  # truncated after signature
    assert run_lief_parser(bad) == []
