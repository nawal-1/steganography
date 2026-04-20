"""Unit tests for the chi-square LSB steganalysis detector.

Covers:
- Correctness of the regularised incomplete-gamma helper against
  textbook reference values (Numerical Recipes §6.2, Abramowitz &
  Stegun §26.4).
- Per-block chi-square p-value semantics: high p for flat (LSB-like)
  distributions, low p for skewed (natural) distributions.
- End-to-end ``run_chi_square_lsb`` on synthetic PNGs and on real
  samples from the project's embedded dataset.
- Scope guard: JPEGs are intentionally skipped because the attack is
  unreliable on DCT-compressed carriers (documented in the detector
  docstring).
"""
from __future__ import annotations

import io
import random
from pathlib import Path

import pytest
from PIL import Image

from backend.app.pipelines.static.chi_square_lsb import (
    _analyze_block,
    _chi_square_p_value,
    _regularized_gamma,
    run_chi_square_lsb,
)


# --------------------------- _regularized_gamma ---------------------------- #

def test_regularized_gamma_returns_zero_for_x_zero():
    assert _regularized_gamma(1.0, 0.0) == 0.0


def test_regularized_gamma_rejects_nonpositive_a():
    assert _regularized_gamma(0.0, 1.0) == 0.0
    assert _regularized_gamma(-1.0, 1.0) == 0.0


def test_regularized_gamma_rejects_negative_x():
    assert _regularized_gamma(1.0, -1.0) == 0.0


def test_regularized_gamma_matches_reference_for_series_branch():
    # x < a+1 uses the series branch.
    # P(1, 1) = 1 - exp(-1) = 0.6321...
    assert abs(_regularized_gamma(1.0, 1.0) - 0.6321205588) < 1e-6
    # P(2, 1) = 1 - (1+1)*exp(-1) = 1 - 2/e = 0.2642...
    assert abs(_regularized_gamma(2.0, 1.0) - 0.2642411177) < 1e-6


def test_regularized_gamma_matches_reference_for_continued_fraction_branch():
    # x > a+1 uses the continued-fraction branch.
    # Reference values from scipy.special.gammainc.
    # P(10, 15) ~= 0.9301463393
    assert abs(_regularized_gamma(10.0, 15.0) - 0.9301463393) < 1e-6
    # P(50, 60) ~= 0.9155933189
    assert abs(_regularized_gamma(50.0, 60.0) - 0.9155933189) < 1e-6


def test_regularized_gamma_is_bounded_in_unit_interval():
    # The broken first-implementation leaked values ~1e30 on real image
    # data; this is the regression guard.
    for a, x in [(43.5, 50.0), (43.5, 44.6), (100.0, 110.0), (0.5, 0.5)]:
        v = _regularized_gamma(a, x)
        assert 0.0 <= v <= 1.0, f"P({a},{x}) = {v} is out of [0,1]"


# --------------------------- _chi_square_p_value --------------------------- #

def test_chi_square_p_value_is_near_one_for_exactly_equal_pairs():
    # Pair frequencies exactly 50/50 -> chi2 = 0 -> p = 1 (perfectly
    # LSB-consistent).
    assert _chi_square_p_value([50] * 100, [50.0] * 100) == pytest.approx(1.0)


def test_chi_square_p_value_is_near_zero_for_very_skewed_pairs():
    # Strongly alternating 100/0 pairs -> huge chi2 -> p ~ 0
    obs = [100 if i % 2 else 0 for i in range(100)]
    exp = [50.0] * 100
    assert _chi_square_p_value(obs, exp) < 1e-6


def test_chi_square_p_value_bounded_in_unit_interval():
    # Adversarial inputs should still produce a valid probability.
    for obs, exp in [
        ([1] * 200, [50.0] * 200),
        ([0] * 10 + [100] * 10, [50.0] * 20),
        ([50] * 10, [50.0] * 10),
    ]:
        p = _chi_square_p_value(obs, exp)
        assert 0.0 <= p <= 1.0


def test_chi_square_p_value_handles_mismatched_lengths():
    assert _chi_square_p_value([1, 2, 3], [1.0, 2.0]) == 0.0


# ----------------------------- _analyze_block ------------------------------ #

def test_analyze_block_on_flat_lsb_pattern_returns_high_p():
    # Each pair (2k, 2k+1) gets equal counts -> perfectly LSB-like.
    block: list[int] = []
    for k in range(128):
        block += [2 * k, 2 * k + 1] * 4  # 8 samples per pair
    p = _analyze_block(block)
    assert p > 0.95


def test_analyze_block_on_monotone_values_returns_low_p():
    # Only "even" value used, "odd" never used — pair frequencies are
    # 100/0. Strongly NOT LSB-consistent.
    block = [100] * 1024
    p = _analyze_block(block)
    # Either low p or the "too few pair buckets" guard kicks in.
    assert p < 0.05


def test_analyze_block_returns_zero_when_too_few_populated_pairs():
    # Only 3 distinct values used -> fewer than 5 populated pairs.
    block = [10, 11, 20] * 300
    assert _analyze_block(block) == 0.0


# --------------------------- run_chi_square_lsb ---------------------------- #

def _make_png(width: int, height: int, seed: int) -> bytes:
    """Build a natural-ish RGB PNG with pseudo-random pixel values."""
    rng = random.Random(seed)
    img = Image.new("RGB", (width, height))
    img.putdata([
        (rng.randint(0, 255), rng.randint(0, 255), rng.randint(0, 255))
        for _ in range(width * height)
    ])
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _force_lsb_flat_png(width: int, height: int, seed: int) -> bytes:
    """Build a PNG whose every pixel has its LSB in each channel randomised
    independently of the carrier value. Across a block the pair (2k, 2k+1)
    frequencies then converge to equality — the LSB-embedded signature."""
    rng = random.Random(seed)
    pixels = []
    for _ in range(width * height):
        rgb = []
        for _c in range(3):
            base = rng.randint(0, 127) * 2  # even carrier
            bit = rng.randint(0, 1)          # random LSB
            rgb.append(base | bit)
        pixels.append(tuple(rgb))
    img = Image.new("RGB", (width, height))
    img.putdata(pixels)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_run_chi_square_lsb_on_empty_input_returns_no_findings():
    assert run_chi_square_lsb(b"") == []


def test_run_chi_square_lsb_on_non_image_bytes_returns_no_findings():
    assert run_chi_square_lsb(b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09") == []


def test_run_chi_square_lsb_skips_jpeg_input():
    """The detector is documented as PNG-only — JPEG DCT noise makes
    the chi-square test unreliable. Give it a real JPEG signature and
    confirm it drops out silently."""
    jpeg = b"\xff\xd8\xff\xe0" + b"\x00" * 64
    assert run_chi_square_lsb(jpeg) == []


def test_run_chi_square_lsb_flags_synthetic_lsb_pattern():
    data = _force_lsb_flat_png(128, 128, seed=1)
    findings = run_chi_square_lsb(data)
    assert findings, "expected synthetic LSB-flat PNG to be flagged"
    f = findings[0]
    assert f.signal == "chi_square_lsb"
    assert f.pipeline == "static"
    assert f.severity in {"warning", "critical"}


def test_run_chi_square_lsb_finding_carries_rationale_and_reference():
    data = _force_lsb_flat_png(128, 128, seed=2)
    findings = run_chi_square_lsb(data)
    assert findings
    f = findings[0]
    assert "chi" in f.rationale.lower() or "lsb" in f.rationale.lower()
    assert f.reference  # non-empty


def test_run_chi_square_lsb_evidence_carries_coverage_fields():
    data = _force_lsb_flat_png(128, 128, seed=3)
    findings = run_chi_square_lsb(data)
    assert findings
    ev = findings[0].evidence
    for key in (
        "max_p_value",
        "flagged_blocks",
        "total_blocks",
        "coverage",
        "p_threshold",
        "coverage_threshold",
        "block_size",
    ):
        assert key in ev, f"missing {key!r} in evidence"
    assert 0.0 <= ev["max_p_value"] <= 1.0
    assert 0.0 <= ev["coverage"] <= 1.0


def test_run_chi_square_lsb_coverage_threshold_is_configurable():
    data = _force_lsb_flat_png(128, 128, seed=4)
    # An impossibly strict coverage threshold should suppress findings.
    assert run_chi_square_lsb(data, coverage_threshold=1.01) == []
    # The default should fire.
    assert run_chi_square_lsb(data) != []


def test_run_chi_square_lsb_p_threshold_is_configurable():
    data = _force_lsb_flat_png(128, 128, seed=5)
    # Per-block p-value cannot exceed 1 -> nothing passes.
    assert run_chi_square_lsb(data, p_threshold=1.01) == []


def test_run_chi_square_lsb_handles_tiny_images_without_crash():
    # Smaller than one block -> no findings, no exception.
    tiny = _make_png(16, 16, seed=0)
    assert run_chi_square_lsb(tiny) == []


# --------------------------- real-dataset smoke ---------------------------- #

def test_detects_real_lsb_stegano_sample_from_embedded_set():
    samples = sorted(Path("datasets/embedded").glob("lsb_stegano_*.png"))
    if not samples:
        pytest.skip("embedded lsb_stegano set not generated yet")
    # Try the first few — the detector isn't perfect, so skip images
    # below the coverage floor rather than asserting every image fires.
    hits = 0
    for s in samples[:10]:
        if run_chi_square_lsb(s.read_bytes()):
            hits += 1
    assert hits >= 1, (
        "expected chi_square_lsb to flag at least one of the first 10 "
        f"lsb_stegano samples; got {hits}/10"
    )
