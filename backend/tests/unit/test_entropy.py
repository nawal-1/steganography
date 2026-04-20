"""Unit tests for the entropy detector."""
from __future__ import annotations

import math
import os

from backend.app.pipelines.static.entropy import (
    run_entropy,
    shannon_entropy,
)

# --------------------------- shannon_entropy primitive --------------------- #

def test_shannon_entropy_of_empty_bytes_is_zero():
    assert shannon_entropy(b"") == 0.0


def test_shannon_entropy_of_single_symbol_is_zero():
    assert shannon_entropy(b"\x00" * 1024) == 0.0


def test_shannon_entropy_of_uniform_two_symbol_source_is_one_bit():
    assert math.isclose(shannon_entropy(b"\x00\xff" * 1024), 1.0, abs_tol=1e-9)


def test_shannon_entropy_of_uniform_byte_source_is_near_eight():
    assert math.isclose(shannon_entropy(bytes(range(256)) * 16), 8.0, abs_tol=1e-9)


def test_shannon_entropy_of_random_bytes_is_high():
    assert shannon_entropy(os.urandom(8192)) > 7.5


# --------------------------- run_entropy detector -------------------------- #

def _mixed_payload() -> bytes:
    """4 KB of random baseline + 2 KB of low-entropy text insert + 4 KB random.

    Models an EXIF UserComment or appended-text stego: a structured low-entropy
    island inside an otherwise high-entropy compressed carrier.
    """
    baseline = os.urandom(4096)
    tail = os.urandom(4096)
    text_block = (b"HELLO WORLD THIS IS A STEGANOGRAPHY TEST PAYLOAD. " * 64)[:2048]
    return baseline + text_block + tail


def test_empty_input_returns_no_findings():
    assert run_entropy(b"") == []


def test_uniformly_high_entropy_file_produces_no_anomaly():
    # Pure random bytes have ~8 bits everywhere; no window deviates from
    # the file median, so nothing should trip even with a low deviation.
    assert not [f for f in run_entropy(os.urandom(8192)) if f.signal == "entropy_anomaly"]


def test_uniformly_low_entropy_file_produces_no_anomaly():
    # All-zeros: every window is 0.0, median is 0.0, no deviation.
    assert not [f for f in run_entropy(b"\x00" * 8192) if f.signal == "entropy_anomaly"]


def test_mixed_high_low_content_produces_at_least_one_anomaly():
    findings = [f for f in run_entropy(_mixed_payload()) if f.signal == "entropy_anomaly"]
    assert len(findings) >= 1


def test_anomaly_finding_has_warning_severity():
    findings = [f for f in run_entropy(_mixed_payload()) if f.signal == "entropy_anomaly"]
    assert all(f.severity == "warning" for f in findings)


def test_anomaly_finding_has_pipeline_static():
    findings = [f for f in run_entropy(_mixed_payload()) if f.signal == "entropy_anomaly"]
    assert findings and all(f.pipeline == "static" for f in findings)


def test_anomaly_evidence_carries_local_median_and_deviation():
    findings = [f for f in run_entropy(_mixed_payload()) if f.signal == "entropy_anomaly"]
    ev = findings[0].evidence
    for key in (
        "local_entropy",
        "file_median",
        "deviation",
        "window_start",
        "window_end",
        "window_size",
        "deviation_threshold",
        "direction",
    ):
        assert key in ev, f"missing {key!r} in evidence"
    assert abs(ev["deviation"]) > 1.0  # default threshold
    assert ev["direction"] in {"high", "low"}


def test_low_entropy_insert_in_high_baseline_is_flagged_as_low_direction():
    findings = [f for f in run_entropy(_mixed_payload()) if f.signal == "entropy_anomaly"]
    assert any(f.evidence["direction"] == "low" for f in findings)


def test_anomaly_location_matches_window_range():
    findings = [f for f in run_entropy(_mixed_payload()) if f.signal == "entropy_anomaly"]
    for f in findings:
        assert f.location == f"{f.evidence['window_start']}-{f.evidence['window_end']}"


def test_anomaly_finding_carries_rationale_and_reference():
    findings = [f for f in run_entropy(_mixed_payload()) if f.signal == "entropy_anomaly"]
    f = findings[0]
    assert "entropy" in f.rationale.lower()
    assert f.reference  # non-empty


def test_file_smaller_than_window_returns_no_findings_without_crash():
    assert run_entropy(os.urandom(64)) == []


def test_file_with_too_few_windows_returns_no_findings():
    # 2 windows < MIN_WINDOWS_FOR_BASELINE (3) -> median not trustworthy.
    assert run_entropy(os.urandom(2048), window_size=1024) == []


def test_deviation_threshold_is_configurable_via_kwarg():
    data = _mixed_payload()
    # At a very high deviation threshold, nothing should trip.
    assert run_entropy(data, deviation=100.0) == []
    # At a low deviation threshold, at least one window trips.
    assert len(run_entropy(data, deviation=0.5)) >= 1


def test_detects_real_appended_zip_sample_from_embedded_set():
    # Smoke test against the actual generated test set: an appended_zip
    # file should have a clear low-entropy window at the JPEG/ZIP seam.
    from pathlib import Path

    samples = sorted(Path("datasets/embedded").glob("appended_zip_*.jpg"))
    if not samples:
        import pytest
        pytest.skip("embedded set not generated yet")
    data = samples[0].read_bytes()
    findings = [f for f in run_entropy(data) if f.signal == "entropy_anomaly"]
    assert findings, "expected entropy detector to flag appended_zip sample"


def test_benign_jpeg_from_dataset_produces_no_anomaly():
    from pathlib import Path

    samples = sorted(Path("datasets/benign/selected").glob("*.jpg"))
    if not samples:
        import pytest
        pytest.skip("benign set not present")
    data = samples[0].read_bytes()
    findings = [f for f in run_entropy(data) if f.signal == "entropy_anomaly"]
    assert findings == [], (
        f"entropy detector false-positive on benign sample: {len(findings)} findings"
    )
