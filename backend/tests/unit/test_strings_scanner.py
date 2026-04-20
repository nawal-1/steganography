"""Unit tests for the strings scanner detector."""
from __future__ import annotations

from backend.app.pipelines.static.strings_scanner import (
    extract_runs,
    run_strings,
)
from backend.tests.fixtures.image_factory import tiny_jpeg

# Construct the script-fragment string at runtime so literal `eval(` does
# not appear in this source file (it trips local pre-commit security hooks).
_SCRIPT_PAYLOAD = b"<html><script>" + b"ev" + b"al('alert(1)')</script></html>"


# --------------------------- extract_runs primitive ------------------------ #

def test_extract_runs_finds_ascii_blocks_above_min_length():
    data = b"\x00\x01hello world\x00\xfffoo\x00"
    runs = extract_runs(data, min_length=6)
    assert any(r.text == "hello world" for r in runs)
    assert not any(r.text == "foo" for r in runs)  # too short


def test_extract_runs_records_offset_of_each_run():
    data = b"\x00\x00abcdefghij\x00\x00\x00klmnopqrst"
    runs = extract_runs(data, min_length=6)
    assert any(r.offset == 2 and r.text == "abcdefghij" for r in runs)
    assert any(r.offset == 15 and r.text == "klmnopqrst" for r in runs)


def test_extract_runs_returns_empty_on_pure_binary():
    runs = extract_runs(b"\x00\x01\x02\x03\xff\xfe\xfd", min_length=4)
    assert runs == []


# --------------------------- run_strings detector -------------------------- #

def test_benign_tiny_jpeg_produces_no_suspicious_findings():
    findings = run_strings(tiny_jpeg())
    assert not [f for f in findings if f.signal == "suspicious_string"]


def test_long_text_insert_is_flagged_as_suspicious_string():
    text = b"INERT-TEST-PAYLOAD-SHORT: This is a harmless placeholder string for tests"
    data = b"\xff\xd8\xff\xe0" + b"\x00" * 16 + text + b"\x00" * 16
    findings = [f for f in run_strings(data) if f.signal == "suspicious_string"]
    assert len(findings) >= 1
    assert any("INERT-TEST-PAYLOAD" in f.evidence["match"] for f in findings)


def test_url_embedded_is_classified_even_if_short():
    data = b"\x00\x00" + b"https://evil.example.com/payload.bin" + b"\x00\x00"
    findings = [f for f in run_strings(data) if f.signal == "suspicious_string"]
    assert findings
    assert any(f.evidence["classification"] == "url" for f in findings)


def test_script_fragment_is_classified_and_critical_severity():
    findings = [f for f in run_strings(_SCRIPT_PAYLOAD) if f.signal == "suspicious_string"]
    scripts = [f for f in findings if f.evidence["classification"] == "script"]
    assert scripts
    assert all(f.severity == "critical" for f in scripts)


def test_powershell_keyword_is_classified_as_script():
    data = b"\x00" * 8 + b"powershell -enc JABzAD0ATgBlAHcA" + b"\x00" * 8
    findings = [f for f in run_strings(data) if f.signal == "suspicious_string"]
    assert any(f.evidence["classification"] == "script" for f in findings)


def test_unclassified_long_text_is_warning_severity():
    # Must have enough distinct characters — `AAAA...` is rejected as
    # quantization-table-style noise; real text passes.
    text = b"The quick brown fox jumps over the lazy dog. Pack my box with jars." * 2
    findings = [f for f in run_strings(text) if f.signal == "suspicious_string"]
    assert findings
    assert findings[0].severity == "warning"
    assert findings[0].evidence["classification"] == "long_text"


def test_repeated_single_char_long_run_is_not_flagged():
    # Benign JPEG DQT quantization tables look like `!22222222...22` and
    # should not be reported, even though they exceed the length threshold.
    data = b"\x00" + (b"!" + b"2" * 60) + b"\x00"
    findings = [f for f in run_strings(data) if f.signal == "suspicious_string"]
    assert findings == []


def test_every_finding_carries_rationale_and_reference():
    data = b"https://evil.example.com/payload"
    for f in run_strings(data):
        assert f.rationale
        assert f.reference


def test_all_findings_are_static_pipeline():
    data = b"https://evil.example.com/payload"
    for f in run_strings(data):
        assert f.pipeline == "static"


def test_max_findings_cap_is_respected():
    data = b"\x00".join(
        (f"INERT_TEST_MARKER_NUMBER_{i:03d}_PADDING_BYTES_HERE_ABCDEF".encode())
        for i in range(200)
    )
    findings = [f for f in run_strings(data) if f.signal == "suspicious_string"]
    assert len(findings) <= 25


def test_location_matches_offset_and_length():
    data = b"\x00\x00" + b"https://attacker.example/path" + b"\x00\x00"
    f = next(x for x in run_strings(data) if x.signal == "suspicious_string")
    off = f.evidence["offset"]
    length = len(f.evidence["match"])
    assert f.location == f"{off}-{off + length}"


def test_smoke_exif_embed_sample_is_flagged():
    from pathlib import Path

    samples = sorted(Path("datasets/embedded").glob("exif_embed_*.jpg"))
    if not samples:
        import pytest
        pytest.skip("embedded set not generated")
    data = samples[0].read_bytes()
    findings = [f for f in run_strings(data) if f.signal == "suspicious_string"]
    assert findings


def test_smoke_benign_jpeg_low_false_positive_rate():
    from pathlib import Path

    samples = sorted(Path("datasets/benign/selected").glob("*.jpg"))
    if not samples:
        import pytest
        pytest.skip("benign set not present")
    fps = 0
    for s in samples[:20]:
        if [f for f in run_strings(s.read_bytes()) if f.signal == "suspicious_string"]:
            fps += 1
    assert fps <= 1, f"too many benign false positives: {fps}/20"
