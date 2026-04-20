"""Unit tests for the binwalk wrapper detector."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from backend.app.pipelines.static.binwalk_wrapper import (
    BinwalkSignature,
    parse_binwalk_output,
    run_binwalk,
)
from backend.tests.fixtures.image_factory import tiny_jpeg


SAMPLE_OUTPUT = """
                                                        /tmp/test.jpg
--------------------------------------------------------------------------------
DECIMAL                            HEXADECIMAL                        DESCRIPTION
--------------------------------------------------------------------------------
0                                  0x0                                JPEG image, total size: 99913 bytes
99913                              0x18649                            ZIP archive, file count: 2, total size: 446 bytes
--------------------------------------------------------------------------------

Analyzed 1 file for 85 file signatures (187 magic patterns) in 2.0 milliseconds
"""

SAMPLE_SINGLE_SIG = """
                                                        /tmp/clean.jpg
--------------------------------------------------------------------------------
DECIMAL                            HEXADECIMAL                        DESCRIPTION
--------------------------------------------------------------------------------
0                                  0x0                                JPEG image, total size: 50000 bytes
--------------------------------------------------------------------------------

Analyzed 1 file for 85 file signatures (187 magic patterns) in 1.2 milliseconds
"""


# --------------------------- parse_binwalk_output --------------------------- #

def test_parse_extracts_all_signatures():
    sigs = parse_binwalk_output(SAMPLE_OUTPUT)
    assert len(sigs) == 2
    assert sigs[0] == BinwalkSignature(offset=0, hex_offset="0x0", description="JPEG image, total size: 99913 bytes")
    assert sigs[1].offset == 99913
    assert "ZIP archive" in sigs[1].description


def test_parse_single_signature_file():
    sigs = parse_binwalk_output(SAMPLE_SINGLE_SIG)
    assert len(sigs) == 1
    assert sigs[0].offset == 0


def test_parse_empty_or_garbage_output_returns_empty():
    assert parse_binwalk_output("") == []
    assert parse_binwalk_output("no data here\njust text") == []


# --------------------------- run_binwalk detector --------------------------- #

def test_benign_jpeg_produces_no_findings():
    # A single-signature file -> no embedded_object findings.
    findings = run_binwalk(tiny_jpeg())
    embedded = [f for f in findings if f.signal == "embedded_object"]
    assert embedded == []


def test_multi_signature_file_emits_one_finding_per_extra_signature():
    # Patch the subprocess call so the test is hermetic.
    with patch("backend.app.pipelines.static.binwalk_wrapper._invoke_binwalk") as m:
        m.return_value = SAMPLE_OUTPUT
        findings = run_binwalk(b"\xff\xd8\xff\xe0fake-bytes-irrelevant-since-mocked")
    embedded = [f for f in findings if f.signal == "embedded_object"]
    assert len(embedded) == 1  # 2 sigs total, primary at offset 0 is skipped
    f = embedded[0]
    assert f.severity == "warning"
    assert f.pipeline == "static"
    assert f.location == "99913-"
    assert f.evidence["offset"] == 99913
    assert "ZIP archive" in f.evidence["description"]


def test_embedded_executable_is_critical_severity():
    exe_output = SAMPLE_OUTPUT.replace(
        "ZIP archive, file count: 2, total size: 446 bytes",
        "ELF 64-bit LSB executable, x86-64, version 1 (SYSV)",
    )
    with patch("backend.app.pipelines.static.binwalk_wrapper._invoke_binwalk") as m:
        m.return_value = exe_output
        findings = run_binwalk(b"fake")
    critical = [f for f in findings if f.severity == "critical"]
    assert critical
    assert "ELF" in critical[0].evidence["description"]


def test_every_finding_carries_rationale_and_reference():
    with patch("backend.app.pipelines.static.binwalk_wrapper._invoke_binwalk") as m:
        m.return_value = SAMPLE_OUTPUT
        findings = run_binwalk(b"fake")
    for f in findings:
        assert f.rationale
        assert f.reference


def test_binwalk_timeout_returns_empty_without_crashing():
    import subprocess

    with patch("backend.app.pipelines.static.binwalk_wrapper._invoke_binwalk") as m:
        m.side_effect = subprocess.TimeoutExpired(cmd="binwalk", timeout=30)
        assert run_binwalk(b"fake") == []


def test_binwalk_missing_binary_returns_empty():
    with patch("backend.app.pipelines.static.binwalk_wrapper._invoke_binwalk") as m:
        m.side_effect = FileNotFoundError("binwalk not installed")
        assert run_binwalk(b"fake") == []


def test_smoke_real_appended_zip_is_flagged():
    # Integration smoke test against the generated embedded set.
    from pathlib import Path
    import shutil

    if shutil.which("binwalk") is None:
        pytest.skip("binwalk system binary not installed in this environment")
    samples = sorted(Path("datasets/embedded").glob("appended_zip_*.jpg"))
    if not samples:
        pytest.skip("embedded set not generated")
    data = samples[0].read_bytes()
    findings = [f for f in run_binwalk(data) if f.signal == "embedded_object"]
    assert findings, "expected binwalk to detect the appended ZIP"
    assert any("ZIP" in f.evidence["description"].upper() for f in findings)


def test_smoke_real_benign_jpeg_produces_no_findings():
    from pathlib import Path

    samples = sorted(Path("datasets/benign/selected").glob("*.jpg"))
    if not samples:
        pytest.skip("benign set not present")
    data = samples[0].read_bytes()
    findings = [f for f in run_binwalk(data) if f.signal == "embedded_object"]
    assert findings == []
