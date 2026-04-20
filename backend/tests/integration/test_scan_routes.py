"""Integration tests for the FastAPI scan routes."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.tests.fixtures.image_factory import tiny_jpeg, tiny_png


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["service"] == "stegomalware-toolkit"
    assert "vt_enabled" in body


def test_scan_identity_matches_extension(client):
    files = {"file": ("cat.jpg", tiny_jpeg(), "image/jpeg")}
    r = client.post("/api/scan/identity", files=files)
    assert r.status_code == 200
    body = r.json()
    assert body["type_match"] is True
    assert body["magic_type"] == "image/jpeg"
    assert body["sha256"]
    signals = {f["signal"] for f in body["findings"]}
    assert "sha256" in signals
    assert "magic_type" in signals
    assert "extension_magic_mismatch" not in signals


def test_scan_identity_flags_extension_mismatch(client):
    # PNG bytes but .jpg filename
    files = {"file": ("tricky.jpg", tiny_png(), "image/jpeg")}
    r = client.post("/api/scan/identity", files=files)
    body = r.json()
    assert body["type_match"] is False
    mismatch = [f for f in body["findings"] if f["signal"] == "extension_magic_mismatch"]
    assert mismatch and mismatch[0]["severity"] == "warning"


def test_scan_static_runs_all_sub_detectors(client):
    # Use a real appended_zip sample to make all five detectors potentially fire.
    import shutil

    if shutil.which("binwalk") is None:
        pytest.skip("binwalk system binary not installed in this environment")
    samples = sorted(Path("datasets/embedded").glob("appended_zip_*.jpg"))
    if not samples:
        pytest.skip("embedded set not generated")
    data = samples[0].read_bytes()
    r = client.post(
        "/api/scan/static",
        files={"file": (samples[0].name, data, "image/jpeg")},
    )
    assert r.status_code == 200
    body = r.json()
    signals = [f["signal"] for f in body["findings"]]
    assert "embedded_object" in signals, f"binwalk did not fire: signals={signals}"


def test_scan_combined_on_benign_image_flags_clean(client):
    samples = sorted(Path("datasets/benign/selected").glob("*.jpg"))
    if not samples:
        pytest.skip("benign set not present")
    data = samples[0].read_bytes()
    r = client.post(
        "/api/scan/combined",
        files={"file": (samples[0].name, data, "image/jpeg")},
    )
    assert r.status_code == 200
    body = r.json()
    # Should contain the mandatory top-level fields (acceptance criterion 3.5.5)
    assert "sha256" in body
    assert "magic_type" in body
    assert "type_match" in body
    # Benign image: no warning/critical findings
    assert not [f for f in body["findings"] if f["severity"] in ("warning", "critical")]


def test_scan_combined_on_appended_zip_flags_warning(client):
    samples = sorted(Path("datasets/embedded").glob("appended_zip_*.jpg"))
    if not samples:
        pytest.skip("embedded set not generated")
    data = samples[0].read_bytes()
    r = client.post(
        "/api/scan/combined",
        files={"file": (samples[0].name, data, "image/jpeg")},
    )
    body = r.json()
    warnings = [f for f in body["findings"] if f["severity"] in ("warning", "critical")]
    assert warnings, "combined pipeline should flag the appended_zip sample"


def test_scan_combined_on_png_custom_chunk_flags_unusual_chunk(client):
    samples = sorted(Path("datasets/embedded").glob("png_custom_chunk_*.png"))
    if not samples:
        pytest.skip("embedded set not generated")
    data = samples[0].read_bytes()
    r = client.post(
        "/api/scan/combined",
        files={"file": (samples[0].name, data, "image/png")},
    )
    body = r.json()
    unusual = [f for f in body["findings"] if f["signal"] == "unusual_chunk"]
    assert unusual
    assert any(f["evidence"]["chunk_type"] == "stGo" for f in unusual)


def test_scan_combined_on_exif_embed_flags_exif_inconsistency(client):
    samples = sorted(Path("datasets/embedded").glob("exif_embed_*.jpg"))
    if not samples:
        pytest.skip("embedded set not generated")
    data = samples[0].read_bytes()
    r = client.post(
        "/api/scan/combined",
        files={"file": (samples[0].name, data, "image/jpeg")},
    )
    body = r.json()
    exif = [f for f in body["findings"] if f["signal"] == "exif_inconsistency"]
    assert exif
    assert exif[0]["evidence"]["reason"] == "oversized_user_comment"


def test_dynamic_upload_requires_consent_header(client):
    files = {"file": ("cat.jpg", tiny_jpeg(), "image/jpeg")}
    r = client.post("/api/scan/dynamic/upload", files=files)
    assert r.status_code == 403
    body = r.json()
    assert "consent" in body["detail"].lower()


def test_dynamic_upload_accepts_consent_header(client):
    files = {"file": ("cat.jpg", tiny_jpeg(), "image/jpeg")}
    r = client.post(
        "/api/scan/dynamic/upload",
        files=files,
        headers={"X-VT-Upload-Consent": "true"},
    )
    # Without VT_API_KEY the handler returns a vt_unknown info finding,
    # not a 4xx. Both outcomes are acceptable here; we just assert it was
    # not rejected by the consent gate.
    assert r.status_code == 200


def test_dynamic_hash_only_returns_vt_finding(client):
    files = {"file": ("cat.jpg", tiny_jpeg(), "image/jpeg")}
    r = client.post("/api/scan/dynamic", files=files)
    assert r.status_code == 200
    body = r.json()
    signals = {f["signal"] for f in body["findings"]}
    # Either vt_unknown (no API key) or vt_reputation (with API key).
    assert signals & {"vt_unknown", "vt_reputation"}


def test_report_export_json_round_trip(client):
    files = {"file": ("cat.jpg", tiny_jpeg(), "image/jpeg")}
    r = client.post("/api/scan/combined", files=files)
    assert r.status_code == 200
    sha = r.json()["sha256"]

    rj = client.get(f"/api/report/{sha}/export", params={"format": "json"})
    assert rj.status_code == 200
    assert rj.headers["content-type"].startswith("application/json")
    body = json.loads(rj.content)
    assert body["sha256"] == sha


def test_report_export_csv_has_stable_headers(client):
    files = {"file": ("cat.jpg", tiny_jpeg(), "image/jpeg")}
    r = client.post("/api/scan/combined", files=files)
    sha = r.json()["sha256"]
    rc = client.get(f"/api/report/{sha}/export", params={"format": "csv"})
    assert rc.status_code == 200
    body = rc.content.decode()
    first_line = body.splitlines()[0]
    assert "sha256" in first_line
    assert "signal" in first_line
    assert "rationale" in first_line
    assert "reference" in first_line


def test_report_export_pdf_returns_pdf_bytes(client):
    files = {"file": ("cat.jpg", tiny_jpeg(), "image/jpeg")}
    r = client.post("/api/scan/combined", files=files)
    sha = r.json()["sha256"]
    rp = client.get(f"/api/report/{sha}/export", params={"format": "pdf"})
    assert rp.status_code == 200
    assert rp.headers["content-type"] == "application/pdf"
    assert rp.content.startswith(b"%PDF-")


def test_unknown_report_returns_404(client):
    r = client.get("/api/report/" + "0" * 64)
    assert r.status_code == 404


def test_empty_upload_rejected(client):
    files = {"file": ("empty.jpg", b"", "image/jpeg")}
    r = client.post("/api/scan/identity", files=files)
    assert r.status_code == 400
