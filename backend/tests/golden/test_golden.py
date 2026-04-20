"""Golden-file tests — verify the Combined pipeline produces deterministic
output on pinned reference samples (acceptance criterion 3.5.8)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

GOLDEN_DIR = Path(__file__).parent
DATASETS = Path(__file__).resolve().parents[3] / "datasets"

GOLDEN_CASES = [
    ("benign_00001", DATASETS / "benign" / "selected" / "00001.jpg"),
    ("benign_00010", DATASETS / "benign" / "selected" / "00010.jpg"),
    ("benign_00050", DATASETS / "benign" / "selected" / "00050.jpg"),
    ("appended_zip", DATASETS / "embedded" / "appended_zip_000_00126.jpg"),
    ("exif_embed", DATASETS / "embedded" / "exif_embed_000_00970.jpg"),
    ("png_custom_chunk", DATASETS / "embedded" / "png_custom_chunk_000_00101.png"),
    ("lsb_stegano", DATASETS / "embedded" / "lsb_stegano_000_00790.png"),
]


def _normalize(report: dict) -> dict:
    """Strip fields that vary between runs (timestamps, wall times)."""
    r = dict(report)
    r["created_at"] = "NORMALIZED"
    return r


@pytest.mark.parametrize("name,file_path", GOLDEN_CASES, ids=[c[0] for c in GOLDEN_CASES])
def test_golden_report_matches(name: str, file_path: Path):
    import asyncio
    from backend.app.pipelines.combined.combined import run_combined

    golden_path = GOLDEN_DIR / f"{name}.json"
    if not golden_path.exists():
        pytest.skip(f"golden file {golden_path} not found")
    if not file_path.exists():
        pytest.skip(f"dataset file {file_path} not found")

    expected = json.loads(golden_path.read_text())

    data = file_path.read_bytes()
    report = asyncio.run(run_combined(data, file_path.name))
    actual = report.model_dump(mode="json")

    # Normalize timestamps
    expected_norm = _normalize(expected)
    actual_norm = _normalize(actual)

    # Compare structural fields
    assert actual_norm["sha256"] == expected_norm["sha256"], "sha256 mismatch"
    assert actual_norm["magic_type"] == expected_norm["magic_type"], "magic_type mismatch"
    assert actual_norm["type_match"] == expected_norm["type_match"], "type_match mismatch"
    assert len(actual_norm["findings"]) == len(expected_norm["findings"]), (
        f"findings count: expected {len(expected_norm['findings'])}, got {len(actual_norm['findings'])}"
    )

    # Compare each finding's signal + severity (evidence may have minor float diffs)
    for i, (act, exp) in enumerate(zip(actual_norm["findings"], expected_norm["findings"])):
        assert act["signal"] == exp["signal"], f"finding[{i}] signal mismatch: {act['signal']} vs {exp['signal']}"
        assert act["severity"] == exp["severity"], f"finding[{i}] severity mismatch"
        assert act["pipeline"] == exp["pipeline"], f"finding[{i}] pipeline mismatch"
