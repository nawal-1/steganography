"""Unit tests for the Report Pydantic model."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from backend.app.models.finding import Finding
from backend.app.models.report import Report


def _finding(severity="info", signal="sha256", pipeline="identity"):
    return Finding(
        pipeline=pipeline,
        signal=signal,
        severity=severity,
        location=None,
        evidence={},
        rationale="This finding exists to test severity aggregation logic.",
        reference="Test citation, 2025",
    )


def _valid_kwargs(**overrides):
    base = dict(
        sha256="a" * 64,
        filename="cat.png",
        magic_type="image/png",
        type_match=True,
        findings=[_finding()],
        summary="1 info finding",
        created_at=datetime.now(timezone.utc),
    )
    base.update(overrides)
    return base


def test_valid_report_round_trips_through_json():
    r = Report(**_valid_kwargs())
    restored = Report.model_validate_json(r.model_dump_json())
    assert restored.sha256 == r.sha256
    assert restored.type_match is True
    assert len(restored.findings) == 1


def test_sha256_must_be_64_hex_chars():
    with pytest.raises(Exception):
        Report(**_valid_kwargs(sha256="not-a-hash"))


def test_type_match_is_a_required_bool_field():
    # Acceptance criterion 3.5.5: the log must contain type_match.
    r = Report(**_valid_kwargs(type_match=False))
    dumped = r.model_dump()
    assert "type_match" in dumped and dumped["type_match"] is False


def test_magic_type_field_is_present_in_log():
    # Acceptance criterion 3.5.5: log must contain detected magic_type.
    r = Report(**_valid_kwargs(magic_type="image/jpeg"))
    assert "magic_type" in r.model_dump()


def test_is_flagged_true_when_any_finding_is_warning_or_critical():
    r = Report(
        **_valid_kwargs(
            findings=[_finding(severity="info"), _finding(severity="warning")]
        )
    )
    assert r.is_flagged() is True


def test_is_flagged_false_when_all_findings_are_info():
    r = Report(
        **_valid_kwargs(
            findings=[_finding(severity="info"), _finding(severity="info")]
        )
    )
    assert r.is_flagged() is False


def test_is_flagged_false_when_findings_is_empty():
    r = Report(**_valid_kwargs(findings=[]))
    assert r.is_flagged() is False


def test_severity_score_uses_weighting_info_1_warning_3_critical_5():
    r = Report(
        **_valid_kwargs(
            findings=[
                _finding(severity="info"),
                _finding(severity="warning"),
                _finding(severity="critical"),
            ]
        )
    )
    # info(1) + warning(3) + critical(5) = 9
    assert r.severity_score() == 9


def test_overall_severity_is_max_of_findings():
    r = Report(
        **_valid_kwargs(
            findings=[
                _finding(severity="info"),
                _finding(severity="warning"),
            ]
        )
    )
    assert r.overall_severity() == "warning"


def test_overall_severity_is_info_for_empty_findings():
    r = Report(**_valid_kwargs(findings=[]))
    assert r.overall_severity() == "info"
