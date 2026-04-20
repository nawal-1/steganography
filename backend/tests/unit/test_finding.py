"""Unit tests for the Finding Pydantic model."""
from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from backend.app.models.finding import Finding


def _valid_kwargs(**overrides):
    base = dict(
        pipeline="static",
        signal="entropy_anomaly",
        severity="warning",
        location="84320-90001",
        evidence={"local_entropy": 7.94, "file_mean": 6.12},
        rationale="Localized high entropy often indicates encrypted or compressed hidden data.",
        reference="Westfeld & Pfitzmann, 2000",
    )
    base.update(overrides)
    return base


def test_valid_finding_round_trips_through_json():
    f = Finding(**_valid_kwargs())
    payload = f.model_dump_json()
    restored = Finding.model_validate_json(payload)
    assert restored == f


def test_severity_must_be_info_warning_or_critical():
    with pytest.raises(ValidationError):
        Finding(**_valid_kwargs(severity="catastrophic"))


def test_pipeline_must_be_one_of_the_three():
    with pytest.raises(ValidationError):
        Finding(**_valid_kwargs(pipeline="mystery"))


def test_rationale_is_required_and_nonempty():
    with pytest.raises(ValidationError):
        Finding(**_valid_kwargs(rationale=""))


def test_reference_is_required_and_nonempty():
    with pytest.raises(ValidationError):
        Finding(**_valid_kwargs(reference=""))


def test_location_may_be_none_for_file_level_findings():
    f = Finding(**_valid_kwargs(location=None, signal="sha256"))
    assert f.location is None


def test_evidence_accepts_arbitrary_json_serialisable_dict():
    f = Finding(
        **_valid_kwargs(
            evidence={"nested": {"a": [1, 2, 3]}, "b": "string", "c": 3.14},
        )
    )
    # Ensure it serialises to valid JSON without coercion errors.
    json.loads(f.model_dump_json())


def test_from_ref_pulls_rationale_and_citation_from_references_module():
    # This helper is the ONLY sanctioned way for a detector to build a
    # Finding — it guarantees the explainability contract (proposal 3.5.7).
    f = Finding.from_ref(
        pipeline="static",
        signal="entropy_anomaly",
        severity="warning",
        location="84320-90001",
        evidence={"local_entropy": 7.94},
    )
    assert "entropy" in f.rationale.lower()
    assert f.reference  # populated from references.py, not hand-typed
