import pytest

from app.agents.nodes import investigator as investigator_module
from app.schemas.analysis import Finding, InvestigationResult
from app.schemas.enums import Verdict


@pytest.fixture
def fake_state():
    return {
        "incident_id": "TEST-001",
        "alert": {
            "id": "TEST-001",
            "sample_events": [
                {
                    "path": "sandbox/test_document.txt",
                    "dest_path": None,
                }
            ],
        },
        "triage": None,
    }


@pytest.fixture
def fake_result():
    return InvestigationResult(
        verdict=list(Verdict)[0],
        confidence=0.85,
        findings=[],
        mitre_techniques=[],
        summary="Test investigation completed successfully.",
    )


@pytest.fixture
def fake_evidence():
    return {
        "alert": {
            "triggered_rules": ["mass_modification", "high_entropy"],
            "signals": {
                "canary_triggered": False,
                "files_modified": 10,
            },
        },
        "event_paths": ["sandbox/test_document.txt"],
        "clamav": {"status": "completed", "results": []},
        "baseline": {"status": "completed", "results": []},
    }


def test_empty_llm_findings_get_evidence_fallback(
    monkeypatch, fake_state, fake_result, fake_evidence
):
    monkeypatch.setattr(
        investigator_module,
        "_prepare_evidence",
        lambda *args: fake_evidence,
    )
    monkeypatch.setattr(
        investigator_module,
        "_llm_result",
        lambda *args, **kwargs: fake_result,
    )

    result = investigator_module.investigator_node(fake_state)

    assert "investigation" in result

    investigation = result["investigation"]

    assert isinstance(investigation, InvestigationResult)
    assert len(investigation.findings) == 1
    assert investigation.findings[0].tool == "evidence_collection"
    assert investigation.findings[0].evidence["triggered_rules"] == [
        "mass_modification",
        "high_entropy",
    ]
    assert investigation.summary == fake_result.summary


def test_existing_llm_findings_are_preserved(
    monkeypatch, fake_state, fake_result, fake_evidence
):
    existing_finding = Finding(
        tool="custom_analysis",
        summary="Observed suspicious file activity.",
        evidence={"files_modified": 10},
    )

    result_with_finding = fake_result.model_copy(
        update={"findings": [existing_finding]}
    )

    monkeypatch.setattr(
        investigator_module,
        "_prepare_evidence",
        lambda *args: fake_evidence,
    )
    monkeypatch.setattr(
        investigator_module,
        "_llm_result",
        lambda *args, **kwargs: result_with_finding,
    )

    result = investigator_module.investigator_node(fake_state)

    investigation = result["investigation"]

    assert len(investigation.findings) == 1
    assert investigation.findings[0].tool == "custom_analysis"
    assert investigation.findings[0].summary == (
        "Observed suspicious file activity."
    )


def test_llm_failure_uses_deterministic_fallback(
    monkeypatch, fake_state, fake_evidence
):
    monkeypatch.setattr(
        investigator_module,
        "_prepare_evidence",
        lambda *args: fake_evidence,
    )

    def raise_llm_error(*args, **kwargs):
        raise RuntimeError("Simulated API failure")

    monkeypatch.setattr(
        investigator_module,
        "_llm_result",
        raise_llm_error,
    )

    result = investigator_module.investigator_node(fake_state)

    assert "investigation" in result

    investigation = result["investigation"]

    assert isinstance(investigation, InvestigationResult)
    assert any(
        finding.tool == "deterministic_fallback"
        for finding in investigation.findings
    )
    assert any(
        finding.tool == "evidence_collection"
        for finding in investigation.findings
    )
