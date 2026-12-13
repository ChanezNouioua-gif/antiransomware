from __future__ import annotations
import pytest
from app.agents.nodes import respondar as responder_module
from app.agents import graph as graph_module
from app.agents.nodes import investigator as investigator_module
from app.agents.state import new_state
from app.config import Settings
from app.schemas import IncidentStatus, Severity, TriageResult, Verdict
from tests.fake_llm import FakeLLM
from tests.fixtures import incident_fixtures as fx


def _settings() -> Settings:
    return Settings(
        _env_file=None,
        llm_provider="groq",
        dry_run=True,
        llm_max_retries=0,
    )


def _triage(verdict: Verdict, confidence: float = 0.99) -> TriageResult:
    return TriageResult(
        verdict=verdict,
        confidence=confidence,
        severity=Severity.CRITICAL if verdict != Verdict.BENIGN else Severity.LOW,
        reasoning="Assessment from the test fixture.",
    )


def _disable_external_investigation_tools(monkeypatch) -> None:
    monkeypatch.setattr(
        investigator_module,
        "_collect_clamav",
        lambda _paths: {"status": "disabled", "results": []},
    )
    monkeypatch.setattr(
        investigator_module,
        "_collect_baseline",
        lambda _paths: {"status": "baseline_database_missing", "results": []},
    )


def test_graph_runs_triage_investigation_response_and_report(monkeypatch):
    _disable_external_investigation_tools(monkeypatch)

    # Simulate a process that has been verified as running.
    monkeypatch.setattr(
        responder_module,
        "_is_same_running_process",
        lambda _process: True,
    )

    llm = FakeLLM([
        _triage(Verdict.RANSOMWARE),
        fx.make_investigation(),
        fx.draft_for_full_incident(),
    ])

    workflow = graph_module.build_graph(llm=llm, settings=_settings())
    state = new_state(fx.make_alert())
    state["tenant_id"] = "company-uuid"
    result = workflow.invoke(state)

    assert llm.call_count == 3
    assert result["tenant_id"] == "company-uuid"
    assert result["triage"].verdict == Verdict.RANSOMWARE
    assert result["investigation"].verdict == Verdict.RANSOMWARE

    assert [a.action.value for a in result["proposed_actions"]] == [
        "suspend_process",
    ]

    assert result["status"] == IncidentStatus.RESPONDING
    assert result["report"] is not None

    assert {
        "triage_completed",
        "investigation_completed",
        "response_actions_proposed",
        "report_generated",
    } <= {entry.event for entry in result["audit_log"]}

    
def test_confident_benign_triage_skips_investigation_and_response():
    alert = fx.make_alert()
    alert = alert.model_copy(update={
        "signals": alert.signals.model_copy(update={
            "canary_triggered": False,
            "clamav_detections": [],
        }),
        "triggered_rules": ["mass_modification"],
    })
    benign_report = {
        "title": "Benign alert review",
        "incident_summary": "Alert a1b2c3d4e5f6 was raised for /sandbox/watched.",
        "detection_findings": "The alert recorded 120 modified files and no canary trigger.",
        "investigation_results": "Not provided: investigation was skipped after benign triage.",
        "threat_assessment": "Triage classified the alert as benign with 0.99 confidence.",
        "impact_assessment": "Not provided: impact was not assessed.",
        "recommendations": ["Review the alert classification if new evidence becomes available."],
    }
    llm = FakeLLM([_triage(Verdict.BENIGN), benign_report])
    workflow = graph_module.build_graph(llm=llm, settings=_settings())

    result = workflow.invoke(new_state(alert))
    events = {entry.event for entry in result["audit_log"]}

    assert result["status"] == IncidentStatus.FALSE_POSITIVE
    assert result["triage"].needs_investigation is False
    assert "investigation_completed" not in events
    assert "response_actions_proposed" not in events
    assert llm.call_count == 2


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(
            type("QuotaExceededError", (RuntimeError,), {"status_code": 429})(
                "provider quota exhausted"
            ),
            id="quota",
        ),
        pytest.param(TimeoutError("provider timed out"), id="timeout"),
        pytest.param(
            type("InvalidApiKeyError", (PermissionError,), {"status_code": 401})(
                "provider rejected credentials"
            ),
            id="invalid-key",
        ),
    ],
)
def test_triage_llm_failure_is_preserved_through_the_graph(monkeypatch, caplog, error):
    _disable_external_investigation_tools(monkeypatch)
    llm = FakeLLM([
        error,
        fx.make_investigation(),
        fx.draft_for_full_incident(),
    ])
    workflow = graph_module.build_graph(llm=llm, settings=_settings())

    result = workflow.invoke(new_state(fx.make_alert()))

    assert result["triage"].verdict == Verdict.UNKNOWN
    assert result["status"] != IncidentStatus.NEW
    assert result["investigation"] is not None
    assert result["report"] is not None
    assert f"triage_llm_failed: {type(error).__name__}" in result["error"]
    assert f"triage_failed: {type(error).__name__}" in {
        entry.event for entry in result["audit_log"]
    }
    triage_audit = next(entry for entry in result["audit_log"] if entry.event == "triage_completed")
    assert triage_audit.detail["llm_failed"] is True
    assert f"Triage LLM failed ({type(error).__name__}); continuing to investigation." in caplog.text
    assert str(error) not in caplog.text


def test_missing_triage_key_is_caught_inside_the_node(monkeypatch):
    _disable_external_investigation_tools(monkeypatch)
    settings = _settings()
    workflow = graph_module.build_graph(settings=settings)

    result = workflow.invoke(new_state(fx.make_alert()))

    assert result["triage"].verdict == Verdict.UNKNOWN
    assert result["triage"].needs_investigation is True
    assert result["investigation"] is not None
    assert result["report"] is not None
    assert result["status"] != IncidentStatus.NEW
    assert any(
        entry.event == "triage_failed: RuntimeError"
        for entry in result["audit_log"]
    )
