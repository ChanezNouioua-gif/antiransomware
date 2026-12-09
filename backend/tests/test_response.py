import pytest
import os
import psutil
import app.agents.nodes.respondar as responder
from datetime import datetime, timezone

from app.agents.nodes.respondar import response_agent

from app.agents.state import new_state

from app.schemas.alert import (
    Alert,
    ProcessInfo,
    DetectionSignals,
)

from app.schemas.analysis import InvestigationResult

from app.schemas.enums import (
    ActionType,
    IncidentStatus,
    Verdict,
)

from app.schemas.response import ProposedAction


def create_alert(
    process=True,
    reflex_action=None,
    create_time=None,

):
    now = datetime.now(timezone.utc)

    return Alert(
        window_start=now,
        window_end=now,
        watched_path="./sandbox/watched",
        process=(
            ProcessInfo(
                pid=4521,
                name="suspicious.exe",
                exe="/tmp/suspicious.exe",
                create_time=create_time,
            )
            if process
            else None
        ),
        signals=DetectionSignals(),
        reflex_action=reflex_action,
        #create_time=None,
    )


def create_state(
    verdict,
    process=True,
    reflex_action=None,
    create_time=None,
):

    alert = create_alert(
    process=process,
    reflex_action=reflex_action,
    create_time=create_time,
)

    state = new_state(alert)

    state["investigation"] = InvestigationResult(
        verdict=verdict,
        confidence=0.98,
        findings=[],
        mitre_techniques=[],
        summary="Test investigation",
    )

    return state


def test_ransomware_response(monkeypatch):
    state = create_state(
        Verdict.RANSOMWARE,
        create_time=1234567890.0,
    )

    monkeypatch.setattr(
        responder,
        "_is_same_running_process",
        lambda process: True,
    )

    result = response_agent(state)

    actions = result["proposed_actions"]

    assert len(actions) == 1
    assert actions[0].action == ActionType.SUSPEND_PROCESS
    assert result["status"] == IncidentStatus.RESPONDING


def test_suspicious_activity(monkeypatch):
    state = create_state(
        Verdict.SUSPICIOUS,
        create_time=1234567890.0,
    )

    monkeypatch.setattr(
        responder,
        "_is_same_running_process",
        lambda process: True,
    )

    result = response_agent(state)

    actions = result["proposed_actions"]

    assert len(actions) == 1
    assert actions[0].action == ActionType.SUSPEND_PROCESS
    assert result["status"] == IncidentStatus.RESPONDING
def test_benign_activity():

    state = create_state(Verdict.BENIGN)

    result = response_agent(state)

    assert result["proposed_actions"][0].action == ActionType.NO_ACTION


def test_unknown_activity():

    state = create_state(Verdict.UNKNOWN)

    result = response_agent(state)

    assert result["proposed_actions"][0].action == ActionType.NO_ACTION


def test_already_suspended_process():

    state = create_state(
        Verdict.RANSOMWARE,
        reflex_action=ActionType.SUSPEND_PROCESS,
    )

    result = response_agent(state)

    actions = result["proposed_actions"]

    action_types = [a.action for a in actions]

    assert ActionType.SUSPEND_PROCESS not in action_types


def test_missing_investigation():

    alert = create_alert()

    state = new_state(alert)

    result = response_agent(state)

    assert result["status"] == IncidentStatus.FAILED
    assert result["error"] is not None

def test_ransomware_without_process():

    state = create_state(
        Verdict.RANSOMWARE,
        process=False,
    )

    result = response_agent(state)

    actions = result["proposed_actions"]

    assert len(actions) == 1
    assert actions[0].action == ActionType.NO_ACTION


def test_response_audit_log():

    state = create_state(Verdict.SUSPICIOUS)

    result = response_agent(state)

    audit_entries = result["audit_log"]

    assert len(audit_entries) == 1

    entry = audit_entries[0]

    assert entry.actor == "responder"
    assert entry.event == "response_actions_proposed"
    assert "actions" in entry.detail


def test_response_only_proposes_actions():

    state = create_state(Verdict.RANSOMWARE)

    result = response_agent(state)

    assert "action_results" not in result

    assert all(
        isinstance(action, ProposedAction)
        for action in result["proposed_actions"]
    )

def test_ransomware_without_process_requires_manual_intervention():
    state = create_state(Verdict.RANSOMWARE, process=False)

    result = response_agent(state)

    assert len(result["proposed_actions"]) == 1
    assert result["proposed_actions"][0].action == ActionType.NO_ACTION
    assert result["status"] == IncidentStatus.NEEDS_MANUAL_INTERVENTION
    assert "Manual investigation" in result["proposed_actions"][0].rationale  


def test_ransomware_with_verified_running_process(monkeypatch):
    state = create_state(
        Verdict.RANSOMWARE,
        create_time=1234567890.0,
    )

    monkeypatch.setattr(
        responder,
        "_is_same_running_process",
        lambda process: True,
    )

    result = response_agent(state)

    actions = result["proposed_actions"]

    assert len(actions) == 1
    assert actions[0].action == ActionType.SUSPEND_PROCESS
    assert actions[0].target == "4521"
    assert result["status"] == IncidentStatus.RESPONDING


def test_ransomware_with_exited_process():
    state = create_state(
        Verdict.RANSOMWARE,
        create_time=1234567890.0,
    )

    result = response_agent(state)

    actions = result["proposed_actions"]

    assert len(actions) == 1
    assert actions[0].action == ActionType.NO_ACTION
    assert result["status"] == IncidentStatus.NEEDS_MANUAL_INTERVENTION




      