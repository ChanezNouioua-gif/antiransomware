import pytest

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
            )
            if process
            else None
        ),
        signals=DetectionSignals(),
        reflex_action=reflex_action,
    )


def create_state(verdict, process=True, reflex_action=None):

    alert = create_alert(
        process=process,
        reflex_action=reflex_action,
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


def test_ransomware_response():

    state = create_state(Verdict.RANSOMWARE)

    result = response_agent(state)

    actions = result["proposed_actions"]

    action_types = [a.action for a in actions]

    assert ActionType.SUSPEND_PROCESS in action_types
    assert ActionType.QUARANTINE_BINARY in action_types

    quarantine = next(
        a for a in actions
        if a.action == ActionType.QUARANTINE_BINARY
    )

    assert quarantine.requires_approval is True
    assert quarantine.destructive is True

    assert result["status"] == IncidentStatus.AWAITING_APPROVAL


def test_suspicious_activity():

    state = create_state(Verdict.SUSPICIOUS)

    result = response_agent(state)

    actions = result["proposed_actions"]

    assert actions[0].action == ActionType.SUSPEND_PROCESS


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