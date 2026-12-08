"""Incidents factices construits avec les VRAIS schémas (développement et tests uniquement)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.agents.nodes.reporter import ReportDraft
from app.agents.state import IncidentState, new_state
from app.schemas import (
    ActionResult, Alert, ApprovalDecision, AuditEntry, DetectionSignals, FileEventRecord, Finding,
    IncidentStatus, InvestigationResult, ProcessInfo, ProposedAction, Severity, TriageResult, Verdict,
)
from app.schemas.enums import ActionType

T0 = datetime(2026, 11, 25, 10, 0, 0, tzinfo=timezone.utc)


def make_alert(**over) -> Alert:
    events = [
        FileEventRecord(
            timestamp=T0 + timedelta(seconds=i), event_type="moved",
            path=f"/sandbox/watched/docs/file_{i}.docx",
            dest_path=f"/sandbox/watched/docs/file_{i}.docx.locked", entropy=7.9,
        )
        for i in range(3)
    ]
    data = dict(
        id="a1b2c3d4e5f6",
        created_at=T0 + timedelta(seconds=5),
        window_start=T0,
        window_end=T0 + timedelta(seconds=5),
        watched_path="/sandbox/watched",
        process=ProcessInfo(pid=4242, name="encryptor.exe", exe="/sandbox/bin/encryptor.exe",
                            cmdline=["encryptor.exe", "--target", "/sandbox/watched"], username="victim", parent_pid=1000),
        signals=DetectionSignals(
            files_modified=120, files_renamed=118, files_deleted=0, distinct_extensions=3, new_extensions=[".locked"],
            mean_entropy=7.92, entropy_delta=3.4, write_rate_per_sec=41.5, canary_triggered=True,
            baseline_mismatches=87, clamav_detections=[], extension_mismatch_count=95,
        ),
        severity_hint=Severity.HIGH,
        triggered_rules=["mass_modification", "high_entropy", "canary_touched"],
        sample_events=events,
        reflex_action=None,
    )
    data.update(over)
    return Alert(**data)


def make_triage(**over) -> TriageResult:
    data = dict(verdict=Verdict.RANSOMWARE, confidence=0.93, severity=Severity.CRITICAL,
                reasoning="Mass modification with near-maximal entropy and a touched canary.")
    data.update(over)
    return TriageResult(**data)


def make_investigation(**over) -> InvestigationResult:
    data = dict(
        verdict=Verdict.RANSOMWARE, confidence=0.95,
        findings=[
            Finding(tool="entropy_check", summary="Sampled files show near-maximal entropy.", evidence={"mean_entropy": 7.92}),
            Finding(tool="canary_check", summary="A canary file was modified.", evidence={"canary": "_documents_importants.txt"}),
        ],
        mitre_techniques=["T1486"],
        summary="Behaviour matches file encryption for impact by the process encryptor.exe.",
    )
    data.update(over)
    return InvestigationResult(**data)


def full_incident_state(*, dry_run_results: bool = True) -> IncidentState:
    """Incident complet : triage, investigation, action destructrice approuvée, résultat journalisé."""
    state = new_state(make_alert())
    state.update(
        status=IncidentStatus.REPORTING,
        triage=make_triage(),
        investigation=make_investigation(),
        proposed_actions=[ProposedAction(action=ActionType.KILL_PROCESS, target="4242", rationale="Stop the encrypting process.")],
        approval=ApprovalDecision(approved=True, reviewer="analyst1", comment="Confirmed on the dashboard.",
                                  decided_at=T0 + timedelta(seconds=60)),
        action_results=[ActionResult(
            action=ActionType.KILL_PROCESS, target="4242", success=True, dry_run=dry_run_results,
            detail="[dry-run] would kill pid 4242" if dry_run_results else "process terminated",
            executed_at=T0 + timedelta(seconds=61))],
    )
    state["audit_log"] = state["audit_log"] + [
        AuditEntry(timestamp=T0 + timedelta(seconds=10), actor="triage", event="triage_done", detail={"verdict": "ransomware"}),
        AuditEntry(timestamp=T0 + timedelta(seconds=30), actor="investigator", event="investigation_done"),
    ]
    return state


def minimal_state() -> IncidentState:
    """Seulement l'alerte : ni triage, ni investigation, ni action."""
    return new_state(make_alert())


def rejected_state() -> IncidentState:
    state = full_incident_state()
    state["approval"] = ApprovalDecision(approved=False, reviewer="analyst2", comment="Looks like a backup job.",
                                         decided_at=T0 + timedelta(seconds=60))
    state["action_results"] = []
    return state


def pending_approval_state() -> IncidentState:
    state = full_incident_state()
    del state["approval"]
    state["action_results"] = []
    state["status"] = IncidentStatus.AWAITING_APPROVAL
    return state


def draft_for_full_incident(**over) -> ReportDraft:
    """Brouillon LLM conforme aux preuves de full_incident_state()."""
    data = dict(
        title="Ransomware-like encryption detected on /sandbox/watched",
        incident_summary=("The monitor raised alert a1b2c3d4e5f6 for /sandbox/watched after the rules mass_modification, "
                          "high_entropy and canary_touched fired within a 5 second window."),
        detection_findings=("The window contained 120 modified and 118 renamed files with a mean entropy of 7.92 and a write "
                            "rate of 41.5 per second. The new extension `.locked` appeared, a canary file was touched and "
                            "87 baseline mismatches were recorded."),
        investigation_results=("The investigation reported ransomware with a confidence of 0.95 and mapped the behaviour to "
                               "T1486, attributing it to `encryptor.exe`."),
        threat_assessment=("Triage concluded ransomware with a confidence of 0.93 and critical severity; the investigation "
                           "reached the same verdict. Process `encryptor.exe` (PID 4242) was identified."),
        impact_assessment=("At least 120 files were affected according to the counters. Data exposure and business impact "
                           "were not assessed and are not provided."),
        recommendations=[
            "Confirm containment of the host according to your incident-response procedure.",
            "Preserve logs and sampled evidence before cleanup.",
            "Verify backup integrity before any restoration.",
        ],
    )
    data.update(over)
    return ReportDraft(**data)