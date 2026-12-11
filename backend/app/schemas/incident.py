"""Entrées d'audit et vue résumée d'un incident (utilisée par l'API)."""

from datetime import datetime

from pydantic import BaseModel, Field

from app.schemas.alert import utcnow
from app.schemas.alert import Alert
from app.schemas.analysis import InvestigationResult, TriageResult
from app.schemas.enums import IncidentStatus, Severity, Verdict
from app.schemas.report import IncidentReport
from app.schemas.response import ActionResult, ApprovalDecision, ProposedAction


class AuditEntry(BaseModel):
    """Journal d'audit : qui a fait quoi, quand (agent, monitor, humain)."""

    timestamp: datetime = Field(default_factory=utcnow)
    actor: str  # "monitor" | "triage" | "investigator" | "responder" | "reporter" | "human:<nom>"
    event: str
    detail: dict = Field(default_factory=dict)


class IncidentSummary(BaseModel):
    incident_id: str
    tenant_id: str | None = None
    created_at: datetime
    status: IncidentStatus
    severity: Severity | None = None
    verdict: Verdict | None = None
    process_name: str | None = None
    watched_path: str


class IncidentDetail(IncidentSummary):
    alert: Alert
    triage: TriageResult | None = None
    investigation: InvestigationResult | None = None
    proposed_actions: list[ProposedAction] = Field(default_factory=list)
    approval: ApprovalDecision | None = None
    action_results: list[ActionResult] = Field(default_factory=list)
    report: IncidentReport | None = None
    audit_log: list[AuditEntry] = Field(default_factory=list)
    error: str | None = None


class OverviewStats(BaseModel):
    total_incidents: int
    active_incidents: int
    closed_incidents: int
    awaiting_approval: int
    by_severity: dict[Severity, int]
