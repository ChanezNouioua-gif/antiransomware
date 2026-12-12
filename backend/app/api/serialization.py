"""Convert persisted workflow state into the stable public API views."""

import json
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

from app.config import Settings
from pydantic import BaseModel
from app.schemas import (
    Alert,
    IncidentDetail,
    IncidentStatus,
    IncidentSummary,
    OverviewStats,
    Severity,
    Verdict,
)


def _json_default(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    raise TypeError(f"Unsupported incident state value: {type(value).__name__}")


def _public_state(state: dict[str, Any], settings: Settings) -> dict[str, Any]:
    public = json.loads(json.dumps(state, default=_json_default, separators=(",", ":")))
    roots: set[str] = set()
    for configured_root in settings.watched_paths:
        try:
            root = Path(configured_root)
            roots.update((str(root), str(root.resolve()), root.as_posix()))
        except OSError:
            roots.add(str(configured_root))

    replacements = sorted(
        {
            variant
            for root in roots
            for variant in (root, root.replace("\\", "/"))
            if variant
        },
        key=len,
        reverse=True,
    )

    def redact(value: Any) -> Any:
        if isinstance(value, dict):
            return {key: redact(item) for key, item in value.items()}
        if isinstance(value, list):
            return [redact(item) for item in value]
        if isinstance(value, str):
            for root in replacements:
                value = value.replace(root, "[watched]")
            return value
        return value

    public = redact(public)
    process = (public.get("alert") or {}).get("process")
    if process:
        executable = process.get("exe")
        if executable:
            process["exe"] = executable.replace("\\", "/").rsplit("/", 1)[-1]
        process["cmdline"] = []
    return public


def incident_detail(state: dict[str, Any], settings: Settings) -> IncidentDetail:
    public = _public_state(state, settings)
    summary = incident_summary(public, settings)
    return IncidentDetail.model_validate({**summary.model_dump(), **public})


def incident_summary(state: dict[str, Any], settings: Settings) -> IncidentSummary:
    public = _public_state(state, settings)
    alert = Alert.model_validate(public["alert"])
    triage = public.get("triage") or {}
    investigation = public.get("investigation") or {}
    process = alert.process
    status = IncidentStatus(public.get("status", IncidentStatus.NEW.value))
    severity = triage.get("severity") or alert.severity_hint
    verdict = investigation.get("verdict") or triage.get("verdict")
    return IncidentSummary(
        incident_id=public["incident_id"],
        tenant_id=state.get("tenant_id") or "unassigned",
        created_at=alert.created_at,
        status=status,
        severity=Severity(severity) if severity else None,
        verdict=Verdict(verdict) if verdict else None,
        process_name=process.name if process else None,
        watched_path=alert.watched_path,
    )


def overview_stats(states: list[dict[str, Any]], settings: Settings) -> OverviewStats:
    summaries = [incident_summary(state, settings) for state in states]
    closed_statuses = {
        IncidentStatus.RESOLVED,
        IncidentStatus.FALSE_POSITIVE,
    }
    by_severity = {severity: 0 for severity in Severity}
    for summary in summaries:
        if summary.severity is not None:
            by_severity[summary.severity] += 1
    return OverviewStats(
        total_incidents=len(summaries),
        active_incidents=sum(item.status not in closed_statuses for item in summaries),
        closed_incidents=sum(item.status in closed_statuses for item in summaries),
        awaiting_approval=sum(
            item.status == IncidentStatus.AWAITING_APPROVAL for item in summaries
        ),
        by_severity=by_severity,
    )
