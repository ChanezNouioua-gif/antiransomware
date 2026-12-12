"""Read-only incident, dashboard, validation, report, and SSE endpoints."""

import asyncio
import re
import base64
import hashlib
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from cryptography.fernet import Fernet

from app.api.deps import get_event_broker, get_incident_store, get_tenant_id
from app.api.events import IncidentEventBroker
from app.api.serialization import incident_detail, incident_summary, overview_stats
from app.api.store import IncidentStore
from app.schemas import (
    IncidentDetail,
    IncidentReport,
    IncidentStatus,
    IncidentSummary,
    OverviewStats,
)

router = APIRouter()
IncidentStoreDependency = Annotated[IncidentStore, Depends(get_incident_store)]
EventBrokerDependency = Annotated[IncidentEventBroker, Depends(get_event_broker)]
TenantDependency = Annotated[str, Depends(get_tenant_id)]


class ActivationConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_min_severity: str = Field(default="medium", pattern=r"^(info|low|medium|high|critical)$")
    notifications: bool = True
    dry_run: bool = True

    @field_validator("dry_run")
    @classmethod
    def dry_run_must_be_true(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("dry_run must remain true.")
        return value


class ActivateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    config: ActivationConfig


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approved: bool
    reviewer: str = Field(min_length=1, max_length=120)
    comment: str | None = Field(default=None, max_length=1000)

    @field_validator("reviewer")
    @classmethod
    def reviewer_must_not_be_blank(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Reviewer must not be blank.")
        return normalized


def _validate_id(incident_id: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", incident_id):
        raise HTTPException(status_code=422, detail="Invalid incident identifier.")


@router.get("/health")
def health(request: Request) -> dict[str, object]:
    settings = request.app.state.settings
    providers = {
        "google": settings.google_api_key,
        "anthropic": settings.anthropic_api_key,
        "groq": settings.groq_api_key,
    }
    configured_agents = (
        (settings.triage_llm_provider, settings.triage_llm_model),
        (settings.investigator_llm_provider, settings.investigator_llm_model),
        (settings.reporter_llm_provider, settings.reporter_llm_model),
    )
    llm_ready = all(
        model.strip() and providers.get(provider.strip().lower()) is not None
        for provider, model in configured_agents
    )
    watcher_running = bool(request.app.state.watcher_running)
    uptime = max(0.0, __import__("time").monotonic() - request.app.state.started_at)
    return {
        "status": "ok" if watcher_running and llm_ready else "degraded",
        "uptime_seconds": int(uptime),
        "watcher": watcher_running,
        "llm": "ok" if llm_ready else "unavailable",
        "llm_provider": settings.triage_llm_provider,
        "dry_run": settings.dry_run,
        "database": "ok",
        "webhook_configured": bool(settings.core_base_url),
        "version": "1.0.0",
    }


@router.get("/config-schema")
def config_schema() -> dict:
    return ActivationConfig.model_json_schema()


def _encrypt_api_key(settings, api_key: str) -> str | None:
    if settings.agent_secret_key is None:
        if settings.core_base_url:
            raise HTTPException(
                status_code=503,
                detail="Webhook encryption is unavailable; configure AGENT_SECRET_KEY.",
            )
        return None
    secret = settings.agent_secret_key.get_secret_value().encode("utf-8")
    key = base64.urlsafe_b64encode(hashlib.sha256(secret).digest())
    return Fernet(key).encrypt(api_key.encode("utf-8")).decode("ascii")


@router.post("/tenant/activate")
def activate_tenant(
    body: ActivateRequest,
    request: Request,
    store: IncidentStoreDependency,
    authorization: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None, alias="X-Tenant-Id"),
) -> dict:
    if not x_tenant_id:
        raise HTTPException(status_code=401, detail="Tenant identification is required.")
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Bearer authentication is required.")
    api_key = authorization[7:].strip()
    if not api_key:
        raise HTTPException(status_code=401, detail="Bearer authentication is required.")
    tenant_id = x_tenant_id.strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", tenant_id):
        raise HTTPException(status_code=422, detail="Invalid tenant identifier.")
    encrypted = _encrypt_api_key(request.app.state.settings, api_key)
    store.activate_tenant(tenant_id, api_key, encrypted, body.config.model_dump())
    return {"activated": True}


@router.post("/tenant/deactivate")
def deactivate_tenant(
    request: Request,
    store: IncidentStoreDependency,
    tenant_id: TenantDependency,
) -> dict:
    store.deactivate_tenant(tenant_id)
    return {"deactivated": True, "data_purged": True}


@router.get("/tenant/{tenant_id}/status")
def tenant_status(
    tenant_id: str,
    store: IncidentStoreDependency,
    authenticated_tenant: TenantDependency,
) -> dict:
    if tenant_id != authenticated_tenant:
        return {"state": "not_activated"}
    return {"state": store.tenant_status(authenticated_tenant)}


@router.get("/incidents", response_model=list[IncidentSummary])
def list_incidents(
    store: IncidentStoreDependency,
    request: Request,
    tenant_id: TenantDependency,
    status: IncidentStatus | None = Query(default=None),
) -> list[IncidentSummary]:
    settings = request.app.state.settings
    states = store.list(status.value if status else None, tenant_id)
    return [incident_summary(state, settings) for state in states]


@router.get("/incidents/{incident_id}", response_model=IncidentDetail)
def get_incident(
    incident_id: str,
    request: Request,
    store: IncidentStoreDependency,
    tenant_id: TenantDependency,
) -> IncidentDetail:
    _validate_id(incident_id)
    state = store.get(incident_id, tenant_id)
    if state is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return incident_detail(state, request.app.state.settings)


@router.get("/overview", response_model=OverviewStats)
def get_overview(
    store: IncidentStoreDependency,
    request: Request,
    tenant_id: TenantDependency,
) -> OverviewStats:
    return overview_stats(store.list(tenant_id=tenant_id), request.app.state.settings)


@router.get("/validations", response_model=list[IncidentSummary])
def list_validations(
    store: IncidentStoreDependency,
    request: Request,
    tenant_id: TenantDependency,
) -> list[IncidentSummary]:
    settings = request.app.state.settings
    states = store.list(IncidentStatus.AWAITING_APPROVAL.value, tenant_id)
    return [incident_summary(state, settings) for state in states]


@router.get("/reports", response_model=list[IncidentReport])
def list_reports(
    store: IncidentStoreDependency,
    request: Request,
    tenant_id: TenantDependency,
) -> list[IncidentReport]:
    reports = []
    for state in store.list(tenant_id=tenant_id):
        detail = incident_detail(state, request.app.state.settings)
        if detail.report is not None:
            reports.append(detail.report)
    return reports


@router.get("/reports/{incident_id}", response_model=IncidentReport)
def get_report(
    incident_id: str,
    request: Request,
    store: IncidentStoreDependency,
    tenant_id: TenantDependency,
) -> IncidentReport:
    _validate_id(incident_id)
    state = store.get(incident_id, tenant_id)
    if state is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    detail = incident_detail(state, request.app.state.settings)
    if detail.report is None:
        raise HTTPException(status_code=404, detail="Report not available.")
    return detail.report


@router.post("/incidents/{incident_id}/approve", response_model=IncidentDetail)
def approve_incident(
    incident_id: str,
    _body: ApprovalRequest,
    store: IncidentStoreDependency,
    tenant_id: TenantDependency,
) -> IncidentDetail:
    _validate_id(incident_id)
    state = store.get(incident_id, tenant_id)
    if state is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    if state.get("status") != IncidentStatus.AWAITING_APPROVAL.value:
        raise HTTPException(
            status_code=409,
            detail="No action is waiting for validation for this incident.",
        )
    raise HTTPException(
        status_code=501,
        detail="Human approval is not implemented by the current workflow; no action was taken.",
    )


@router.get("/stream")
async def incident_stream(
    request: Request,
    broker: EventBrokerDependency,
    tenant_id: TenantDependency,
) -> StreamingResponse:
    queue = broker.subscribe(tenant_id)

    async def events() -> AsyncIterator[str]:
        try:
            yield "retry: 3000\n\n"
            while not await request.is_disconnected():
                try:
                    summary = await asyncio.wait_for(queue.get(), timeout=15)
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
                    continue
                yield f"event: incident\ndata: {summary.model_dump_json()}\n\n"
        finally:
            broker.unsubscribe(queue, tenant_id)

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )