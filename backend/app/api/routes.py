"""Read-only incident, dashboard, validation, report, and SSE endpoints."""

import asyncio
import re
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.api.deps import get_event_broker, get_incident_store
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
def health(request: Request) -> dict[str, str | bool]:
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
    return {
        "status": "ok" if watcher_running and llm_ready else "degraded",
        "watcher": watcher_running,
        "llm": "ok" if llm_ready else "unavailable",
        "llm_provider": settings.triage_llm_provider,
        "dry_run": settings.dry_run,
    }


@router.get("/incidents", response_model=list[IncidentSummary])
def list_incidents(
    store: IncidentStoreDependency,
    request: Request,
    status: IncidentStatus | None = Query(default=None),
) -> list[IncidentSummary]:
    settings = request.app.state.settings
    states = store.list(status.value if status else None)
    return [incident_summary(state, settings) for state in states]


@router.get("/incidents/{incident_id}", response_model=IncidentDetail)
def get_incident(
    incident_id: str,
    request: Request,
    store: IncidentStoreDependency,
) -> IncidentDetail:
    _validate_id(incident_id)
    state = store.get(incident_id)
    if state is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return incident_detail(state, request.app.state.settings)


@router.get("/overview", response_model=OverviewStats)
def get_overview(
    store: IncidentStoreDependency,
    request: Request,
) -> OverviewStats:
    return overview_stats(store.list(), request.app.state.settings)


@router.get("/validations", response_model=list[IncidentSummary])
def list_validations(
    store: IncidentStoreDependency,
    request: Request,
) -> list[IncidentSummary]:
    settings = request.app.state.settings
    states = store.list(IncidentStatus.AWAITING_APPROVAL.value)
    return [incident_summary(state, settings) for state in states]


@router.get("/reports", response_model=list[IncidentReport])
def list_reports(
    store: IncidentStoreDependency,
    request: Request,
) -> list[IncidentReport]:
    reports = []
    for state in store.list():
        detail = incident_detail(state, request.app.state.settings)
        if detail.report is not None:
            reports.append(detail.report)
    return reports


@router.get("/reports/{incident_id}", response_model=IncidentReport)
def get_report(
    incident_id: str,
    request: Request,
    store: IncidentStoreDependency,
) -> IncidentReport:
    _validate_id(incident_id)
    state = store.get(incident_id)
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
) -> IncidentDetail:
    _validate_id(incident_id)
    state = store.get(incident_id)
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
) -> StreamingResponse:
    queue = broker.subscribe()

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
            broker.unsubscribe(queue)

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )