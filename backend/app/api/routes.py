"""Read-only incident, dashboard, validation, report, and SSE endpoints."""

import asyncio
import re
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from typing import Any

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


class TenantActivationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    config: dict[str, Any] = Field(default_factory=dict)


def _envelope_error(status_code: int, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"status": "error", "data": None, "error": message},
    )


def _tenant_scope(
    request: Request,
    authorization: str | None,
    tenant_id: str | None,
) -> str | None:
    if tenant_id is None:
        return None
    tenant_store = request.app.state.tenant_store
    if not tenant_store.verify(tenant_id, authorization):
        raise HTTPException(status_code=403, detail="Invalid tenant credentials.")
    return tenant_id


def _validate_id(incident_id: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", incident_id):
        raise HTTPException(status_code=422, detail="Invalid incident identifier.")


@router.get("/health")
def health(request: Request) -> dict:
    from app.main import uptime_seconds

    return {
        "status": "ok",
        "data": {
            "uptime_seconds": uptime_seconds(),
            "agent": "anti-ransomware",
        },
        "error": None,
    }


@router.get("/incidents", response_model=list[IncidentSummary])
def list_incidents(
    store: IncidentStoreDependency,
    request: Request,
    status: IncidentStatus | None = Query(default=None),
    authorization: str | None = Header(None),
    tenant_id: str | None = Header(None, alias="X-Tenant-Id"),
) -> list[IncidentSummary]:
    settings = request.app.state.settings
    scope = _tenant_scope(request, authorization, tenant_id)
    states = store.list(status.value if status else None, scope)
    return [incident_summary(state, settings) for state in states]


@router.get("/incidents/{incident_id}", response_model=IncidentDetail)
def get_incident(
    incident_id: str,
    request: Request,
    store: IncidentStoreDependency,
    authorization: str | None = Header(None),
    tenant_id: str | None = Header(None, alias="X-Tenant-Id"),
) -> IncidentDetail:
    _validate_id(incident_id)
    scope = _tenant_scope(request, authorization, tenant_id)
    state = store.get(incident_id, scope)
    if state is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return incident_detail(state, request.app.state.settings)


@router.get("/overview", response_model=OverviewStats)
def get_overview(
    store: IncidentStoreDependency,
    request: Request,
    authorization: str | None = Header(None),
    tenant_id: str | None = Header(None, alias="X-Tenant-Id"),
) -> OverviewStats:
    scope = _tenant_scope(request, authorization, tenant_id)
    return overview_stats(store.list(tenant_id=scope), request.app.state.settings)


@router.get("/validations", response_model=list[IncidentSummary])
def list_validations(
    store: IncidentStoreDependency,
    request: Request,
    authorization: str | None = Header(None),
    tenant_id: str | None = Header(None, alias="X-Tenant-Id"),
) -> list[IncidentSummary]:
    settings = request.app.state.settings
    scope = _tenant_scope(request, authorization, tenant_id)
    states = store.list(IncidentStatus.AWAITING_APPROVAL.value, scope)
    return [incident_summary(state, settings) for state in states]


@router.get("/reports", response_model=list[IncidentReport])
def list_reports(
    store: IncidentStoreDependency,
    request: Request,
    authorization: str | None = Header(None),
    tenant_id: str | None = Header(None, alias="X-Tenant-Id"),
) -> list[IncidentReport]:
    reports = []
    scope = _tenant_scope(request, authorization, tenant_id)
    for state in store.list(tenant_id=scope):
        detail = incident_detail(state, request.app.state.settings)
        if detail.report is not None:
            reports.append(detail.report)
    return reports


@router.get("/reports/{incident_id}", response_model=IncidentReport)
def get_report(
    incident_id: str,
    request: Request,
    store: IncidentStoreDependency,
    authorization: str | None = Header(None),
    tenant_id: str | None = Header(None, alias="X-Tenant-Id"),
) -> IncidentReport:
    _validate_id(incident_id)
    scope = _tenant_scope(request, authorization, tenant_id)
    state = store.get(incident_id, scope)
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
    request: Request,
    authorization: str | None = Header(None),
    tenant_id: str | None = Header(None, alias="X-Tenant-Id"),
) -> IncidentDetail:
    _validate_id(incident_id)
    scope = _tenant_scope(request, authorization, tenant_id)
    state = store.get(incident_id, scope)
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


@router.post("/tenant/activate")
def activate_tenant(
    body: TenantActivationRequest,
    request: Request,
    authorization: str | None = Header(None),
    tenant_id: str | None = Header(None, alias="X-Tenant-Id"),
):
    if not tenant_id or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", tenant_id):
        return _envelope_error(400, "Missing or invalid X-Tenant-Id.")
    if not authorization or not authorization.startswith("Bearer "):
        return _envelope_error(401, "Missing or invalid Authorization header.")
    api_key = authorization[len("Bearer ") :].strip()
    if not api_key:
        return _envelope_error(401, "Missing tenant API key.")

    config = body.config
    allowed = {
        "watched_paths",
        "window_seconds",
        "dedup_cooldown_seconds",
        "min_files_modified",
        "entropy_threshold",
        "entropy_sample_bytes",
        "min_rename_count",
        "write_rate_threshold",
    }
    unknown = sorted(set(config) - allowed)
    if unknown:
        return _envelope_error(
            400,
            f"Unsupported tenant configuration option: {unknown[0]}",
        )
    numeric_rules = {
        "window_seconds": (float, 0.0, None),
        "dedup_cooldown_seconds": (float, 0.0, None),
        "min_files_modified": (int, 1, None),
        "entropy_threshold": (float, 0.0, 8.0),
        "entropy_sample_bytes": (int, 1024, None),
        "min_rename_count": (int, 1, None),
        "write_rate_threshold": (float, 0.0, None),
    }
    for name, (kind, minimum, maximum) in numeric_rules.items():
        if name not in config:
            continue
        value = config[name]
        try:
            converted = kind(value)
        except (TypeError, ValueError):
            return _envelope_error(400, f"Invalid value for {name}.")
        if converted < minimum or (maximum is not None and converted > maximum):
            return _envelope_error(400, f"Invalid value for {name}.")
        config[name] = converted
    paths = config.get("watched_paths", [])
    if isinstance(paths, str):
        paths = [item.strip() for item in paths.split(",") if item.strip()]
    if not isinstance(paths, list) or any(not isinstance(item, str) for item in paths):
        return _envelope_error(400, "watched_paths must be an array of directory paths.")
    config["watched_paths"] = paths

    tenant_store = request.app.state.tenant_store
    tenant_store.activate(
        tenant_id,
        api_key,
        config,
        "stopped",
        "Monitoring is being initialized.",
    )
    manager = request.app.state.tenant_manager
    state, detail = manager.start(tenant_id, config)
    if state == "error":
        return _envelope_error(400, detail or "Tenant monitoring could not be activated.")
    return {
        "status": "ok",
        "data": {"activated": True},
        "error": None,
    }


@router.post("/tenant/deactivate")
def deactivate_tenant(
    request: Request,
    authorization: str | None = Header(None),
    tenant_id: str | None = Header(None, alias="X-Tenant-Id"),
):
    if not tenant_id:
        return _envelope_error(400, "Missing X-Tenant-Id.")
    tenant_store = request.app.state.tenant_store
    if not tenant_store.verify(tenant_id, authorization):
        return _envelope_error(403, "Invalid tenant credentials.")

    manager = request.app.state.tenant_manager
    manager.stop(tenant_id)
    deleted = request.app.state.incident_store.purge_tenant(tenant_id)
    removed = tenant_store.deactivate(tenant_id)
    if not removed:
        return _envelope_error(404, "Tenant is not active.")
    return {
        "status": "ok",
        "data": {"deactivated": True, "data_purged": deleted >= 0},
        "error": None,
    }


@router.get("/tenant/{tenant_id}/status")
def tenant_status(
    tenant_id: str,
    request: Request,
    authorization: str | None = Header(None),
    x_tenant_id: str | None = Header(None, alias="X-Tenant-Id"),
):
    if not tenant_id or tenant_id != x_tenant_id:
        return _envelope_error(403, "Caller is not authorized for this tenant.")
    tenant_store = request.app.state.tenant_store
    if not tenant_store.verify(tenant_id, authorization):
        return _envelope_error(403, "Invalid tenant credentials.")
    tenant = tenant_store.get(tenant_id)
    if tenant is None:
        return _envelope_error(404, "Tenant is not active.")
    state = tenant["state"]
    if state not in {"running", "stopped", "inactive", "error"}:
        state = "error"
    return {
        "status": "ok",
        "data": {"state": state},
        "error": None,
    }


@router.get("/config-schema")
def config_schema():
    return {
        "status": "ok",
        "data": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "watched_paths": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                    "default": [],
                    "description": "Existing directories mounted and accessible to this backend container.",
                },
                "window_seconds": {"type": "number", "exclusiveMinimum": 0, "default": 5.0},
                "dedup_cooldown_seconds": {"type": "number", "minimum": 0, "default": 60.0},
                "min_files_modified": {"type": "integer", "minimum": 1, "default": 20},
                "entropy_threshold": {"type": "number", "minimum": 0, "maximum": 8, "default": 7.5},
                "entropy_sample_bytes": {"type": "integer", "minimum": 1024, "default": 65536},
                "min_rename_count": {"type": "integer", "minimum": 1, "default": 10},
                "write_rate_threshold": {"type": "number", "exclusiveMinimum": 0, "default": 30.0},
            },
        },
        "error": None,
    }


@router.get("/stream")
async def incident_stream(
    request: Request,
    broker: EventBrokerDependency,
    authorization: str | None = Header(None),
    tenant_id: str | None = Header(None, alias="X-Tenant-Id"),
) -> StreamingResponse:
    scope = _tenant_scope(request, authorization, tenant_id)
    queue = broker.subscribe(scope)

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