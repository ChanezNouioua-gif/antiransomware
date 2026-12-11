"""FastAPI dependencies shared by the API routes."""

from fastapi import Header, HTTPException, Request

from app.api.events import IncidentEventBroker
from app.api.store import IncidentStore


def get_incident_store(request: Request) -> IncidentStore:
    return request.app.state.incident_store


def get_event_broker(request: Request) -> IncidentEventBroker:
    return request.app.state.event_broker


def get_tenant_id(
    request: Request,
    authorization: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None, alias="X-Tenant-Id"),
) -> str:
    if not x_tenant_id:
        raise HTTPException(status_code=401, detail="Tenant identification is required.")
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Bearer authentication is required.")
    api_key = authorization[7:].strip()
    if not api_key:
        raise HTTPException(status_code=401, detail="Bearer authentication is required.")
    store: IncidentStore = request.app.state.incident_store
    if not store.authenticate_tenant(x_tenant_id.strip(), api_key):
        raise HTTPException(status_code=401, detail="Tenant authentication failed.")
    return x_tenant_id.strip()