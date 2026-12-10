"""FastAPI dependencies shared by the API routes."""

from fastapi import Request

from app.api.events import IncidentEventBroker
from app.api.store import IncidentStore


def get_incident_store(request: Request) -> IncidentStore:
    return request.app.state.incident_store


def get_event_broker(request: Request) -> IncidentEventBroker:
    return request.app.state.event_broker