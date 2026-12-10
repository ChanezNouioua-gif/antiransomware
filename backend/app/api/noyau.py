"""Outbound notification to the Noyau agent-events webhook."""

import logging
from datetime import datetime, timezone

import httpx

from app.api.tenant_store import TenantStore
from app.config import Settings
from app.schemas import Severity, Verdict

log = logging.getLogger(__name__)


def map_severity(severity: Severity | str | None) -> str:
    value = getattr(severity, "value", severity)
    if value in {"low", "medium", "high", "critical"}:
        return value
    return "medium"


async def send_ransomware_webhook(
    settings: Settings,
    tenant_store: TenantStore,
    tenant_id: str,
    state: dict,
) -> bool:
    if state.get("noyau_webhook_sent"):
        return True

    triage = state.get("triage")
    investigation = state.get("investigation")
    triage_verdict = getattr(triage, "verdict", None)
    investigation_verdict = getattr(investigation, "verdict", None)
    if hasattr(triage_verdict, "value"):
        triage_verdict = triage_verdict.value
    if hasattr(investigation_verdict, "value"):
        investigation_verdict = investigation_verdict.value

    if investigation_verdict != Verdict.RANSOMWARE.value and triage_verdict != Verdict.RANSOMWARE.value:
        return False

    tenant = tenant_store.get(tenant_id)
    if not tenant or not tenant["tenant_api_key"]:
        log.warning("Noyau webhook not sent: tenant credentials unavailable.")
        return False

    severity = getattr(investigation, "severity", None)
    if severity is None:
        severity = getattr(triage, "severity", state["alert"].severity_hint)
    summary = getattr(investigation, "summary", None)
    if not summary:
        summary = getattr(triage, "reasoning", "Potential ransomware activity detected")

    confidence = getattr(investigation, "confidence", None)
    if confidence is None:
        confidence = getattr(triage, "confidence", 0.0)

    try:
        async with httpx.AsyncClient(timeout=settings.tenant_webhook_timeout_seconds) as client:
            response = await client.post(
                f"{settings.noyau_url.rstrip('/')}/webhooks/agent-events",
                headers={
                    "Authorization": f"Bearer {tenant['tenant_api_key']}",
                    "X-Tenant-Id": tenant_id,
                    "Content-Type": "application/json",
                },
                json={
                    "event_type": "ransomware_detected",
                    "severity": map_severity(severity),
                    "data": {
                        "incident_id": state["incident_id"],
                        "verdict": "ransomware",
                        "confidence": float(confidence),
                        "summary": summary,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    },
                },
            )
            response.raise_for_status()
            body = response.json()
            if body.get("status") != "ok":
                log.warning("Noyau webhook rejected the ransomware event.")
                return False
            state["noyau_webhook_sent"] = True
            return True
    except (httpx.HTTPError, ValueError):
        log.warning("Noyau webhook delivery failed for a detected incident.")
        return False
