import base64
import hashlib
import logging
import time

import httpx
from cryptography.fernet import Fernet, InvalidToken

from app.api.store import IncidentStore
from app.config import Settings
from app.schemas import Severity

log = logging.getLogger(__name__)


def _decrypt_api_key(settings: Settings, encrypted: str) -> str | None:
    if settings.agent_secret_key is None:
        return None
    secret = settings.agent_secret_key.get_secret_value().encode("utf-8")
    key = base64.urlsafe_b64encode(hashlib.sha256(secret).digest())
    try:
        return Fernet(key).decrypt(encrypted.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeDecodeError):
        log.warning("Tenant webhook key could not be decrypted.")
        return None


def map_severity(severity: Severity | str | None) -> str:
    value = getattr(severity, "value", severity)
    if value in {"critical"}:
        return "critical"
    if value in {"high"}:
        return "high"
    if value in {"medium"}:
        return "medium"
    if value in {"low"}:
        return "low"
    return "info"


def send_incident_webhook(
    store: IncidentStore,
    settings: Settings,
    tenant_id: str,
    incident_id: str,
    status: str,
    severity: Severity | str | None,
) -> bool:
    if not settings.core_base_url:
        return False
    if tenant_id == "unassigned" or not store.incident_belongs_to_tenant(incident_id, tenant_id):
        log.warning("Webhook skipped because incident tenant association is invalid.")
        return False
    encrypted = store.get_encrypted_tenant_key(tenant_id)
    api_key = _decrypt_api_key(settings, encrypted) if encrypted else None
    if not api_key:
        log.warning("Webhook skipped because tenant API key is unavailable.")
        return False

    payload = {
        "event_type": "ransomware_incident_detected",
        "severity": map_severity(severity),
        "data": {
            "incident_id": incident_id,
            "status": status,
        },
    }
    event_type = "ransomware_incident_detected"
    if not store.claim_webhook_delivery(tenant_id, incident_id, event_type):
        return False
    url = f"{settings.core_base_url.rstrip('/')}/webhooks/agent-events"
    idempotency_key = hashlib.sha256(
        f"{tenant_id}:{incident_id}:{event_type}".encode("utf-8")
    ).hexdigest()
    headers = {
        "Authorization": f"Bearer {api_key}",
        "X-Tenant-Id": tenant_id,
        "Idempotency-Key": idempotency_key,
    }
    try:
        for attempt in range(3):
            try:
                response = httpx.post(url, headers=headers, json=payload, timeout=5.0)
                if 200 <= response.status_code < 300:
                    store.record_event(tenant_id, event_type, payload)
                    store.finish_webhook_delivery(tenant_id, incident_id, event_type, True)
                    return True
                if response.status_code < 500:
                    log.warning("Core webhook rejected the event with HTTP %s.", response.status_code)
                    store.finish_webhook_delivery(tenant_id, incident_id, event_type, False)
                    return False
            except httpx.RequestError:
                pass
            if attempt < 2:
                time.sleep(0.25 * (2**attempt))
    except Exception:
        store.finish_webhook_delivery(tenant_id, incident_id, event_type, False)
        raise
    log.warning("Core webhook delivery failed after retries.")
    store.finish_webhook_delivery(tenant_id, incident_id, event_type, False)
    return False
