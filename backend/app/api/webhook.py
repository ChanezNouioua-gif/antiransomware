import base64
import hashlib
import logging
import time

import httpx
from cryptography.fernet import Fernet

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
    except Exception:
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
    store.record_event(tenant_id, "ransomware_incident_detected", payload)
    url = f"{settings.core_base_url.rstrip('/')}/webhooks/agent-events"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "X-Tenant-Id": tenant_id,
    }
    for attempt in range(3):
        try:
            response = httpx.post(url, headers=headers, json=payload, timeout=5.0)
            if response.status_code < 500:
                return True
        except httpx.HTTPError:
            pass
        if attempt < 2:
            time.sleep(0.25 * (2**attempt))
    log.warning("Core webhook delivery failed after retries.")
    return False
