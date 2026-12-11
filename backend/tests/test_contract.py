import json
from pathlib import Path
import httpx
import base64
import hashlib
from cryptography.fernet import Fernet

from fastapi.testclient import TestClient

from app.api.store import IncidentStore
from app.api.webhook import send_incident_webhook
from app.api.webhook import map_severity
from app.config import Settings
from app.main import create_app
from app.schemas import IncidentReport, Severity, Verdict
from tests.fixtures.incident_fixtures import full_incident_state


def _app(tmp_path):
    settings = Settings(
        _env_file=None,
        watched_paths=[],
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'contract.db').as_posix()}",
        cors_origins=["http://localhost:3000"],
        agent_secret_key="contract-test-secret",
    )
    return create_app(settings)


def _activate(client, tenant_id="tenant-a", api_key="key-a"):
    return client.post(
        "/tenant/activate",
        headers={"X-Tenant-Id": tenant_id, "Authorization": f"Bearer {api_key}"},
        json={"config": {"alert_min_severity": "medium", "notifications": True, "dry_run": True}},
    )


def test_manifest_contract_shape():
    manifest = json.loads(
        (Path(__file__).resolve().parents[2] / "agent.manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["slug"] == "anti-ransomware"
    assert manifest["filiere"] == "cybersecurite"
    assert manifest["produces"] == []
    assert manifest["consumes"] == []
    assert manifest["endpoints"]["health"] == "/health"
    assert manifest["endpoints"]["activate"] == "/tenant/activate"


def test_activation_status_deactivation_and_purge(tmp_path):
    app = _app(tmp_path)
    with TestClient(app) as client:
        activated = _activate(client)
        assert activated.status_code == 200
        assert activated.json() == {
            "status": "ok",
            "data": {"activated": True},
            "error": None,
        }
        status = client.get(
            "/tenant/tenant-a/status",
            headers={"X-Tenant-Id": "tenant-a", "Authorization": "Bearer key-a"},
        )
        assert status.json()["data"]["state"] == "running"

        state = full_incident_state()
        state["tenant_id"] = "tenant-a"
        app.state.incident_store.save(state)
        assert client.get(
            f"/incidents/{state['incident_id']}",
            headers={"X-Tenant-Id": "tenant-a", "Authorization": "Bearer key-a"},
        ).status_code == 200

        deactivated = client.post(
            "/tenant/deactivate",
            headers={"X-Tenant-Id": "tenant-a", "Authorization": "Bearer key-a"},
        )
        assert deactivated.json()["data"] == {"deactivated": True, "data_purged": True}
        assert app.state.incident_store.list(tenant_id="tenant-a") == []
        assert app.state.incident_store.tenant_status("tenant-a") == "not_activated"


def test_two_tenant_isolation(tmp_path):
    app = _app(tmp_path)
    with TestClient(app) as client:
        _activate(client, "tenant-a", "key-a")
        _activate(client, "tenant-b", "key-b")
        headers_a = {"X-Tenant-Id": "tenant-a", "Authorization": "Bearer key-a"}
        headers_b = {"X-Tenant-Id": "tenant-b", "Authorization": "Bearer key-b"}

        state_a = full_incident_state()
        state_a["tenant_id"] = "tenant-a"
        state_a["report"] = IncidentReport(
            incident_id=state_a["incident_id"],
            title="Tenant A report",
            severity=Severity.HIGH,
            verdict=Verdict.SUSPICIOUS,
            summary="Tenant A only.",
        )
        app.state.incident_store.save(state_a)
        state_b = full_incident_state()
        state_b["tenant_id"] = "tenant-b"
        state_b["incident_id"] = "tenant-b-incident"
        app.state.incident_store.save(state_b)

        assert client.get(f"/incidents/{state_b['incident_id']}", headers=headers_a).status_code == 404
        assert client.get(f"/incidents/{state_a['incident_id']}", headers=headers_b).status_code == 404
        assert client.post(
            f"/incidents/{state_b['incident_id']}/approve",
            headers=headers_a,
            json={"approved": True, "reviewer": "analyst"},
        ).status_code == 404
        assert client.get("/reports", headers=headers_a).json()["data"][0]["incident_id"] == state_a["incident_id"]


def test_error_envelope_for_auth_missing_and_wrong_method(tmp_path):
    app = _app(tmp_path)
    with TestClient(app) as client:
        missing = client.get("/incidents")
        assert missing.status_code == 401
        assert set(missing.json()) == {"status", "data", "error"}
        method = client.put("/health")
        assert method.status_code == 405
        assert set(method.json()) == {"status", "data", "error"}
        invalid = client.post(
            "/tenant/activate",
            headers={"X-Tenant-Id": "tenant-a", "Authorization": "Bearer key-a"},
            json={"config": {"dry_run": False}},
        )
        assert invalid.status_code == 422
        assert set(invalid.json()) == {"status", "data", "error"}


def test_severity_mapping_and_webhook_payload(monkeypatch, tmp_path):
    assert map_severity("critical") == "critical"
    assert map_severity("high") == "high"
    assert map_severity("medium") == "medium"
    assert map_severity("low") == "low"
    assert map_severity(None) == "info"

    app = _app(tmp_path)
    settings = app.state.settings if hasattr(app.state, "settings") else None
    store = IncidentStore(f"sqlite+aiosqlite:///{(tmp_path / 'webhook.db').as_posix()}")
    if settings is None:
        settings = Settings(_env_file=None, agent_secret_key="contract-test-secret", core_base_url="http://core.local")
    secret = b"contract-test-secret"
    key = base64.urlsafe_b64encode(hashlib.sha256(secret).digest())
    encrypted = Fernet(key).encrypt(b"key-a").decode("ascii")
    store.activate_tenant("tenant-a", "key-a", encrypted, {"dry_run": True})
    calls = {}

    def fake_post(url, headers, json, timeout):
        calls["url"] = url
        calls["headers"] = headers
        calls["json"] = json
        return httpx.Response(200, request=httpx.Request("POST", url))

    monkeypatch.setattr("app.api.webhook.httpx.post", fake_post)
    settings = settings.model_copy(update={"core_base_url": "http://core.local"})
    sent = send_incident_webhook(store, settings, "tenant-a", "incident-a", "resolved", "high")
    assert sent is True
    assert calls["json"]["severity"] == "high"
    assert calls["headers"]["X-Tenant-Id"] == "tenant-a"

    def failing_post(*args, **kwargs):
        raise httpx.ConnectError("offline")
    monkeypatch.setattr("app.api.webhook.httpx.post", failing_post)
    monkeypatch.setattr("app.api.webhook.time.sleep", lambda _seconds: None)
    assert send_incident_webhook(store, settings, "tenant-a", "incident-b", "new", None) is False
    store.close()
