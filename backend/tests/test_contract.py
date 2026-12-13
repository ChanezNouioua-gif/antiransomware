import json
from pathlib import Path
import base64
import hashlib
import asyncio

import httpx
import pytest
from cryptography.fernet import Fernet
from pydantic import ValidationError

from fastapi.testclient import TestClient

from app.api.store import IncidentStore
from app.api.webhook import _decrypt_api_key, map_severity, send_incident_webhook
from app.config import Settings
from app.main import _incident_tenant_id, _run_pipeline, create_app
from app.api.events import IncidentEventBroker
from app.schemas import IncidentReport, Severity, Verdict
from tests.fixtures.incident_fixtures import full_incident_state, make_alert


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
        encrypted = app.state.incident_store.get_encrypted_tenant_key("tenant-a")
        assert encrypted is not None
        assert encrypted != "key-a"
        assert _decrypt_api_key(app.state.settings, encrypted) == "key-a"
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

    settings = Settings(
        _env_file=None,
        agent_secret_key="contract-test-secret",
        core_base_url="http://core.local",
    )
    store = IncidentStore(f"sqlite+aiosqlite:///{(tmp_path / 'webhook.db').as_posix()}")
    secret = b"contract-test-secret"
    key = base64.urlsafe_b64encode(hashlib.sha256(secret).digest())
    encrypted = Fernet(key).encrypt(b"key-a").decode("ascii")
    store.activate_tenant("tenant-a", "key-a", encrypted, {"dry_run": True})
    state = full_incident_state()
    state["tenant_id"] = "tenant-a"
    state["incident_id"] = "incident-a"
    store.save(state)
    calls = {"count": 0}

    def fake_post(url, headers, json, timeout):
        calls["count"] += 1
        calls["url"] = url
        calls["headers"] = headers
        calls["json"] = json
        return httpx.Response(200, request=httpx.Request("POST", url))

    monkeypatch.setattr("app.api.webhook.httpx.post", fake_post)
    sent = send_incident_webhook(store, settings, "tenant-a", "incident-a", "resolved", "high")
    assert sent is True
    assert calls["json"]["severity"] == "high"
    assert calls["json"]["event_type"] == "ransomware_incident_detected"
    assert calls["json"]["data"] == {
        "incident_id": "incident-a",
        "status": "resolved",
    }
    assert calls["headers"]["X-Tenant-Id"] == "tenant-a"
    assert send_incident_webhook(store, settings, "tenant-a", "incident-a", "resolved", "high") is False
    assert calls["count"] == 1
    assert calls["json"]["data"]["incident_id"] == "incident-a"

    second_state = full_incident_state()
    second_state["tenant_id"] = "tenant-a"
    second_state["incident_id"] = "incident-b"
    store.save(second_state)

    def failing_post(*args, **kwargs):
        calls["count"] += 1
        raise httpx.ConnectError("offline")
    monkeypatch.setattr("app.api.webhook.httpx.post", failing_post)
    monkeypatch.setattr("app.api.webhook.time.sleep", lambda _seconds: None)
    assert send_incident_webhook(store, settings, "tenant-a", "incident-b", "new", None) is False
    assert calls["count"] == 4
    store.close()


def test_webhook_settings_require_encryption_secret():
    with pytest.raises(ValidationError, match="AGENT_SECRET_KEY is required"):
        Settings(_env_file=None, core_base_url="http://localhost:8000")


def test_webhook_rejects_tenant_mismatch_and_keeps_keys_isolated(monkeypatch, tmp_path):
    settings = Settings(
        _env_file=None,
        agent_secret_key="shared-encryption-secret",
        core_base_url="http://core.local",
    )
    store = IncidentStore(f"sqlite+aiosqlite:///{(tmp_path / 'isolation.db').as_posix()}")
    fernet_key = base64.urlsafe_b64encode(hashlib.sha256(b"shared-encryption-secret").digest())
    cipher = Fernet(fernet_key)
    store.activate_tenant("company-a", "key-a", cipher.encrypt(b"key-a").decode(), {})
    store.activate_tenant("company-b", "key-b", cipher.encrypt(b"key-b").decode(), {})

    state_a = full_incident_state()
    state_a.update(tenant_id="company-a", incident_id="incident-a")
    state_b = full_incident_state()
    state_b.update(tenant_id="company-b", incident_id="incident-b")
    store.save(state_a)
    store.save(state_b)
    calls = []

    def fake_post(url, headers, json, timeout):
        calls.append(headers)
        return httpx.Response(200, request=httpx.Request("POST", url))

    monkeypatch.setattr("app.api.webhook.httpx.post", fake_post)
    assert not send_incident_webhook(store, settings, "company-a", "incident-b", "new", "high")
    assert send_incident_webhook(store, settings, "company-a", "incident-a", "new", "high")
    assert send_incident_webhook(store, settings, "company-b", "incident-b", "new", "high")
    assert [headers["Authorization"] for headers in calls] == ["Bearer key-a", "Bearer key-b"]
    assert [headers["X-Tenant-Id"] for headers in calls] == ["company-a", "company-b"]
    store.close()


def test_pipeline_sends_one_webhook_after_persistence_and_survives_core_outage(
    monkeypatch, tmp_path
):
    settings = Settings(
        _env_file=None,
        app_env="test",
        watched_paths=[],
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'pipeline.db').as_posix()}",
        core_base_url="http://core.local",
        agent_secret_key="pipeline-test-secret",
    )
    store = IncidentStore(settings.database_url)
    secret_key = base64.urlsafe_b64encode(hashlib.sha256(b"pipeline-test-secret").digest())
    encrypted = Fernet(secret_key).encrypt(b"pipeline-api-key").decode()
    store.activate_tenant("company-uuid", "pipeline-api-key", encrypted, {})
    broker = IncidentEventBroker()

    class TestWorkflow:
        def stream(self, state, stream_mode):
            assert stream_mode == "values"
            yield {**state, "status": "resolved"}

    import app.agents.graph

    monkeypatch.setattr(app.agents.graph, "build_graph", lambda settings: TestWorkflow())
    sent = []

    def successful_post(url, headers, json, timeout):
        assert store.incident_belongs_to_tenant(json["data"]["incident_id"], "company-uuid")
        sent.append((headers, json))
        return httpx.Response(200, request=httpx.Request("POST", url))

    monkeypatch.setattr("app.api.webhook.httpx.post", successful_post)

    async def process_twice(alert):
        queue = asyncio.Queue()
        worker = asyncio.create_task(_run_pipeline(queue, store, broker, settings))
        await queue.put(alert)
        await queue.put(alert)
        await asyncio.wait_for(queue.join(), timeout=5)
        worker.cancel()
        with pytest.raises(asyncio.CancelledError):
            await worker

    alert = make_alert()
    asyncio.run(process_twice(alert))
    saved = store.get(alert.id, "company-uuid")
    assert saved is not None
    assert saved["tenant_id"] == "company-uuid"
    assert len(sent) == 1
    assert sent[0][0]["Authorization"] == "Bearer pipeline-api-key"

    def unavailable_post(url, headers, json, timeout):
        raise httpx.ConnectError("unavailable")

    monkeypatch.setattr("app.api.webhook.httpx.post", unavailable_post)
    second_alert = make_alert().model_copy(update={"id": "outage-incident"})

    async def process_once(alert):
        queue = asyncio.Queue()
        worker = asyncio.create_task(_run_pipeline(queue, store, broker, settings))
        await queue.put(alert)
        await asyncio.wait_for(queue.join(), timeout=5)
        worker.cancel()
        with pytest.raises(asyncio.CancelledError):
            await worker

    monkeypatch.setattr("app.api.webhook.time.sleep", lambda _seconds: None)
    asyncio.run(process_once(second_alert))
    assert store.get(second_alert.id, "company-uuid") is not None
    assert store.claim_webhook_delivery(
        "company-uuid", second_alert.id, "ransomware_incident_detected"
    ) is True
    store.close()


def test_pipeline_does_not_guess_when_multiple_tenants_are_active(monkeypatch, tmp_path):
    settings = Settings(
        _env_file=None,
        app_env="test",
        watched_paths=[],
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'ambiguous.db').as_posix()}",
    )
    store = IncidentStore(settings.database_url)
    store.activate_tenant("company-a", "key-a", None, {})
    store.activate_tenant("company-b", "key-b", None, {})
    broker = IncidentEventBroker()

    def unexpected_webhook(*args, **kwargs):
        raise AssertionError("Should not send without an unambiguous tenant.")

    monkeypatch.setattr("app.main.send_incident_webhook", unexpected_webhook)

    class TestWorkflow:
        def stream(self, state, stream_mode):
            assert stream_mode == "values"
            yield state

    import app.agents.graph

    monkeypatch.setattr(app.agents.graph, "build_graph", lambda settings: TestWorkflow())

    async def process(alert):
        queue = asyncio.Queue()
        worker = asyncio.create_task(_run_pipeline(queue, store, broker, settings))
        await queue.put(alert)
        await asyncio.wait_for(queue.join(), timeout=5)
        worker.cancel()
        with pytest.raises(asyncio.CancelledError):
            await worker

    alert = make_alert().model_copy(update={"id": "ambiguous-tenant-alert"})
    asyncio.run(process(alert))
    state = store.get(alert.id, "unassigned")
    assert state is not None
    assert state["tenant_id"] == "unassigned"
    store.close()


def test_configured_monitor_tenant_is_used_when_multiple_tenants_are_active():
    active_tenants = ["company-a", "company-b"]

    assert _incident_tenant_id(active_tenants, "company-b") == "company-b"
    assert _incident_tenant_id(active_tenants, "inactive-company") == "unassigned"
    assert _incident_tenant_id(active_tenants, None) == "unassigned"


def test_pipeline_persists_configured_tenant_for_dashboard_refresh(monkeypatch, tmp_path):
    settings = Settings(
        _env_file=None,
        watched_paths=[],
        monitor_tenant_id="dashboard-tenant",
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'dashboard.db').as_posix()}",
    )
    store = IncidentStore(settings.database_url)
    store.activate_tenant("dashboard-tenant", "dashboard-key", None, {})
    broker = IncidentEventBroker()
    monkeypatch.setattr("app.main.send_incident_webhook", lambda *args, **kwargs: None)

    class TestWorkflow:
        def stream(self, state, stream_mode):
            assert stream_mode == "values"
            yield state

    import app.agents.graph

    monkeypatch.setattr(app.agents.graph, "build_graph", lambda settings: TestWorkflow())

    alert = make_alert().model_copy(update={"id": "dashboard-tenant-alert"})

    async def process_once():
        queue = asyncio.Queue()
        worker = asyncio.create_task(_run_pipeline(queue, store, broker, settings))
        await queue.put(alert)
        await asyncio.wait_for(queue.join(), timeout=5)
        worker.cancel()
        with pytest.raises(asyncio.CancelledError):
            await worker

    asyncio.run(process_once())
    assert store.get(alert.id, "dashboard-tenant")["tenant_id"] == "dashboard-tenant"
    store.close()

    app = create_app(settings)
    with TestClient(app) as client:
        response = client.get(
            "/incidents",
            headers={
                "X-Tenant-Id": "dashboard-tenant",
                "Authorization": "Bearer dashboard-key",
            },
        )

    assert response.status_code == 200
    assert [item["incident_id"] for item in response.json()["data"]] == [alert.id]
