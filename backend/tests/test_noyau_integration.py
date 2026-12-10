import asyncio

import httpx
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.config import Settings
from app.main import create_app
from app.api.noyau import map_severity, send_ransomware_webhook
from app.schemas import Verdict
from tests.fixtures.incident_fixtures import full_incident_state


def _settings(database_url="sqlite+aiosqlite:///:memory:", noyau_url="http://noyau.test"):
    return Settings(
        _env_file=None,
        watched_paths=[],
        database_url=database_url,
        cors_origins=["https://antiransomware.onrender.com"],
        tenant_credentials_key=SecretStr("test-tenant-credential-secret"),
        noyau_url=noyau_url,
    )


def test_mandatory_tenant_routes_and_purge(tmp_path):
    app = create_app(_settings(f"sqlite+aiosqlite:///{tmp_path / 'tenants.db'}"))
    headers = {
        "Authorization": "Bearer tenant-test-key",
        "X-Tenant-Id": "company-1",
    }
    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.json()["data"]["agent"] == "anti-ransomware"

        activated = client.post("/tenant/activate", headers=headers, json={"config": {}})
        assert activated.status_code == 200
        assert activated.json() == {
            "status": "ok",
            "data": {"activated": True},
            "error": None,
        }

        status = client.get("/tenant/company-1/status", headers=headers)
        assert status.status_code == 200
        assert status.json()["data"]["state"] in {"running", "stopped", "error"}

        state = full_incident_state()
        state["tenant_id"] = "company-1"
        app.state.incident_store.save(state)

        wrong_headers = {
            "Authorization": "Bearer wrong-key",
            "X-Tenant-Id": "company-1",
        }
        assert client.get("/incidents", headers=wrong_headers).status_code == 403

        isolated_headers = {
            "Authorization": "Bearer tenant-test-key",
            "X-Tenant-Id": "company-1",
        }
        listing = client.get("/incidents", headers=isolated_headers)
        assert listing.status_code == 200
        assert listing.json()[0]["incident_id"] == state["incident_id"]

        deactivated = client.post("/tenant/deactivate", headers=headers)
        assert deactivated.status_code == 200
        assert deactivated.json()["data"] == {
            "deactivated": True,
            "data_purged": True,
        }
        assert app.state.incident_store.get(state["incident_id"], "company-1") is None


def test_activate_requires_credentials_and_config_schema():
    app = create_app(_settings())
    with TestClient(app) as client:
        missing = client.post(
            "/tenant/activate",
            headers={"X-Tenant-Id": "company-1"},
            json={"config": {}},
        )
        assert missing.status_code == 401
        assert missing.json()["status"] == "error"

        schema = client.get("/config-schema")
        assert schema.status_code == 200
        assert schema.json()["status"] == "ok"
        data = schema.json()["data"]
        assert data["type"] == "object"
        assert "watched_paths" in data["properties"]


def test_tenant_status_authorizes_the_requested_tenant():
    app = create_app(_settings())
    with TestClient(app) as client:
        headers = {
            "Authorization": "Bearer tenant-test-key",
            "X-Tenant-Id": "company-a",
        }
        assert client.post("/tenant/activate", headers=headers, json={"config": {}}).status_code == 200
        assert client.get(
            "/tenant/company-b/status",
            headers={
                "Authorization": "Bearer tenant-test-key",
                "X-Tenant-Id": "company-b",
            },
        ).status_code == 403


def test_severity_mapping_and_webhook_failure_is_nonfatal(monkeypatch):
    assert map_severity("critical") == "critical"
    assert map_severity("low") == "low"
    assert map_severity(None) == "medium"

    settings = _settings()
    app = create_app(settings)
    with TestClient(app) as client:
        headers = {
            "Authorization": "Bearer tenant-test-key",
            "X-Tenant-Id": "company-1",
        }
        assert client.post("/tenant/activate", headers=headers, json={"config": {}}).status_code == 200
        state = full_incident_state()
        state["incident_id"] = "incident-1"
        state["tenant_id"] = "company-1"
        state["triage"].verdict = Verdict.RANSOMWARE

        class FailingClient:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            async def post(self, *args, **kwargs):
                raise httpx.ConnectError("Noyau unavailable")

        monkeypatch.setattr("app.api.noyau.httpx.AsyncClient", FailingClient)

        async def invoke():
            return await send_ransomware_webhook(
                settings,
                app.state.tenant_store,
                "company-1",
                state,
            )

        assert asyncio.run(invoke()) is False
        assert not state.get("noyau_webhook_sent")


def test_webhook_success_uses_tenant_credentials(monkeypatch):
    settings = _settings()
    app = create_app(settings)
    captured = {}

    class SuccessfulClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def post(self, url, headers, json):
            captured.update(url=url, headers=headers, json=json)
            return httpx.Response(
                200,
                json={"status": "ok", "data": {"event_id": "event-1"}, "error": None},
                request=httpx.Request("POST", url),
            )

    monkeypatch.setattr("app.api.noyau.httpx.AsyncClient", SuccessfulClient)
    with TestClient(app) as client:
        headers = {
            "Authorization": "Bearer tenant-test-key",
            "X-Tenant-Id": "company-1",
        }
        assert client.post("/tenant/activate", headers=headers, json={"config": {}}).status_code == 200
        state = full_incident_state()
        state["incident_id"] = "incident-1"
        state["tenant_id"] = "company-1"
        state["triage"].verdict = Verdict.RANSOMWARE

        async def invoke():
            return await send_ransomware_webhook(
                settings,
                app.state.tenant_store,
                "company-1",
                state,
            )

        assert asyncio.run(invoke()) is True
        assert captured["url"].endswith("/webhooks/agent-events")
        assert captured["headers"]["Authorization"] == "Bearer tenant-test-key"
        assert captured["headers"]["X-Tenant-Id"] == "company-1"
        assert captured["json"]["severity"] in {"low", "medium", "high", "critical"}
