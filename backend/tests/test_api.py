import asyncio
import threading
from datetime import timedelta

from fastapi.testclient import TestClient

from app.api.events import IncidentEventBroker
from app.api.store import IncidentStore
from app.config import Settings
from app.main import _run_pipeline, create_app
from app.schemas import AuditEntry, IncidentReport, IncidentStatus, Severity, Verdict
from tests.fixtures.incident_fixtures import (
    full_incident_state,
    make_alert,
    make_triage,
    pending_approval_state,
)


def _settings(watched_path=None, database_url="sqlite+aiosqlite:///:memory:"):
    return Settings(
        _env_file=None,
        app_env="test",
        watched_paths=[watched_path] if watched_path is not None else [],
        database_url=database_url,
        cors_origins=["https://antiransomware.onrender.com"],
    )


def test_empty_api_returns_real_empty_data_and_degraded_health():
    settings = _settings()
    app = create_app(settings)
    with TestClient(app) as client:
        health = client.get("/health").json()["data"]
        assert health == {
            "status": "degraded",
            "uptime_seconds": health["uptime_seconds"],
            "watcher": False,
            "llm": "unavailable",
            "llm_provider": settings.triage_llm_provider,
            "dry_run": True,
            "database": "ok",
            "webhook_configured": False,
            "version": "1.0.0",
        }
        assert client.get("/incidents").json()["data"] == []
        assert client.get("/validations").json()["data"] == []
        assert client.get("/reports").json()["data"] == []
        assert client.get("/overview").json()["data"] == {
            "total_incidents": 0,
            "active_incidents": 0,
            "closed_incidents": 0,
            "awaiting_approval": 0,
            "by_severity": {
                "low": 0,
                "medium": 0,
                "high": 0,
                "critical": 0,
            },
        }


def test_incident_views_filtering_and_path_minimization(tmp_path):
    watched_path = tmp_path / "watched"
    state = full_incident_state()
    alert = make_alert(
        watched_path=str(watched_path),
        process=make_alert().process.model_copy(
            update={
                "exe": str(watched_path / "encryptor.exe"),
                "cmdline": ["encryptor.exe", "--target", str(watched_path)],
            }
        ),
    )
    state.update(alert=alert, incident_id=alert.id, status=IncidentStatus.RESPONDING)
    state["report"] = IncidentReport(
        incident_id=alert.id,
        title="Ransomware incident",
        severity=Severity.CRITICAL,
        verdict=Verdict.RANSOMWARE,
        summary=f"Analysis of {watched_path}",
        timeline=[],
        affected_files_count=120,
        recommendations=["Review backups."],
    )
    app = create_app(_settings(watched_path))

    with TestClient(app) as client:
        app.state.incident_store.save(state)
        listing = client.get("/incidents")
        assert listing.status_code == 200
        assert listing.json()["data"][0]["incident_id"] == alert.id
        assert listing.json()["data"][0]["status"] == "responding"
        assert client.get("/incidents?status=responding").json()["data"][0]["incident_id"] == alert.id
        assert client.get("/incidents?status=resolved").json()["data"] == []

        detail = client.get(f"/incidents/{alert.id}")
        assert detail.status_code == 200
        data = detail.json()["data"]
        assert data["alert"]["watched_path"] == "[watched]"
        assert data["alert"]["process"]["exe"] == "encryptor.exe"
        assert data["alert"]["process"]["cmdline"] == []
        assert "[watched]" in data["report"]["summary"]
        assert str(watched_path) not in detail.text

        overview = client.get("/overview").json()["data"]
        assert overview["total_incidents"] == 1
        assert overview["active_incidents"] == 1
        assert overview["by_severity"]["critical"] == 1
        assert client.get("/reports").json()["data"][0]["incident_id"] == alert.id
        assert client.get(f"/reports/{alert.id}").json()["data"]["affected_files_count"] == 120
        assert client.get("/validations").json()["data"] == []


def test_validation_and_report_gaps_are_reported_without_mutating_incidents():
    state = pending_approval_state()
    app = create_app(_settings())

    with TestClient(app) as client:
        app.state.incident_store.save(state)
        pending = client.get("/validations")
        assert pending.status_code == 200
        assert pending.json()["data"][0]["status"] == "awaiting_approval"

        decision = client.post(
            f"/incidents/{state['incident_id']}/approve",
            json={"approved": True, "reviewer": "analyst"},
        )
        assert decision.status_code == 501
        assert "not implemented" in decision.json()["error"]
        assert client.get(f"/incidents/{state['incident_id']}").json()["data"]["approval"] is None

        missing_report = client.get(f"/reports/{state['incident_id']}")
        assert missing_report.status_code == 404


def test_invalid_and_missing_identifiers_and_requests_return_http_errors():
    app = create_app(_settings())
    with TestClient(app) as client:
        assert client.get("/incidents/not.valid").status_code == 422
        assert client.get("/incidents/missing").status_code == 404
        assert client.get("/incidents?status=not-a-status").status_code == 422
        assert client.get("/reports/missing").status_code == 404
        assert client.post("/incidents/missing/approve", json={}).status_code == 422
        assert (
            client.post(
                "/incidents/missing/approve",
                json={"approved": True, "reviewer": "   "},
            ).status_code
            == 422
        )


def test_cors_is_limited_to_configured_frontend_origin():
    app = create_app(_settings())
    with TestClient(app) as client:
        response = client.options(
            "/health",
            headers={
                "Origin": "https://antiransomware.onrender.com",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert response.headers["access-control-allow-origin"] == "https://antiransomware.onrender.com"

        denied = client.options(
            "/health",
            headers={
                "Origin": "https://untrusted.example",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert "access-control-allow-origin" not in denied.headers


def test_incidents_survive_store_reopen(tmp_path):
    database_url = f"sqlite+aiosqlite:///{(tmp_path / 'incidents.db').as_posix()}"
    state = full_incident_state()
    state["report"] = IncidentReport(
        incident_id=state["incident_id"],
        title="Persisted report",
        severity=Severity.HIGH,
        verdict=Verdict.SUSPICIOUS,
        summary="Persisted workflow output.",
    )
    store = IncidentStore(database_url)
    store.save(state)
    store.close()

    reopened = IncidentStore(database_url)
    try:
        saved = reopened.get(state["incident_id"])
        assert saved is not None
        assert saved["report"]["incident_id"] == state["incident_id"]
        assert saved["status"] == IncidentStatus.REPORTING.value
    finally:
        reopened.close()


def test_restart_marks_uncheckpointed_workflows_failed(tmp_path):
    database_url = f"sqlite+aiosqlite:///{(tmp_path / 'restart.db').as_posix()}"
    state = full_incident_state()
    state["status"] = IncidentStatus.INVESTIGATING
    app = create_app(_settings(database_url=database_url))

    with TestClient(app) as client:
        app.state.incident_store.save(state)
        assert client.get(f"/incidents/{state['incident_id']}").status_code == 200

    restarted = create_app(_settings(database_url=database_url))
    with TestClient(restarted) as client:
        detail = client.get(f"/incidents/{state['incident_id']}").json()["data"]
        assert detail["status"] == "failed"
        assert "resume is unavailable" in detail["error"]
        assert detail["audit_log"][-1]["event"] == "workflow_interrupted"


def test_event_broker_publishes_latest_summaries_to_subscribers():
    broker = IncidentEventBroker(queue_size=1)
    subscriber = broker.subscribe()
    state = full_incident_state()
    from app.api.serialization import incident_summary

    settings = _settings()
    first = incident_summary(state, settings)
    state["status"] = IncidentStatus.RESOLVED
    state["alert"].created_at += timedelta(seconds=1)
    latest = incident_summary(state, settings)

    broker.publish(first)
    broker.publish(latest)
    try:
        assert subscriber.get_nowait().status == IncidentStatus.RESOLVED
    finally:
        broker.unsubscribe(subscriber)


def test_monitor_alert_enters_workflow_is_persisted_and_emits_updates(monkeypatch):
    triage_emitted = threading.Event()
    continue_workflow = threading.Event()

    class TestWorkflow:
        def stream(self, state, stream_mode):
            assert stream_mode == "values"
            triaged = {
                **state,
                "status": IncidentStatus.INVESTIGATING,
                "triage": make_triage(),
                "audit_log": [
                    *state["audit_log"],
                    AuditEntry(actor="triage", event="triage_completed"),
                ],
            }
            yield triaged
            triage_emitted.set()
            if not continue_workflow.wait(timeout=5):
                raise TimeoutError("test workflow release timed out")
            yield {**triaged, "status": IncidentStatus.RESOLVED}

    import app.agents.graph

    monkeypatch.setattr(
        app.agents.graph,
        "build_graph",
        lambda settings: TestWorkflow(),
    )
    settings = _settings()
    store = IncidentStore(settings.database_url)
    store.activate_tenant("demo", "test-api-key", None, {"dry_run": True})
    broker = IncidentEventBroker()
    subscriber = broker.subscribe("demo")
    alert = make_alert()

    async def process_alert():
        queue = asyncio.Queue()
        worker = asyncio.create_task(_run_pipeline(queue, store, broker, settings))
        await queue.put(alert)
        assert await asyncio.to_thread(triage_emitted.wait, 5)
        progress = store.get(alert.id, "demo")
        assert progress is not None
        assert progress["status"] == IncidentStatus.INVESTIGATING.value
        assert progress["triage"] is not None
        assert [entry["event"] for entry in progress["audit_log"]][-1] == "triage_completed"
        continue_workflow.set()
        await asyncio.wait_for(queue.join(), timeout=5)
        worker.cancel()
        try:
            await worker
        except asyncio.CancelledError:
            pass

    try:
        asyncio.run(process_alert())
        saved = store.get(alert.id)
        assert saved is not None
        assert saved["status"] == IncidentStatus.RESOLVED.value
        assert subscriber.get_nowait().status == IncidentStatus.NEW
        assert subscriber.get_nowait().status == IncidentStatus.INVESTIGATING
        assert subscriber.get_nowait().status == IncidentStatus.RESOLVED
    finally:
        broker.unsubscribe(subscriber, "demo")
        store.close()


def test_workflow_exception_after_triage_is_persisted_as_failed(monkeypatch, caplog):
    class TestWorkflow:
        def stream(self, state, stream_mode):
            assert stream_mode == "values"
            yield {**state, "status": IncidentStatus.INVESTIGATING}
            raise RuntimeError("provider message must not be logged")

    import app.agents.graph

    monkeypatch.setattr(
        app.agents.graph,
        "build_graph",
        lambda settings: TestWorkflow(),
    )
    settings = _settings()
    store = IncidentStore(settings.database_url)
    store.activate_tenant("demo", "test-api-key", None, {"dry_run": True})
    broker = IncidentEventBroker()
    alert = make_alert()

    async def process_alert():
        queue = asyncio.Queue()
        worker = asyncio.create_task(_run_pipeline(queue, store, broker, settings))
        await queue.put(alert)
        await asyncio.wait_for(queue.join(), timeout=5)
        worker.cancel()
        try:
            await worker
        except asyncio.CancelledError:
            pass

    try:
        asyncio.run(process_alert())
        saved = store.get(alert.id)
        assert saved is not None
        assert saved["status"] == IncidentStatus.FAILED.value
        assert saved["error"] == "Analysis workflow failed (RuntimeError)."
        assert saved["audit_log"][-1]["event"] == "workflow_failed"
        assert "Incident workflow failed" in caplog.text
        assert "RuntimeError" in caplog.text
        assert "provider message must not be logged" not in caplog.text
    finally:
        store.close()
