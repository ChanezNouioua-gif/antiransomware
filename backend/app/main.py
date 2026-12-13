"""FastAPI application and lifecycle wiring for monitoring and incident analysis."""

import asyncio
import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.events import IncidentEventBroker
from app.api.routes import router
from app.api.serialization import incident_summary
from app.api.store import IncidentStore
from app.api.webhook import send_incident_webhook
from app.agents.state import new_state
from app.config import Settings, get_settings
from app.monitor.canary import CanaryManager
from app.monitor.watcher import FileWatcher
from app.schemas import Alert, AuditEntry, IncidentStatus

log = logging.getLogger(__name__)

IN_PROGRESS_STATUSES = {
    IncidentStatus.NEW.value,
    IncidentStatus.TRIAGE.value,
    IncidentStatus.INVESTIGATING.value,
    IncidentStatus.RESPONDING.value,
    IncidentStatus.REPORTING.value,
}


def _incident_tenant_id(active_tenants: list[str], configured_tenant: str | None) -> str:
    if configured_tenant:
        return configured_tenant if configured_tenant in active_tenants else "unassigned"
    if len(active_tenants) == 1:
        return active_tenants[0]
    return "unassigned"


def _stream_workflow(
    workflow,
    state: dict,
    store: IncidentStore,
    broker: IncidentEventBroker,
    settings: Settings,
    loop: asyncio.AbstractEventLoop,
    latest_state: list[dict],
) -> dict:
    tenant_id = state.get("tenant_id", "unassigned")
    for snapshot in workflow.stream(state, stream_mode="values"):
        snapshot = dict(snapshot)
        snapshot["tenant_id"] = tenant_id
        latest_state[0] = snapshot
        store.save(snapshot)
        loop.call_soon_threadsafe(
            broker.publish, incident_summary(snapshot, settings)
        )
    return latest_state[0]


async def _run_pipeline(
    alert_queue: asyncio.Queue[Alert],
    store: IncidentStore,
    broker: IncidentEventBroker,
    settings: Settings,
) -> None:
    while True:
        alert = await alert_queue.get()
        state = None
        latest_state: list[dict] = []
        try:
            state = new_state(alert)
            active_tenants = store.active_tenant_ids()
            configured_tenant = settings.monitor_tenant_id
            state["tenant_id"] = _incident_tenant_id(active_tenants, configured_tenant)
            if configured_tenant and state["tenant_id"] == "unassigned":
                log.error(
                    "Configured monitor tenant is not active; incident %s remains unassigned.",
                    alert.id,
                )
            elif len(active_tenants) > 1 and not configured_tenant:
                log.warning(
                    "Incident %s has no unambiguous tenant context; configure MONITOR_TENANT_ID. "
                    "Webhook delivery skipped.",
                    alert.id,
                )
            elif not active_tenants:
                log.warning(
                    "No active tenant is available; incident %s remains unassigned.",
                    alert.id,
                )

            latest_state.append(state)
            store.save(state)
            broker.publish(incident_summary(state, settings))
            if state["tenant_id"] != "unassigned":
                try:
                    severity = getattr(state.get("triage"), "severity", None)
                    if severity is None:
                        severity = getattr(
                            state.get("alert").severity_hint,
                            "value",
                            state.get("alert").severity_hint,
                        )
                    await asyncio.to_thread(
                        send_incident_webhook,
                        store,
                        settings,
                        str(state["tenant_id"]),
                        str(state["incident_id"]),
                        getattr(state.get("status"), "value", state.get("status", "new")),
                        severity,
                    )
                except Exception as exc:
                    log.warning(
                        "Best-effort webhook delivery failed (%s).",
                        type(exc).__name__,
                    )

            from app.agents.graph import build_graph

            workflow = build_graph(settings=settings)
            state = await asyncio.to_thread(
                _stream_workflow,
                workflow,
                state,
                store,
                broker,
                settings,
                asyncio.get_running_loop(),
                latest_state,
            )
        except Exception as exc:
            log.warning(
                "Incident workflow failed for %s (%s).",
                alert.id,
                type(exc).__name__,
            )
            failed_state = latest_state[0] if latest_state else state
            if failed_state is not None:
                failed_state = dict(failed_state)
                failed_state["status"] = IncidentStatus.FAILED
                failed_state["error"] = (
                    f"Analysis workflow failed ({type(exc).__name__})."
                )
                failed_state["audit_log"] = [
                    *failed_state.get("audit_log", []),
                    AuditEntry(
                        actor="api",
                        event="workflow_failed",
                        detail={"error_type": type(exc).__name__},
                    ),
                ]
                try:
                    store.save(failed_state)
                    broker.publish(incident_summary(failed_state, settings))
                except Exception as persist_exc:
                    log.error(
                        "Could not persist failed incident state (%s).",
                        type(persist_exc).__name__,
                    )
        finally:
            alert_queue.task_done()


def _mark_interrupted_incidents(store: IncidentStore) -> None:
    for state in store.list(tenant_id=None):
        status = getattr(state.get("status"), "value", state.get("status"))
        if status not in IN_PROGRESS_STATUSES:
            continue
        state["status"] = IncidentStatus.FAILED.value
        state["error"] = (
            "Analysis was interrupted by a service restart; workflow resume is unavailable."
        )
        state.setdefault("audit_log", []).append(
            AuditEntry(
                actor="api",
                event="workflow_interrupted",
                detail={"reason": "service_restart"},
            ).model_dump(mode="json")
        )
        store.save(state)


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        store = IncidentStore(resolved_settings.database_url)
        _mark_interrupted_incidents(store)
        broker = IncidentEventBroker()
        alert_queue: asyncio.Queue[Alert] = asyncio.Queue()
        app.state.incident_store = store
        app.state.event_broker = broker
        app.state.settings = resolved_settings
        app.state.watcher_running = False
        app.state.pipeline_worker_stopping = False
        loop = asyncio.get_running_loop()

        def start_worker() -> None:
            if app.state.pipeline_worker_stopping:
                return
            worker = asyncio.create_task(
                _run_pipeline(alert_queue, store, broker, resolved_settings),
                name="incident-workflow",
            )
            app.state.pipeline_worker = worker
            worker.add_done_callback(worker_finished)

        def worker_finished(worker: asyncio.Task) -> None:
            if app.state.pipeline_worker_stopping or worker.cancelled():
                return
            exc = worker.exception()
            if exc is None:
                log.error("Incident queue worker stopped unexpectedly; restarting.")
            else:
                log.error(
                    "Incident queue worker stopped (%s); restarting.",
                    type(exc).__name__,
                )
            loop.call_later(1.0, start_worker)

        start_worker()
        watcher: FileWatcher | None = None
        watcher_started = False
        roots = [path.resolve() for path in resolved_settings.watched_paths if path.is_dir()]
        if roots:
            monitor_settings = resolved_settings.model_copy(update={"watched_paths": roots})
            canary = None
            canary_dir = resolved_settings.canary_dir.resolve()
            if any(canary_dir.is_relative_to(root) for root in roots):
                canary = CanaryManager(canary_dir)
                try:
                    canary.deploy()
                except OSError:
                    log.exception("Canary files could not be deployed.")

            def enqueue_alert(alert: Alert) -> None:
                loop.call_soon_threadsafe(alert_queue.put_nowait, alert)

            try:
                watcher = FileWatcher(
                    monitor_settings,
                    on_alert=enqueue_alert,
                    canary=canary,
                )
                watcher.start()
                watcher_started = True
                app.state.watcher_running = True
            except Exception:
                log.exception("File watcher could not be started; API remains available.")

        try:
            yield
        finally:
            app.state.pipeline_worker_stopping = True
            if watcher_started and watcher is not None:
                watcher.stop()
            worker = app.state.pipeline_worker
            worker.cancel()
            try:
                await worker
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                log.error("Incident queue worker failed during shutdown (%s).", type(exc).__name__)
            store.close()

    app = FastAPI(
        title="Anti-Ransomware API",
        version="1.0.0",
        lifespan=lifespan,
    )
    if resolved_settings.app_env == "test":
        from app.api.deps import get_tenant_id
        app.dependency_overrides[get_tenant_id] = lambda: "demo"
    app.state.started_at = time.monotonic()

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        message = exc.detail if isinstance(exc.detail, str) else "Request failed."
        return JSONResponse(
            status_code=exc.status_code,
            content={"status": "error", "data": None, "error": message},
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={"status": "error", "data": None, "error": "Invalid request."},
        )

    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        log.exception("Unhandled API error")
        return JSONResponse(
            status_code=500,
            content={"status": "error", "data": None, "error": "Internal server error."},
        )

    class EnvelopeMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next):
            response = await call_next(request)
            content_type = response.headers.get("content-type", "")
            if "application/json" not in content_type:
                return response
            body = b""
            async for chunk in response.body_iterator:
                body += chunk
            import json
            try:
                payload = json.loads(body.decode("utf-8"))
            except Exception:
                payload = None
            if isinstance(payload, dict) and {"status", "data", "error"} <= payload.keys():
                enveloped = payload
            else:
                enveloped = {
                    "status": "ok" if response.status_code < 400 else "error",
                    "data": payload if response.status_code < 400 else None,
                    "error": None if response.status_code < 400 else "Request failed.",
                }
            return JSONResponse(
                status_code=response.status_code,
                content=enveloped,
                headers={key: value for key, value in response.headers.items()
                         if key.lower() not in {"content-length", "content-type"}},
            )

    app.add_middleware(EnvelopeMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type", "X-Tenant-Id"],
    )
    app.include_router(router)
    return app


app = create_app()