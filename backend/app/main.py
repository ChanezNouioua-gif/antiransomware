"""FastAPI application and lifecycle wiring for monitoring and incident analysis."""

import asyncio
import logging
import time
from contextlib import asynccontextmanager, suppress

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


async def _run_pipeline(
    alert_queue: asyncio.Queue[Alert],
    store: IncidentStore,
    broker: IncidentEventBroker,
    settings: Settings,
) -> None:
    while True:
        alert = await alert_queue.get()
        state = new_state(alert)
        active_tenants = store.active_tenant_ids()
        if len(active_tenants) == 1:
            state["tenant_id"] = active_tenants[0]
        else:
            state["tenant_id"] = "unassigned"
            if len(active_tenants) > 1:
                log.warning(
                    "Incident %s has no unambiguous tenant context; webhook delivery skipped.",
                    alert.id,
                )
        try:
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
                except Exception:
                    log.warning("Best-effort webhook delivery raised unexpectedly.")
            try:
                from app.agents.graph import build_graph

                workflow = build_graph(settings=settings)
                state = await asyncio.to_thread(workflow.invoke, state)
            except Exception as exc:
                log.exception("Incident workflow failed for %s", alert.id)
                state.update(
                    status=IncidentStatus.FAILED,
                    error=f"Analysis workflow failed ({type(exc).__name__}).",
                )
            store.save(state)
            broker.publish(incident_summary(state, settings))
        except Exception:
            log.exception("Could not persist or publish incident %s", alert.id)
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

        worker = asyncio.create_task(
            _run_pipeline(alert_queue, store, broker, resolved_settings),
            name="incident-workflow",
        )
        watcher: FileWatcher | None = None
        watcher_started = False
        roots = [path.resolve() for path in resolved_settings.watched_paths if path.is_dir()]
        if roots:
            loop = asyncio.get_running_loop()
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
            if watcher_started and watcher is not None:
                watcher.stop()
            worker.cancel()
            with suppress(asyncio.CancelledError):
                await worker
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