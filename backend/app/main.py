"""FastAPI application and lifecycle wiring for monitoring and incident analysis."""

import asyncio
import logging
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.events import IncidentEventBroker
from app.api.routes import router
from app.api.serialization import incident_summary
from app.api.store import IncidentStore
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
        try:
            store.save(state)
            broker.publish(incident_summary(state, settings))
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
    for state in store.list():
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
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )
    app.include_router(router)
    return app


app = create_app()