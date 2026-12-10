"""Tenant-scoped filesystem watcher lifecycle."""

import asyncio
import logging
from pathlib import Path

from app.config import Settings
from app.monitor.canary import CanaryManager
from app.monitor.watcher import FileWatcher
from app.schemas import Alert
from app.api.tenant_store import TenantStore

log = logging.getLogger(__name__)


class TenantManager:
    def __init__(
        self,
        settings: Settings,
        tenant_store: TenantStore,
        alert_queue: asyncio.Queue,
        loop: asyncio.AbstractEventLoop,
        stop_global_monitor: callable,
    ):
        self.settings = settings
        self.store = tenant_store
        self.queue = alert_queue
        self.loop = loop
        self.stop_global_monitor = stop_global_monitor
        self._watchers: dict[str, tuple[FileWatcher, list[Path]]] = {}

    def _config_paths(self, config: dict) -> list[Path]:
        raw_paths = config.get("watched_paths", [])
        if isinstance(raw_paths, str):
            raw_paths = [item.strip() for item in raw_paths.split(",") if item.strip()]
        if not isinstance(raw_paths, list):
            raise ValueError("watched_paths must be an array.")
        result: list[Path] = []
        for raw in raw_paths:
            if not isinstance(raw, str) or not raw.strip():
                raise ValueError("watched_paths contains an invalid path.")
            path = Path(raw).expanduser().resolve()
            if not path.is_dir():
                raise ValueError(f"Watched directory does not exist: {path}")
            if path not in result:
                result.append(path)
        return result

    def _settings_for_tenant(self, paths: list[Path], config: dict) -> Settings:
        updates = {"watched_paths": paths}
        for name in (
            "window_seconds",
            "dedup_cooldown_seconds",
            "min_files_modified",
            "entropy_threshold",
            "entropy_sample_bytes",
            "min_rename_count",
            "write_rate_threshold",
        ):
            if name in config:
                updates[name] = config[name]
        updates["dry_run"] = True
        return self.settings.model_copy(update=updates)

    def start(self, tenant_id: str, config: dict) -> tuple[str, str | None]:
        self.stop(tenant_id)
        self.stop_global_monitor()
        try:
            paths = self._config_paths(config)
        except ValueError as exc:
            self.store.set_state(tenant_id, "error", str(exc))
            return "error", str(exc)
        if not paths:
            self.store.set_state(
                tenant_id,
                "stopped",
                "No existing monitored directory was configured.",
            )
            return "stopped", "No existing monitored directory was configured."

        active_roots = {
            root
            for _, tenant_paths in self._watchers.values()
            for root in tenant_paths
        }
        if any(root == other or root.is_relative_to(other) or other.is_relative_to(root)
               for root in paths for other in active_roots):
            detail = "A watched directory is already assigned to another tenant."
            self.store.set_state(tenant_id, "error", detail)
            return "error", detail

        monitor_settings = self._settings_for_tenant(paths, config)
        canary = None
        canary_dir = monitor_settings.canary_dir.resolve()
        if any(canary_dir.is_relative_to(root) for root in paths):
            canary = CanaryManager(canary_dir)
            try:
                canary.deploy()
            except OSError:
                log.exception("Canary files could not be deployed for tenant.")

        def enqueue_alert(alert: Alert) -> None:
            self.loop.call_soon_threadsafe(self.queue.put_nowait, (alert, tenant_id))

        try:
            watcher = FileWatcher(
                monitor_settings,
                on_alert=enqueue_alert,
                canary=canary,
            )
            watcher.start()
        except Exception as exc:
            log.exception("Tenant file watcher could not be started.")
            detail = f"Watcher start failed: {type(exc).__name__}"
            self.store.set_state(tenant_id, "error", detail)
            return "error", detail

        self._watchers[tenant_id] = (watcher, paths)
        self.store.set_state(tenant_id, "running")
        self.stop_global_monitor()
        return "running", None

    def stop(self, tenant_id: str) -> None:
        entry = self._watchers.pop(tenant_id, None)
        if entry:
            entry[0].stop()

    def stop_all(self) -> None:
        for tenant_id in list(self._watchers):
            self.stop(tenant_id)
