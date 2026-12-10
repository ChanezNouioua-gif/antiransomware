"""SQLite persistence for completed and in-flight incident workflow states."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel


def _database_file(database_url: str) -> str:
    prefixes = ("sqlite+aiosqlite:///", "sqlite:///")
    for prefix in prefixes:
        if database_url.startswith(prefix):
            raw_path = database_url[len(prefix) :]
            if not raw_path:
                break
            if raw_path == ":memory:":
                return raw_path
            path = Path(raw_path).expanduser()
            if not path.is_absolute():
                path = Path.cwd() / path
            path.parent.mkdir(parents=True, exist_ok=True)
            return str(path)
    raise ValueError("DATABASE_URL must use a supported SQLite URL.")


def _json_default(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    raise TypeError(f"Unsupported incident state value: {type(value).__name__}")


class IncidentStore:
    """Thread-safe SQLite store; state snapshots use the existing Pydantic schemas."""

    def __init__(self, database_url: str):
        self._lock = threading.RLock()
        self._db = sqlite3.connect(
            _database_file(database_url),
            check_same_thread=False,
            timeout=30,
        )
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    tenant_id TEXT,
                    state_json TEXT NOT NULL
                )
                """
            )
            columns = {
                row["name"]
                for row in self._db.execute("PRAGMA table_info(incidents)").fetchall()
            }
            if "tenant_id" not in columns:
                self._db.execute("ALTER TABLE incidents ADD COLUMN tenant_id TEXT")
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS incidents_tenant_status_idx "
                "ON incidents(tenant_id, status)"
            )
            self._db.commit()

    def save(self, state: dict[str, Any]) -> None:
        incident_id = str(state["incident_id"])
        alert = state["alert"]
        alert_created_at = (
            alert.created_at if hasattr(alert, "created_at") else alert["created_at"]
        )
        created_at = (
            alert_created_at.isoformat()
            if hasattr(alert_created_at, "isoformat")
            else str(alert_created_at)
        )
        status = getattr(state.get("status"), "value", state.get("status", "new"))
        serialized = json.dumps(state, default=_json_default, separators=(",", ":"))
        tenant_id = state.get("tenant_id")
        with self._lock:
            self._db.execute(
                """
                INSERT INTO incidents (incident_id, created_at, status, tenant_id, state_json)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    status = excluded.status,
                    tenant_id = excluded.tenant_id,
                    state_json = excluded.state_json
                """,
                (incident_id, created_at, status, tenant_id, serialized),
            )
            self._db.commit()

    def get(self, incident_id: str, tenant_id: str | None = None) -> dict[str, Any] | None:
        with self._lock:
            if tenant_id is None:
                row = self._db.execute(
                    "SELECT state_json FROM incidents "
                    "WHERE incident_id = ? AND tenant_id IS NULL",
                    (incident_id,),
                ).fetchone()
            else:
                row = self._db.execute(
                    "SELECT state_json FROM incidents "
                    "WHERE incident_id = ? AND tenant_id = ?",
                    (incident_id, tenant_id),
                ).fetchone()
        return json.loads(row["state_json"]) if row else None

    def list(self, status: str | None = None, tenant_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if status is None:
                if tenant_id is None:
                    rows = self._db.execute(
                        "SELECT state_json FROM incidents WHERE tenant_id IS NULL "
                        "ORDER BY created_at DESC, incident_id"
                    ).fetchall()
                else:
                    rows = self._db.execute(
                        "SELECT state_json FROM incidents WHERE tenant_id = ? "
                        "ORDER BY created_at DESC, incident_id",
                        (tenant_id,),
                    ).fetchall()
            else:
                if tenant_id is None:
                    rows = self._db.execute(
                        "SELECT state_json FROM incidents WHERE status = ? AND tenant_id IS NULL "
                        "ORDER BY created_at DESC, incident_id",
                        (status,),
                    ).fetchall()
                else:
                    rows = self._db.execute(
                        "SELECT state_json FROM incidents WHERE status = ? AND tenant_id = ? "
                        "ORDER BY created_at DESC, incident_id",
                        (status, tenant_id),
                    ).fetchall()
        return [json.loads(row["state_json"]) for row in rows]

    def purge_tenant(self, tenant_id: str) -> int:
        with self._lock:
            cursor = self._db.execute(
                "DELETE FROM incidents WHERE tenant_id = ?",
                (tenant_id,),
            )
            self._db.commit()
            return cursor.rowcount

    def list_all(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT state_json FROM incidents "
                "ORDER BY created_at DESC, incident_id"
            ).fetchall()
        return [json.loads(row["state_json"]) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._db.close()
