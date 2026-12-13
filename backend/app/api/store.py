# """SQLite persistence for completed and in-flight incident workflow states."""

# from __future__ import annotations

# import json
# import sqlite3
# import threading
# import hashlib
# import hmac
# from datetime import datetime, timezone
# from enum import Enum
# from pathlib import Path
# from typing import Any

# from pydantic import BaseModel

# _DATABASE_ROOT = Path(__file__).resolve().parents[2]


# def _database_file(database_url: str) -> str:
#     prefixes = ("sqlite+aiosqlite:///", "sqlite:///")
#     for prefix in prefixes:
#         if database_url.startswith(prefix):
#             raw_path = database_url[len(prefix) :]
#             if not raw_path:
#                 break
#             if raw_path == ":memory:":
#                 return raw_path
#             path = Path(raw_path).expanduser()
#             if not path.is_absolute():
#                 path = _DATABASE_ROOT / path
#             path.parent.mkdir(parents=True, exist_ok=True)
#             return str(path.resolve())
#     raise ValueError("DATABASE_URL must use a supported SQLite URL.")


# def _json_default(value: Any) -> Any:
#     if isinstance(value, BaseModel):
#         return value.model_dump(mode="json")
#     if isinstance(value, Enum):
#         return value.value
#     if isinstance(value, datetime):
#         return value.isoformat()
#     if isinstance(value, Path):
#         return str(value)
#     raise TypeError(f"Unsupported incident state value: {type(value).__name__}")


# class IncidentStore:
#     """Thread-safe SQLite store; state snapshots use the existing Pydantic schemas."""

#     def __init__(self, database_url: str):
#         self._lock = threading.RLock()
#         self._db = sqlite3.connect(
#             _database_file(database_url),
#             check_same_thread=False,
#             timeout=30,
#         )
#         self._db.row_factory = sqlite3.Row
#         with self._lock:
#             self._db.execute("PRAGMA journal_mode=WAL")
#             self._db.execute(
#                 """
#                 CREATE TABLE IF NOT EXISTS incidents (
#                     incident_id TEXT PRIMARY KEY,
#                     created_at TEXT NOT NULL,
#                     status TEXT NOT NULL,
#                     state_json TEXT NOT NULL,
#                     tenant_id TEXT NOT NULL DEFAULT 'demo'
#                 )
#                 """
#             )
#             columns = {
#                 row["name"] for row in self._db.execute("PRAGMA table_info(incidents)").fetchall()
#             }
#             if "tenant_id" not in columns:
#                 self._db.execute(
#                     "ALTER TABLE incidents ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'demo'"
#                 )
#                 self._db.execute(
#                     "UPDATE incidents SET tenant_id = 'demo' WHERE tenant_id IS NULL OR tenant_id = ''"
#                 )
#             self._db.execute(
#                 """
#                 CREATE TABLE IF NOT EXISTS tenants (
#                     tenant_id TEXT PRIMARY KEY,
#                     api_key_hash TEXT NOT NULL,
#                     encrypted_api_key TEXT,
#                     config_json TEXT NOT NULL,
#                     state TEXT NOT NULL,
#                     activated_at TEXT NOT NULL,
#                     updated_at TEXT NOT NULL
#                 )
#                 """
#             )
#             self._db.execute(
#                 """
#                 CREATE TABLE IF NOT EXISTS tenant_events (
#                     event_id TEXT PRIMARY KEY,
#                     tenant_id TEXT NOT NULL,
#                     event_type TEXT NOT NULL,
#                     payload_json TEXT NOT NULL,
#                     created_at TEXT NOT NULL
#                 )
#                 """
#             )
#             self._db.execute(
#                 """
#                 CREATE TABLE IF NOT EXISTS webhook_deliveries (
#                     tenant_id TEXT NOT NULL,
#                     incident_id TEXT NOT NULL,
#                     event_type TEXT NOT NULL,
#                     state TEXT NOT NULL,
#                     updated_at TEXT NOT NULL,
#                     PRIMARY KEY (tenant_id, incident_id, event_type)
#                 )
#                 """
#             )
#             self._db.commit()

#     def save(self, state: dict[str, Any]) -> None:
#         tenant_id = str(state.get("tenant_id") or "demo")
#         incident_id = str(state["incident_id"])
#         alert = state["alert"]
#         alert_created_at = (
#             alert.created_at if hasattr(alert, "created_at") else alert["created_at"]
#         )
#         created_at = (
#             alert_created_at.isoformat()
#             if hasattr(alert_created_at, "isoformat")
#             else str(alert_created_at)
#         )
#         status = getattr(state.get("status"), "value", state.get("status", "new"))
#         serialized = json.dumps(state, default=_json_default, separators=(",", ":"))
#         with self._lock:
#             self._db.execute(
#                 """
#                 INSERT INTO incidents (incident_id, created_at, status, state_json, tenant_id)
#                 VALUES (?, ?, ?, ?, ?)
#                 ON CONFLICT(incident_id) DO UPDATE SET
#                     tenant_id = excluded.tenant_id,
#                     status = excluded.status,
#                     state_json = excluded.state_json
#                 """,
#                 (incident_id, created_at, status, serialized, tenant_id),
#             )
#             self._db.commit()

#     @staticmethod
#     def _decode_incident(row: sqlite3.Row) -> dict[str, Any]:
#         state = json.loads(row["state_json"])
#         state.setdefault("tenant_id", row["tenant_id"])
#         return state

#     def get(self, incident_id: str, tenant_id: str = "demo") -> dict[str, Any] | None:
#         with self._lock:
#             row = self._db.execute(
#                 "SELECT state_json, tenant_id FROM incidents WHERE incident_id = ? AND tenant_id = ?",
#                 (incident_id, tenant_id),
#             ).fetchone()
#         return self._decode_incident(row) if row else None

#     def list(self, status: str | None = None, tenant_id: str | None = "demo") -> list[dict[str, Any]]:
#         with self._lock:
#             if tenant_id is None:
#                 if status is None:
#                     rows = self._db.execute(
#                         "SELECT state_json, tenant_id FROM incidents ORDER BY created_at DESC, incident_id"
#                     ).fetchall()
#                 else:
#                     rows = self._db.execute(
#                         "SELECT state_json, tenant_id FROM incidents WHERE status = ? ORDER BY created_at DESC, incident_id",
#                         (status,),
#                     ).fetchall()
#             elif status is None:
#                 rows = self._db.execute(
#                     "SELECT state_json, tenant_id FROM incidents WHERE tenant_id = ? ORDER BY created_at DESC, incident_id",
#                     (tenant_id,),
#                 ).fetchall()
#             else:
#                 rows = self._db.execute(
#                     """
#                     SELECT state_json, tenant_id FROM incidents
#                     WHERE status = ? AND tenant_id = ?
#                     ORDER BY created_at DESC, incident_id
#                     """,
#                     (status, tenant_id),
#                 ).fetchall()
#         return [self._decode_incident(row) for row in rows]

#     def active_tenant_ids(self) -> list[str]:
#         with self._lock:
#             rows = self._db.execute(
#                 "SELECT tenant_id FROM tenants WHERE state = 'running' ORDER BY tenant_id"
#             ).fetchall()
#         return [row["tenant_id"] for row in rows]

#     def incident_belongs_to_tenant(self, incident_id: str, tenant_id: str) -> bool:
#         with self._lock:
#             row = self._db.execute(
#                 "SELECT 1 FROM incidents WHERE incident_id = ? AND tenant_id = ?",
#                 (incident_id, tenant_id),
#             ).fetchone()
#         return row is not None

#     def claim_webhook_delivery(self, tenant_id: str, incident_id: str, event_type: str) -> bool:
#         now = datetime.now(timezone.utc).isoformat()
#         with self._lock:
#             row = self._db.execute(
#                 """
#                 SELECT state FROM webhook_deliveries
#                 WHERE tenant_id = ? AND incident_id = ? AND event_type = ?
#                 """,
#                 (tenant_id, incident_id, event_type),
#             ).fetchone()
#             if row and row["state"] in {"sending", "sent"}:
#                 return False
#             self._db.execute(
#                 """
#                 INSERT INTO webhook_deliveries (tenant_id, incident_id, event_type, state, updated_at)
#                 VALUES (?, ?, ?, 'sending', ?)
#                 ON CONFLICT(tenant_id, incident_id, event_type) DO UPDATE SET
#                     state = 'sending', updated_at = excluded.updated_at
#                 """,
#                 (tenant_id, incident_id, event_type, now),
#             )
#             self._db.commit()
#         return True

#     def finish_webhook_delivery(
#         self, tenant_id: str, incident_id: str, event_type: str, delivered: bool
#     ) -> None:
#         with self._lock:
#             self._db.execute(
#                 """
#                 UPDATE webhook_deliveries SET state = ?, updated_at = ?
#                 WHERE tenant_id = ? AND incident_id = ? AND event_type = ?
#                 """,
#                 (
#                     "sent" if delivered else "failed",
#                     datetime.now(timezone.utc).isoformat(),
#                     tenant_id,
#                     incident_id,
#                     event_type,
#                 ),
#             )
#             self._db.commit()

#     @staticmethod
#     def hash_key(api_key: str) -> str:
#         return hashlib.sha256(api_key.encode("utf-8")).hexdigest()

#     def activate_tenant(
#         self,
#         tenant_id: str,
#         api_key: str,
#         encrypted_api_key: str | None,
#         config: dict[str, Any],
#     ) -> None:
#         now = datetime.now(timezone.utc).isoformat()
#         with self._lock:
#             existing = self._db.execute(
#                 "SELECT activated_at FROM tenants WHERE tenant_id = ?", (tenant_id,)
#             ).fetchone()
#             activated_at = existing["activated_at"] if existing else now
#             self._db.execute(
#                 """
#                 INSERT INTO tenants (tenant_id, api_key_hash, encrypted_api_key, config_json, state, activated_at, updated_at)
#                 VALUES (?, ?, ?, ?, 'running', ?, ?)
#                 ON CONFLICT(tenant_id) DO UPDATE SET
#                     api_key_hash = excluded.api_key_hash,
#                     encrypted_api_key = excluded.encrypted_api_key,
#                     config_json = excluded.config_json,
#                     state = 'running',
#                     updated_at = excluded.updated_at
#                 """,
#                 (
#                     tenant_id,
#                     self.hash_key(api_key),
#                     encrypted_api_key,
#                     json.dumps(config, separators=(",", ":")),
#                     activated_at,
#                     now,
#                 ),
#             )
#             self._db.commit()

#     def authenticate_tenant(self, tenant_id: str, api_key: str) -> bool:
#         with self._lock:
#             row = self._db.execute(
#                 "SELECT api_key_hash, state FROM tenants WHERE tenant_id = ?",
#                 (tenant_id,),
#             ).fetchone()
#         if row is None or row["state"] != "running":
#             return False
#         supplied = self.hash_key(api_key).encode("ascii")
#         stored = str(row["api_key_hash"]).encode("ascii")
#         return hmac.compare_digest(supplied, stored)

#     def has_any_tenant(self) -> bool:
#         with self._lock:
#             row = self._db.execute("SELECT 1 FROM tenants LIMIT 1").fetchone()
#         return row is not None

#     def tenant_status(self, tenant_id: str) -> str:
#         with self._lock:
#             tenant = self._db.execute(
#                 "SELECT state FROM tenants WHERE tenant_id = ?", (tenant_id,)
#             ).fetchone()
#         if tenant is None:
#             return "not_activated"
#         if tenant["state"] == "running":
#             return "running"
#         return "stopped"

#     def deactivate_tenant(self, tenant_id: str) -> None:
#         with self._lock:
#             self._db.execute("DELETE FROM incidents WHERE tenant_id = ?", (tenant_id,))
#             self._db.execute("DELETE FROM tenant_events WHERE tenant_id = ?", (tenant_id,))
#             self._db.execute("DELETE FROM webhook_deliveries WHERE tenant_id = ?", (tenant_id,))
#             self._db.execute("DELETE FROM tenants WHERE tenant_id = ?", (tenant_id,))
#             self._db.commit()

#     def get_encrypted_tenant_key(self, tenant_id: str) -> str | None:
#         with self._lock:
#             row = self._db.execute(
#                 "SELECT encrypted_api_key FROM tenants WHERE tenant_id = ? AND state = 'running'",
#                 (tenant_id,),
#             ).fetchone()
#         return row["encrypted_api_key"] if row else None

#     def record_event(self, tenant_id: str, event_type: str, payload: dict[str, Any]) -> None:
#         event_id = hashlib.sha256(
#             f"{tenant_id}:{event_type}:{json.dumps(payload, sort_keys=True)}:{datetime.now(timezone.utc).isoformat()}".encode()
#         ).hexdigest()
#         with self._lock:
#             self._db.execute(
#                 """
#                 INSERT INTO tenant_events (event_id, tenant_id, event_type, payload_json, created_at)
#                 VALUES (?, ?, ?, ?, ?)
#                 """,
#                 (
#                     event_id,
#                     tenant_id,
#                     event_type,
#                     json.dumps(payload, separators=(",", ":")),
#                     datetime.now(timezone.utc).isoformat(),
#                 ),
#             )
#             self._db.commit()

#     def close(self) -> None:
#         with self._lock:
#             self._db.close()
"""SQLite/PostgreSQL persistence for completed and in-flight incident workflow states."""

from __future__ import annotations

import json
import sqlite3
import threading
import hashlib
import hmac
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel

# Fixed project root, same as version 1 — avoids the file landing in a different
# place depending on which folder uvicorn is launched from.
_DATABASE_ROOT = Path(__file__).resolve().parents[2]


class Database:
    """Small database adapter supporting SQLite and PostgreSQL."""

    def __init__(self, database_url: str):
        self.is_sqlite = database_url.startswith("sqlite")

        if self.is_sqlite:
            self.connection = sqlite3.connect(
                _database_file(database_url),
                check_same_thread=False,
                timeout=30,
            )
            self.connection.row_factory = sqlite3.Row

        elif database_url.startswith(
            ("postgresql://", "postgresql+psycopg://", "postgresql+psycopg2://")
        ):
            try:
                import psycopg
                from psycopg.rows import dict_row
            except ImportError as exc:  # pragma: no cover - import guard
                raise RuntimeError(
                    "PostgreSQL support requires the 'psycopg' package. "
                    "Install it with: pip install \"psycopg[binary]\""
                ) from exc

            url = database_url.replace("postgresql+psycopg2://", "postgresql://", 1)
            url = url.replace("postgresql+psycopg://", "postgresql://", 1)

            self.connection = psycopg.connect(
                url,
                row_factory=dict_row,
                connect_timeout=30,
            )

        else:
            raise ValueError("DATABASE_URL must use a supported SQLite or PostgreSQL URL.")

    def execute(self, query: str, params=()):
        if not self.is_sqlite:
            query = query.replace("?", "%s")
        return self.connection.execute(query, params)

    def commit(self):
        self.connection.commit()

    def close(self):
        self.connection.close()


def _database_file(database_url: str) -> str:
    prefixes = ("sqlite+aiosqlite:///", "sqlite:///")
    for prefix in prefixes:
        if database_url.startswith(prefix):
            raw_path = database_url[len(prefix):]
            if not raw_path:
                break
            if raw_path == ":memory:":
                return raw_path
            path = Path(raw_path).expanduser()
            if not path.is_absolute():
                path = _DATABASE_ROOT / path
            path.parent.mkdir(parents=True, exist_ok=True)
            return str(path.resolve())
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
    """Thread-safe store (SQLite or PostgreSQL); state snapshots use the existing Pydantic schemas."""

    def __init__(self, database_url: str):
        self._lock = threading.RLock()
        self._db = Database(database_url)

        with self._lock:
            if self._db.is_sqlite:
                self._db.execute("PRAGMA journal_mode=WAL")

            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    state_json TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'demo'
                )
                """
            )

            if self._db.is_sqlite:
                columns = {
                    row["name"]
                    for row in self._db.execute("PRAGMA table_info(incidents)").fetchall()
                }
                if "tenant_id" not in columns:
                    self._db.execute(
                        "ALTER TABLE incidents ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'demo'"
                    )
            else:
                self._db.execute(
                    """
                    ALTER TABLE incidents
                    ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'demo'
                    """
                )

            self._db.execute(
                "UPDATE incidents SET tenant_id = 'demo' WHERE tenant_id IS NULL OR tenant_id = ''"
            )

            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id TEXT PRIMARY KEY,
                    api_key_hash TEXT NOT NULL,
                    encrypted_api_key TEXT,
                    config_json TEXT NOT NULL,
                    state TEXT NOT NULL,
                    activated_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS tenant_events (
                    event_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS webhook_deliveries (
                    tenant_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    state TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, incident_id, event_type)
                )
                """
            )
            self._db.commit()

    def save(self, state: dict[str, Any]) -> None:
        tenant_id = str(state.get("tenant_id") or "demo")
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
        with self._lock:
            self._db.execute(
                """
                INSERT INTO incidents (incident_id, created_at, status, state_json, tenant_id)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    tenant_id = excluded.tenant_id,
                    status = excluded.status,
                    state_json = excluded.state_json
                """,
                (incident_id, created_at, status, serialized, tenant_id),
            )
            self._db.commit()

    @staticmethod
    def _decode_incident(row) -> dict[str, Any]:
        state = json.loads(row["state_json"])
        state.setdefault("tenant_id", row["tenant_id"])
        return state

    def get(self, incident_id: str, tenant_id: str = "demo") -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT state_json, tenant_id FROM incidents WHERE incident_id = ? AND tenant_id = ?",
                (incident_id, tenant_id),
            ).fetchone()
        return self._decode_incident(row) if row else None

    def list(self, status: str | None = None, tenant_id: str | None = "demo") -> list[dict[str, Any]]:
        with self._lock:
            if tenant_id is None:
                if status is None:
                    rows = self._db.execute(
                        "SELECT state_json, tenant_id FROM incidents ORDER BY created_at DESC, incident_id"
                    ).fetchall()
                else:
                    rows = self._db.execute(
                        "SELECT state_json, tenant_id FROM incidents WHERE status = ? ORDER BY created_at DESC, incident_id",
                        (status,),
                    ).fetchall()
            elif status is None:
                rows = self._db.execute(
                    "SELECT state_json, tenant_id FROM incidents WHERE tenant_id = ? ORDER BY created_at DESC, incident_id",
                    (tenant_id,),
                ).fetchall()
            else:
                rows = self._db.execute(
                    """
                    SELECT state_json, tenant_id FROM incidents
                    WHERE status = ? AND tenant_id = ?
                    ORDER BY created_at DESC, incident_id
                    """,
                    (status, tenant_id),
                ).fetchall()
        return [self._decode_incident(row) for row in rows]

    def active_tenant_ids(self) -> list[str]:
        with self._lock:
            rows = self._db.execute(
                "SELECT tenant_id FROM tenants WHERE state = 'running' ORDER BY tenant_id"
            ).fetchall()
        return [row["tenant_id"] for row in rows]

    def incident_belongs_to_tenant(self, incident_id: str, tenant_id: str) -> bool:
        with self._lock:
            row = self._db.execute(
                "SELECT 1 FROM incidents WHERE incident_id = ? AND tenant_id = ?",
                (incident_id, tenant_id),
            ).fetchone()
        return row is not None

    def claim_webhook_delivery(self, tenant_id: str, incident_id: str, event_type: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            row = self._db.execute(
                """
                SELECT state FROM webhook_deliveries
                WHERE tenant_id = ? AND incident_id = ? AND event_type = ?
                """,
                (tenant_id, incident_id, event_type),
            ).fetchone()
            if row and row["state"] in {"sending", "sent"}:
                return False
            self._db.execute(
                """
                INSERT INTO webhook_deliveries (tenant_id, incident_id, event_type, state, updated_at)
                VALUES (?, ?, ?, 'sending', ?)
                ON CONFLICT(tenant_id, incident_id, event_type) DO UPDATE SET
                    state = 'sending', updated_at = excluded.updated_at
                """,
                (tenant_id, incident_id, event_type, now),
            )
            self._db.commit()
        return True

    def finish_webhook_delivery(
        self, tenant_id: str, incident_id: str, event_type: str, delivered: bool
    ) -> None:
        with self._lock:
            self._db.execute(
                """
                UPDATE webhook_deliveries SET state = ?, updated_at = ?
                WHERE tenant_id = ? AND incident_id = ? AND event_type = ?
                """,
                (
                    "sent" if delivered else "failed",
                    datetime.now(timezone.utc).isoformat(),
                    tenant_id,
                    incident_id,
                    event_type,
                ),
            )
            self._db.commit()

    @staticmethod
    def hash_key(api_key: str) -> str:
        return hashlib.sha256(api_key.encode("utf-8")).hexdigest()

    def activate_tenant(
        self,
        tenant_id: str,
        api_key: str,
        encrypted_api_key: str | None,
        config: dict[str, Any],
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            existing = self._db.execute(
                "SELECT activated_at FROM tenants WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
            activated_at = existing["activated_at"] if existing else now
            self._db.execute(
                """
                INSERT INTO tenants (tenant_id, api_key_hash, encrypted_api_key, config_json, state, activated_at, updated_at)
                VALUES (?, ?, ?, ?, 'running', ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    api_key_hash = excluded.api_key_hash,
                    encrypted_api_key = excluded.encrypted_api_key,
                    config_json = excluded.config_json,
                    state = 'running',
                    updated_at = excluded.updated_at
                """,
                (
                    tenant_id,
                    self.hash_key(api_key),
                    encrypted_api_key,
                    json.dumps(config, separators=(",", ":")),
                    activated_at,
                    now,
                ),
            )
            self._db.commit()

    def authenticate_tenant(self, tenant_id: str, api_key: str) -> bool:
        with self._lock:
            row = self._db.execute(
                "SELECT api_key_hash, state FROM tenants WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        if row is None or row["state"] != "running":
            return False
        supplied = self.hash_key(api_key).encode("ascii")
        stored = str(row["api_key_hash"]).encode("ascii")
        return hmac.compare_digest(supplied, stored)

    def has_any_tenant(self) -> bool:
        with self._lock:
            row = self._db.execute("SELECT 1 FROM tenants LIMIT 1").fetchone()
        return row is not None

    def tenant_status(self, tenant_id: str) -> str:
        with self._lock:
            tenant = self._db.execute(
                "SELECT state FROM tenants WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
        if tenant is None:
            return "not_activated"
        if tenant["state"] == "running":
            return "running"
        return "stopped"

    def deactivate_tenant(self, tenant_id: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM incidents WHERE tenant_id = ?", (tenant_id,))
            self._db.execute("DELETE FROM tenant_events WHERE tenant_id = ?", (tenant_id,))
            self._db.execute("DELETE FROM webhook_deliveries WHERE tenant_id = ?", (tenant_id,))
            self._db.execute("DELETE FROM tenants WHERE tenant_id = ?", (tenant_id,))
            self._db.commit()

    def get_encrypted_tenant_key(self, tenant_id: str) -> str | None:
        with self._lock:
            row = self._db.execute(
                "SELECT encrypted_api_key FROM tenants WHERE tenant_id = ? AND state = 'running'",
                (tenant_id,),
            ).fetchone()
        return row["encrypted_api_key"] if row else None

    def record_event(self, tenant_id: str, event_type: str, payload: dict[str, Any]) -> None:
        event_id = hashlib.sha256(
            f"{tenant_id}:{event_type}:{json.dumps(payload, sort_keys=True)}:{datetime.now(timezone.utc).isoformat()}".encode()
        ).hexdigest()
        with self._lock:
            self._db.execute(
                """
                INSERT INTO tenant_events (event_id, tenant_id, event_type, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    tenant_id,
                    event_type,
                    json.dumps(payload, separators=(",", ":")),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()