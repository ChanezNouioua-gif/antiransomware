"""Tenant activation records and encrypted tenant credentials."""

import base64
import hashlib
import json
import sqlite3
import threading
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from app.api.store import _database_file


class TenantStore:
    def __init__(self, database_url: str, credential_secret: str):
        self._lock = threading.RLock()
        self._db = sqlite3.connect(
            _database_file(database_url),
            check_same_thread=False,
            timeout=30,
        )
        self._db.row_factory = sqlite3.Row
        digest = hashlib.sha256(credential_secret.encode("utf-8")).digest()
        self._fernet = Fernet(base64.urlsafe_b64encode(digest))
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id TEXT PRIMARY KEY,
                    tenant_api_key_encrypted TEXT NOT NULL,
                    config_json TEXT NOT NULL,
                    state TEXT NOT NULL,
                    detail TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._db.commit()

    def _encrypt(self, value: str) -> str:
        return self._fernet.encrypt(value.encode("utf-8")).decode("ascii")

    def _decrypt(self, value: str) -> str | None:
        try:
            return self._fernet.decrypt(value.encode("ascii")).decode("utf-8")
        except (InvalidToken, UnicodeDecodeError, ValueError):
            return None

    def activate(self, tenant_id: str, api_key: str, config: dict[str, Any], state: str, detail: str | None = None) -> None:
        with self._lock:
            self._db.execute(
                """
                INSERT INTO tenants (
                    tenant_id, tenant_api_key_encrypted, config_json,
                    state, detail, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, datetime('now'), datetime('now'))
                ON CONFLICT(tenant_id) DO UPDATE SET
                    tenant_api_key_encrypted = excluded.tenant_api_key_encrypted,
                    config_json = excluded.config_json,
                    state = excluded.state,
                    detail = excluded.detail,
                    updated_at = datetime('now')
                """,
                (
                    tenant_id,
                    self._encrypt(api_key),
                    json.dumps(config, separators=(",", ":")),
                    state,
                    detail,
                ),
            )
            self._db.commit()

    def set_state(self, tenant_id: str, state: str, detail: str | None = None) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE tenants SET state = ?, detail = ?, updated_at = datetime('now') "
                "WHERE tenant_id = ?",
                (state, detail, tenant_id),
            )
            self._db.commit()

    def get(self, tenant_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM tenants WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["config"] = json.loads(result.pop("config_json"))
        result["tenant_api_key"] = self._decrypt(result.pop("tenant_api_key_encrypted"))
        return result

    def verify(self, tenant_id: str, authorization: str | None) -> bool:
        if not authorization or not authorization.startswith("Bearer "):
            return False
        api_key = authorization[len("Bearer ") :].strip()
        tenant = self.get(tenant_id)
        return bool(
            tenant
            and tenant["state"] != "inactive"
            and tenant["tenant_api_key"]
            and api_key == tenant["tenant_api_key"]
        )

    def list_active(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM tenants WHERE state != 'inactive'"
            ).fetchall()
        tenants = []
        for row in rows:
            item = dict(row)
            item["config"] = json.loads(item.pop("config_json"))
            item["tenant_api_key"] = self._decrypt(item.pop("tenant_api_key_encrypted"))
            tenants.append(item)
        return tenants

    def deactivate(self, tenant_id: str) -> bool:
        with self._lock:
            row = self._db.execute(
                "SELECT tenant_id FROM tenants WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            if row is None:
                return False
            self._db.execute(
                "DELETE FROM tenants WHERE tenant_id = ?",
                (tenant_id,),
            )
            self._db.commit()
            return True

    def close(self) -> None:
        with self._lock:
            self._db.close()
