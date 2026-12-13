from pathlib import Path

from app.api import store as store_module
from app.api.store import _database_file


def test_relative_database_url_uses_backend_root_not_process_cwd(tmp_path, monkeypatch):
    backend_root = tmp_path / "backend"
    working_directory = tmp_path / "launcher"
    working_directory.mkdir()
    monkeypatch.setattr(store_module, "_DATABASE_ROOT", backend_root)
    monkeypatch.chdir(working_directory)

    resolved = _database_file("sqlite+aiosqlite:///./data/antiransom.db")

    assert Path(resolved) == backend_root / "data" / "antiransom.db"
