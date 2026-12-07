"""FREEZE-002 — shared-state schema versioning.

The contract: existing pre-versioning databases (production today)
adopt the inaugural generation transparently; databases NEWER than
the build are refused loudly instead of corrupting silently."""

import sqlite3

import pytest

from vnc_remote_secure.security.shared_state import (
    _SCHEMA_VERSION,
    SQLiteBackend,
    SharedStateSchemaError,
)


def _user_version(db_path):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute("PRAGMA user_version").fetchone()[0]
    finally:
        conn.close()


class TestSchemaVersioning:
    def test_fresh_db_stamped_current(self, tmp_path):
        db = str(tmp_path / "state.db")
        backend = SQLiteBackend(db)
        backend.close()
        assert _user_version(db) == _SCHEMA_VERSION

    def test_pre_versioning_db_adopts_inaugural_generation(self, tmp_path):
        """Production databases were created before versioning existed:
        user_version=0 with the state table already present. Opening
        them must stamp the version without touching data."""
        db = str(tmp_path / "state.db")
        conn = sqlite3.connect(db)
        conn.execute(
            "CREATE TABLE state (namespace TEXT NOT NULL, key TEXT NOT NULL,"
            " value TEXT NOT NULL, expires_at REAL, PRIMARY KEY (namespace, key))"
        )
        conn.execute(
            "INSERT INTO state VALUES ('ns', 'k', '\"production-data\"', NULL)"
        )
        conn.commit()
        conn.close()
        assert _user_version(db) == 0  # pre-versioning database

        backend = SQLiteBackend(db)
        assert _user_version(db) == _SCHEMA_VERSION
        # data survives the adoption untouched
        assert backend.get("ns", "k") == "production-data"
        backend.close()

    def test_newer_db_refused_loudly(self, tmp_path):
        db = str(tmp_path / "state.db")
        conn = sqlite3.connect(db)
        conn.execute(f"PRAGMA user_version={_SCHEMA_VERSION + 1}")
        conn.commit()
        conn.close()
        with pytest.raises(SharedStateSchemaError, match="newer than this build"):
            SQLiteBackend(db)

    def test_reopen_idempotent(self, tmp_path):
        """Several service processes open the same database — a second
        open must neither fail nor re-run migration steps."""
        db = str(tmp_path / "state.db")
        SQLiteBackend(db).close()
        backend = SQLiteBackend(db)  # second open
        backend.set("ns", "key", "value")
        assert backend.get("ns", "key") == "value"
        assert _user_version(db) == _SCHEMA_VERSION
        backend.close()

    def test_migration_hook_runs_in_order(self, tmp_path, monkeypatch):
        """The migration registry drives upgrades one generation at a
        time — verified by simulating a v1→v2 migration."""
        from vnc_remote_secure.security import shared_state

        db = str(tmp_path / "state.db")
        SQLiteBackend(db).close()

        ran = []

        def fake_v2(conn):
            ran.append("v2")

        monkeypatch.setattr(shared_state, "_MIGRATIONS", {2: fake_v2})
        monkeypatch.setattr(shared_state, "_SCHEMA_VERSION", 2)
        backend = SQLiteBackend(db)
        backend.close()
        assert ran == ["v2"]
        assert _user_version(db) == 2
