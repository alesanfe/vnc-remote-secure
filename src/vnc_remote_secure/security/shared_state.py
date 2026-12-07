"""Shared state abstraction for multi-process deployments.

Stateful components (rate limiter, session store, WebSocket registry,
audit chain) share state through a pluggable backend. The canonical
deployment runs every service as a separate process, so the platform
default (``SHARED_STATE_BACKEND=sqlite`` in
``config/defaults/common.env``) is the SQLite backend — an in-memory
backend would give each process its own empty copy of rate-limit
budgets, revocation markers, and auth times.

- ``SQLiteBackend``: durable, file-based shared state. Works across
  processes on a single host. No external server required.
- ``MemoryBackend``: in-process dict. No external dependencies.
  Intended for single-process/test scenarios only.

The backend is selected via the ``SHARED_STATE_BACKEND`` env var
(``memory`` or ``sqlite``). The SQLite path defaults to
``<run_dir>/shared_state.db`` and can be overridden via
``SHARED_STATE_DB_PATH``.

This module is intentionally dependency-free (uses only the standard
library) so it works on every platform without additional packages.
"""

import contextlib
import json
import logging
import os
import sqlite3
import threading
import time

from vnc_remote_secure.core.config import env_flag

logger = logging.getLogger(__name__)

BACKEND_MEMORY = "memory"
BACKEND_SQLITE = "sqlite"


# ---------------------------------------------------------------------------
# Backend abstraction
# ---------------------------------------------------------------------------


class StateBackend:
    """Abstract backend for shared state with TTL support."""

    def get(self, namespace: str, key: str):
        """Return the value for ``namespace:key`` or ``None``."""
        raise NotImplementedError

    def set(self, namespace: str, key: str, value):
        """Set ``namespace:key`` to ``value`` (no TTL)."""
        raise NotImplementedError

    def delete(self, namespace: str, key: str):
        """Delete ``namespace:key``."""
        raise NotImplementedError

    def set_ttl(self, namespace: str, key: str, value, ttl_seconds: float):
        """Set ``namespace:key`` to ``value`` with a TTL."""
        raise NotImplementedError

    def set_if_absent(
        self, namespace: str, key: str, value, ttl_seconds: float | None = None
    ) -> bool:
        """Atomically set ``namespace:key`` only when it is absent.

        Returns ``True`` when the value was written, ``False`` when a
        live (non-expired) entry already exists. Used for single-use
        claims (recovery codes, TOTP counters) where a check-then-set
        pair would be racy across processes.
        """
        raise NotImplementedError

    def list_keys(self, namespace: str, prefix: str = "") -> list:
        """Return all keys in ``namespace`` matching ``prefix``."""
        raise NotImplementedError

    def increment(
        self, namespace: str, key: str, amount: int = 1, ttl_seconds: float | None = None
    ) -> int:
        """Atomically increment ``namespace:key`` by ``amount``.

        When ``ttl_seconds`` is provided the entry's expiry is set
        (or refreshed) in the same atomic operation, so bounded-use
        counters do not leak stale rows.
        """
        raise NotImplementedError

    def increment_many(self, namespace: str, deltas: dict) -> None:
        """Apply ``{key: amount}`` increments in ONE transaction.

        Batched form of :meth:`increment` for metrics flush — the
        whole batch commits or none of it does, so a failed flush
        never half-applies.
        """
        raise NotImplementedError

    def set_many(self, namespace: str, values: dict) -> None:
        """Apply ``{key: value}`` writes in ONE transaction."""
        raise NotImplementedError

    def items(self, namespace: str) -> list:
        """Return ``[(key, value), …]`` for live entries — ONE query.

        Replaces the ``list_keys`` + per-key ``get`` N+1 pattern.
        """
        raise NotImplementedError

    def delete_many(self, namespace: str, keys) -> None:
        """Delete ``keys`` in ONE transaction — batched form of
        :meth:`delete` for callers that already listed the keys
        (rate-limit clears, sweeps)."""
        raise NotImplementedError

    def close(self):
        """Release any resources held by the backend."""


class MemoryBackend(StateBackend):
    """In-memory backend (single-process/test scenarios)."""

    def __init__(self):
        self._store: dict = {}  # (namespace, key) -> (value, expires_at or None)
        self._lock = threading.Lock()

    def get(self, namespace: str, key: str):
        """Get."""
        nk = (namespace, key)
        with self._lock:
            entry = self._store.get(nk)
            if entry is None:
                return None
            value, expires_at = entry
            if expires_at is not None and time.time() > expires_at:
                del self._store[nk]
                return None
            return value

    def set(self, namespace: str, key: str, value):
        """Set."""
        nk = (namespace, key)
        with self._lock:
            self._store[nk] = (value, None)

    def delete(self, namespace: str, key: str):
        """Delete."""
        nk = (namespace, key)
        with self._lock:
            self._store.pop(nk, None)

    def set_ttl(self, namespace: str, key: str, value, ttl_seconds: float):
        """Set ttl."""
        nk = (namespace, key)
        with self._lock:
            self._store[nk] = (value, time.time() + ttl_seconds)

    def set_if_absent(
        self, namespace: str, key: str, value, ttl_seconds: float | None = None
    ) -> bool:
        """Set if absent."""
        nk = (namespace, key)
        with self._lock:
            entry = self._store.get(nk)
            if entry is not None:
                _, expires_at = entry
                if expires_at is None or time.time() <= expires_at:
                    return False
            exp = time.time() + ttl_seconds if ttl_seconds else None
            self._store[nk] = (value, exp)
            return True

    def list_keys(self, namespace: str, prefix: str = "") -> list:
        """List keys."""
        with self._lock:
            now = time.time()
            result = []
            for (ns, key), (_, expires_at) in self._store.items():
                if ns != namespace:
                    continue
                if expires_at is not None and now > expires_at:
                    continue
                if prefix and not key.startswith(prefix):
                    continue
                result.append(key)
            return result

    def increment(
        self, namespace: str, key: str, amount: int = 1, ttl_seconds: float | None = None
    ) -> int:
        """Increment."""
        nk = (namespace, key)
        with self._lock:
            entry = self._store.get(nk)
            current = 0
            if entry is not None:
                value, expires_at = entry
                if expires_at is None or time.time() <= expires_at:
                    current = value if isinstance(value, int) else 0
            new_val = current + amount
            if ttl_seconds is not None:
                expires = time.time() + ttl_seconds
            elif entry is not None:
                # Preserve an existing TTL when the caller did not
                # ask for one — a bare increment must not silently
                # make a bounded counter immortal.
                expires = entry[1]
            else:
                expires = None
            self._store[nk] = (new_val, expires)
            return new_val

    def increment_many(self, namespace: str, deltas: dict) -> None:
        """Increment many."""
        with self._lock:
            for key, amount in deltas.items():
                nk = (namespace, key)
                entry = self._store.get(nk)
                current = 0
                expires = None
                if entry is not None:
                    value, exp = entry
                    if exp is None or time.time() <= exp:
                        current = value if isinstance(value, int) else 0
                        expires = exp
                self._store[nk] = (current + amount, expires)

    def set_many(self, namespace: str, values: dict) -> None:
        """Set many."""
        with self._lock:
            for key, value in values.items():
                self._store[(namespace, key)] = (value, None)

    def items(self, namespace: str) -> list:
        """Items."""
        now = time.time()
        with self._lock:
            return [
                (key, entry[0])
                for (ns, key), entry in self._store.items()
                if ns == namespace and (entry[1] is None or now <= entry[1])
            ]

    def delete_many(self, namespace: str, keys) -> None:
        """Delete many."""
        with self._lock:
            for key in keys:
                self._store.pop((namespace, key), None)

    def close(self):
        """Close."""
        with self._lock:
            self._store.clear()


# FREEZE-002 — shared-state schema versioning. The schema generation
# lives in SQLite's own ``PRAGMA user_version`` slot: databases created
# before versioning existed read back as 0, the inaugural schema (the
# ``state`` table) is generation 1. A database NEWER than this build
# is refused loudly — running old code against a newer schema corrupts
# data silently, which is exactly what the freeze contract forbids.
_SCHEMA_VERSION = 1

# Migration registry: target generation -> callable(conn) upgrading
# from target-1. Empty so far — generation 1 is the inaugural schema,
# so reaching it from a pre-versioning database only stamps the slot.
# Future schema changes append here; each migrator must be idempotent
# because several service processes may open the same database at once.
_MIGRATIONS: dict = {}


class SharedStateSchemaError(Exception):
    """The shared-state database is newer than this build understands."""


class SQLiteBackend(StateBackend):
    """SQLite-backed shared state (multi-process, single host).

    Uses a single database file with a ``state`` table. All operations
    are serialised by SQLite's own locking. TTL is implemented via an
    ``expires_at`` column; expired entries are lazily removed on read.
    """

    def __init__(self, db_path: str):
        self._db_path = db_path
        # dirname() is '' for a bare filename (SHARED_STATE_DB_PATH=
        # "state.db") — makedirs('') raises FileNotFoundError.
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(
            db_path,
            check_same_thread=False,
            isolation_level=None,
            timeout=10,
        )
        # WAL + busy_timeout: several service processes share this DB
        # (counters, revoked-session namespace). The default DELETE
        # journal makes readers block writers and vice versa, surfacing
        # as "database is locked" under concurrent access.
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=10000")
        # Checkpoint eagerly: several service processes share this DB and
        # a WAL that reaches the default 1000-page threshold can stall
        # writers for ~1 s on wrap-around when a transient reader mark
        # blocks the checkpoint — observed as p95~1 s API reads (TD-19).
        self._conn.execute("PRAGMA wal_autocheckpoint=256")
        # Restrict file permissions to owner-only. os.chmod is a
        # no-op on Windows ACLs — use the platform-aware helper. The
        # WAL/SHM sidecar files hold the same data as the db and are
        # created with inherited ACLs — they must be restricted too.
        try:
            from vnc_remote_secure.security.certificates import _restrict_key_permissions

            for sidecar in (db_path, db_path + "-wal", db_path + "-shm"):
                if os.path.exists(sidecar):
                    _restrict_key_permissions(sidecar, writable=True)
        except Exception:  # noqa: BLE001
            with contextlib.suppress(OSError):
                os.chmod(db_path, 0o600)
        self._check_schema_version()
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS state ("
            "  namespace TEXT NOT NULL,"
            "  key TEXT NOT NULL,"
            "  value TEXT NOT NULL,"
            "  expires_at REAL,"
            "  PRIMARY KEY (namespace, key)"
            ")"
        )
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_state_ns ON state(namespace)")
        self._migrate_schema()

    def _check_schema_version(self):
        """Refuse databases newer than this build (FREEZE-002).

        Forward-compatibility is impossible to promise: a future
        schema may reorganise the very table this build writes to.
        Better a loud refusal at startup than silent corruption.
        """
        version = self._conn.execute("PRAGMA user_version").fetchone()[0]
        if version > _SCHEMA_VERSION:
            raise SharedStateSchemaError(
                f"shared-state schema v{version} is newer than this build "
                f"supports (v{_SCHEMA_VERSION}) — upgrade vnc-remote-secure "
                f"or restore the database from a backup of the same generation"
            )

    def _migrate_schema(self):
        """Bring the database to the current schema generation.

        Pre-versioning databases (user_version=0) jump straight to the
        inaugural generation — the ``state`` table IS that schema, so
        the step only stamps the slot. Idempotent by construction:
        concurrent service processes may all run this at startup.
        """
        version = self._conn.execute("PRAGMA user_version").fetchone()[0]
        while version < _SCHEMA_VERSION:
            target = version + 1
            migrator = _MIGRATIONS.get(target)
            if migrator is not None:
                migrator(self._conn)
            self._conn.execute(f"PRAGMA user_version={target}")
            version = target

    # In-process op statistics. NOT emitted through the metric
    # counters — those write into this very database and would
    # recurse. render_metrics drains the snapshot instead.
    _STATS = {"ops": 0, "lock_errors": 0, "total_ms": 0.0}

    def _exec(self, sql, params=()):
        """Execute with in-process latency/lock-error accounting.

        ``database is locked`` under contention is the #1 SQLite
        operational failure — count it, and track latency, so
        /metrics shows contention before it becomes an outage.
        """
        t0 = time.monotonic()
        try:
            return self._conn.execute(sql, params)
        except sqlite3.OperationalError as exc:
            if "locked" in str(exc).lower():
                SQLiteBackend._STATS["lock_errors"] += 1
            raise
        finally:
            SQLiteBackend._STATS["ops"] += 1
            SQLiteBackend._STATS["total_ms"] += (time.monotonic() - t0) * 1000

    def _serialise(self, value):
        return json.dumps(value)

    def _deserialise(self, raw):
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            return raw

    def get(self, namespace: str, key: str):
        """Get."""
        with self._lock:
            row = self._exec(
                "SELECT value, expires_at FROM state WHERE namespace=? AND key=?",
                (namespace, key),
            ).fetchone()
        if row is None:
            return None
        raw, expires_at = row
        if expires_at is not None and time.time() > expires_at:
            self.delete(namespace, key)
            return None
        return self._deserialise(raw)

    def set(self, namespace: str, key: str, value):
        """Set."""
        with self._lock:
            self._exec(
                "INSERT OR REPLACE INTO state (namespace, key, value, expires_at) "
                "VALUES (?, ?, ?, NULL)",
                (namespace, key, self._serialise(value)),
            )

    def delete(self, namespace: str, key: str):
        """Delete."""
        with self._lock:
            self._exec(
                "DELETE FROM state WHERE namespace=? AND key=?",
                (namespace, key),
            )

    def set_ttl(self, namespace: str, key: str, value, ttl_seconds: float):
        """Set ttl."""
        with self._lock:
            self._exec(
                "INSERT OR REPLACE INTO state (namespace, key, value, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (namespace, key, self._serialise(value), time.time() + ttl_seconds),
            )

    def set_if_absent(
        self, namespace: str, key: str, value, ttl_seconds: float | None = None
    ) -> bool:
        """Atomic test-and-set for single-use claims.

        ``INSERT OR IGNORE`` returns 0 rows on conflict; an expired
        existing row counts as absent and is replaced.
        """
        expires = time.time() + ttl_seconds if ttl_seconds else None
        now = time.time()
        with self._lock:
            # Single atomic statement: INSERT when absent, UPDATE only
            # when the conflicting row is already expired. The previous
            # SELECT-then-REPLACE path let two processes both reclaim an
            # expired key (TOCTOU on single-use claims).
            cur = self._exec(
                "INSERT INTO state (namespace, key, value, expires_at) "
                "VALUES (?, ?, ?, ?) "
                "ON CONFLICT(namespace, key) DO UPDATE SET "
                "value=excluded.value, expires_at=excluded.expires_at "
                "WHERE state.expires_at IS NOT NULL AND state.expires_at <= ?",
                (namespace, key, self._serialise(value), expires, now),
            )
            return cur.rowcount == 1

    def list_keys(self, namespace: str, prefix: str = "") -> list:
        """List keys."""
        now = time.time()
        with self._lock:
            if prefix:
                # LIKE with an ESCAPE clause: a prefix containing
                # '%'/'_' (e.g. a spoofed X-Forwarded-For client IP)
                # must be literal, not a wildcard that matches other
                # keys' records. substr() is not an option — SQLite
                # string functions stop at the first U+0000 and our
                # key separators are '\x00'.
                escaped = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                rows = self._exec(
                    "SELECT key, expires_at FROM state "
                    "WHERE namespace=? AND key LIKE ? ESCAPE '\\'",
                    (namespace, escaped + "%"),
                ).fetchall()
            else:
                rows = self._exec(
                    "SELECT key, expires_at FROM state WHERE namespace=?",
                    (namespace,),
                ).fetchall()
        result = []
        for key, expires_at in rows:
            if expires_at is not None and now > expires_at:
                continue
            result.append(key)
        return result

    def increment(
        self, namespace: str, key: str, amount: int = 1, ttl_seconds: float | None = None
    ) -> int:
        """Atomically increment a counter.

        Uses ``INSERT ... ON CONFLICT DO UPDATE`` so the read-modify-write
        is a single SQL statement, preventing lost updates across
        processes (the per-process ``_lock`` still serialises threads
        within this process). When ``ttl_seconds`` is given the entry's
        expiry is refreshed atomically in the same statement; otherwise
        an existing TTL is preserved.
        """
        expires = time.time() + ttl_seconds if ttl_seconds is not None else None
        with self._lock:
            # SQLite UPSERT with atomic increment. The ``excluded`` table
            # refers to the row that would have been inserted. expires_at
            # is updated only when a TTL is requested (excluded non-NULL);
            # otherwise the current value is kept.
            self._exec(
                "INSERT INTO state (namespace, key, value, expires_at) "
                "VALUES (?, ?, ?, ?) "
                "ON CONFLICT(namespace, key) DO UPDATE SET "
                "value = CAST("
                "  (CASE WHEN state.expires_at IS NULL OR ? <= state.expires_at "
                "   THEN CAST(state.value AS INTEGER) ELSE 0 END) "
                "  + ? AS TEXT), "
                "expires_at = COALESCE(excluded.expires_at, state.expires_at)",
                (namespace, key, self._serialise(amount), expires, time.time(), amount),
            )
            # Read back the resulting value so callers get the new total.
            # Note: a bare increment on an expired key keeps the stale
            # expiry (matching MemoryBackend — it must not silently make
            # a bounded counter immortal), so the row may still read as
            # expired via get(). The returned total is the stored value
            # either way, same as the memory backend.
            row = self._exec(
                "SELECT value FROM state WHERE namespace=? AND key=?",
                (namespace, key),
            ).fetchone()
            if row is None:
                return amount
            val = self._deserialise(row[0])
            return val if isinstance(val, int) else 0

    def _transaction(self, statements):
        """Run ``[(sql, params), …]`` in ONE BEGIN IMMEDIATE transaction.

        Caller must hold ``self._lock``. Any failure rolls the whole
        batch back — a metrics flush either fully applies or leaves
        the DB untouched, so the caller can safely retry the same
        snapshot.
        """
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            for sql, params in statements:
                self._exec(sql, params)
            self._conn.execute("COMMIT")
        except BaseException:
            with contextlib.suppress(sqlite3.Error):
                self._conn.execute("ROLLBACK")
            raise

    def increment_many(self, namespace: str, deltas: dict) -> None:
        """Apply counter deltas in one transaction (no return values —
        flush callers only need the write to land)."""
        now = time.time()
        statements = []
        for key, amount in deltas.items():
            # Same upsert shape as increment(): atomic add, preserve
            # any existing TTL (metrics counters carry none).
            statements.append(
                (
                    "INSERT INTO state (namespace, key, value, expires_at) "
                    "VALUES (?, ?, ?, NULL) "
                    "ON CONFLICT(namespace, key) DO UPDATE SET "
                    "value = CAST("
                    "  (CASE WHEN state.expires_at IS NULL OR ? <= state.expires_at "
                    "   THEN CAST(state.value AS INTEGER) ELSE 0 END) "
                    "  + ? AS TEXT), "
                    "expires_at = COALESCE(excluded.expires_at, state.expires_at)",
                    (namespace, key, self._serialise(amount), now, amount),
                )
            )
        with self._lock:
            self._transaction(statements)

    def set_many(self, namespace: str, values: dict) -> None:
        """Apply gauge writes in one transaction."""
        statements = [
            (
                "INSERT OR REPLACE INTO state (namespace, key, value, expires_at) "
                "VALUES (?, ?, ?, NULL)",
                (namespace, key, self._serialise(value)),
            )
            for key, value in values.items()
        ]
        with self._lock:
            self._transaction(statements)

    def items(self, namespace: str) -> list:
        """All live ``(key, value)`` pairs in one SELECT — expired rows
        filtered in SQL so callers never see them."""
        now = time.time()
        with self._lock:
            rows = self._exec(
                "SELECT key, value FROM state "
                "WHERE namespace=? AND (expires_at IS NULL OR expires_at > ?)",
                (namespace, now),
            ).fetchall()
        return [(key, self._deserialise(raw)) for key, raw in rows]

    def delete_many(self, namespace: str, keys) -> None:
        """Delete keys in chunked single statements — SQLite's bound-
        parameter limit (999) caps each IN clause; each chunk is one
        transaction via ``_transaction``."""
        keys = list(keys)
        if not keys:
            return
        with self._lock:
            for i in range(0, len(keys), 500):
                chunk = keys[i : i + 500]
                placeholders = ",".join("?" for _ in chunk)
                self._transaction(
                    [
                        (
                            f"DELETE FROM state WHERE namespace=? AND key IN ({placeholders})",
                            (namespace, *chunk),
                        )
                    ]
                )

    def close(self):
        """Close."""
        with self._lock:
            self._conn.close()


# ---------------------------------------------------------------------------
# Backend selection
# ---------------------------------------------------------------------------

_backend: StateBackend | None = None
# True when the configured sqlite backend failed and the process is
# running on the degraded in-memory fallback — callers can enforce
# fail-closed semantics on security-critical reads.
_backend_fallback = False


def backend_degraded() -> bool:
    """True when shared state is running on the in-memory fallback
    after a sqlite init failure (cross-process guarantees degraded)."""
    return _backend_fallback


def shared_state_strict() -> bool:
    """Fail-closed shared-state policy flag.

    When true, callers that cannot reach the backend must DENY the
    protected operation (revocation check → revoked, expiry check →
    dead, session validation → fail) rather than degrade to
    process-local state — a revoked/expired session must never be
    re-admitted because the witness is unreachable.
    """
    return env_flag("SHARED_STATE_STRICT", "")


def sqlite_stats() -> dict:
    """Return a snapshot of in-process SQLite op statistics.

    ``{ops, lock_errors, total_ms}`` — consumed by the /metrics
    render path. In-process by design: the metric counters persist
    through this backend and would recurse.
    """
    return dict(SQLiteBackend._STATS)


def _default_sqlite_path() -> str:
    from vnc_remote_secure.core.paths import get_run_dir

    return os.path.join(get_run_dir(), "shared_state.db")


def get_backend() -> StateBackend:
    """Return the configured shared-state backend.

    The backend is selected via ``SHARED_STATE_BACKEND``:
    - ``memory``: in-process dict (test/dev only).
    - ``sqlite``: SQLite file at ``SHARED_STATE_DB_PATH`` (defaults to
      ``<run_dir>/shared_state.db``).
    """
    global _backend, _backend_fallback
    if _backend is not None:
        return _backend
    choice = os.environ.get("SHARED_STATE_BACKEND", BACKEND_SQLITE).lower()
    if choice == BACKEND_SQLITE:
        db_path = os.environ.get("SHARED_STATE_DB_PATH", _default_sqlite_path())
        try:
            _backend = SQLiteBackend(db_path)
            logger.info("Shared state backend: sqlite (%s)", db_path)
        except Exception as exc:  # noqa: BLE001 - degrade, don't break auth
            # A broken run-dir/DB must not take down every auth check in
            # the process (500 on login, health, terminal). Degrade to
            # the in-memory backend and scream loudly — single-use and
            # revocation guarantees become single-process until fixed.
            logger.exception(
                "Shared state sqlite backend failed (%s); falling back "
                "to in-memory state — cross-process single-use and "
                "revocation guarantees are degraded until this is fixed",
                exc,
            )
            from vnc_remote_secure.monitoring.prometheus import inc_counter

            inc_counter("vnc_remote_shared_state_errors_total", "op=backend_init_fallback")
            if shared_state_strict():
                # Fail-closed mode: a degraded backend weakens
                # single-use/revocation/rate-limit guarantees to
                # per-process scope — under strict policy that is a
                # startup failure, not a degradation.
                raise RuntimeError(
                    "SHARED_STATE_STRICT: sqlite backend failed to "
                    "initialise — refusing to run with degraded "
                    "in-memory shared state"
                ) from exc
            _backend = MemoryBackend()
            _backend_fallback = True
    else:
        _backend = MemoryBackend()
        logger.debug("Shared state backend: memory")
    return _backend


def reset_backend():
    """Reset the global backend (for testing)."""
    global _backend, _backend_fallback
    if _backend is not None:
        _backend.close()
    _backend = None
    _backend_fallback = False
