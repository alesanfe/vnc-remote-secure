"""Test fixtures for VNC Remote Secure.

Isolates runtime state (PID files, session stores, ephemeral sessions)
into a per-test-session temporary directory so tests do not pollute or
read from the real system runtime directory.
"""

import contextlib
import os

import pytest

# Hard test-mode barrier: while this is set, any real host mutation
# (writing a repo-root .env, creating a repo-path backup, spawning a
# detached runner, running a package upgrade) raises
# core.test_isolation.TestIsolationError instead of silently touching
# the developer's machine — a code path that forgets a patch aborts
# loudly rather than rotating a real credential.
os.environ.setdefault("VRS_TEST_MODE", "1")

# Collection-time barrier: several service modules run load_env_file()
# at import (services/{terminal,terminal_common,vnc}.py). pytest imports
# every test module during collection — before any fixture runs — so on
# a host with a real deployment .env the merged credentials
# (USER_UI_PASSWORD, USER_UI_USERNAME, ...) land in os.environ for the
# whole run: the _restore_environ snapshot then contains them, and
# USER_UI_* outranks the monkeypatched TTYD_* inside authenticate().
# Marking the default merge as done here makes those import-time calls
# no-ops; explicit load_env_file(path) calls still load.
import vnc_remote_secure.core.config as _config_mod

_config_mod._ENV_LOADED = True

# Hypothesis deadlines flake under load (CI/loaded dev machines): a
# 200ms per-example budget is a timing assertion, not a correctness
# signal, and these tests exercise validators/parsers whose runtime
# varies with system contention. Disable the deadline globally; the
# per-test max_examples bounds still apply.
try:
    from hypothesis import HealthCheck, settings

    settings.register_profile("vncrs", deadline=None, suppress_health_check=[HealthCheck.too_slow])
    settings.load_profile("vncrs")
except ImportError:
    pass


@pytest.fixture(autouse=True)
def _isolate_run_dir(monkeypatch, tmp_path):
    r"""Redirect get_run_dir() to a temporary directory for every test.

    This prevents tests from reading/writing the real /run/vnc-remote-secure
    (Linux) or C:\\ProgramData\\VncRemoteSecure\\run (Windows) directory,
    which would leak session state across test runs and across CLI
    invocations during development.
    """
    run_dir = tmp_path / "run"
    log_dir = tmp_path / "logs"
    data_dir = tmp_path / "data"
    config_dir = tmp_path / "config"
    ssl_dir = tmp_path / "ssl"
    for d in (run_dir, log_dir, data_dir, config_dir, ssl_dir):
        d.mkdir(exist_ok=True)

    # Patch the path helpers at the source so all callers see the temp
    # paths (audit.jsonl, PID files, session stores, certs).
    from vnc_remote_secure.core import paths as paths_mod

    _overrides = {
        "get_run_dir": run_dir,
        "get_log_dir": log_dir,
        "get_data_dir": data_dir,
        "get_config_dir": config_dir,
        "get_ssl_dir": ssl_dir,
    }
    for fname, target in _overrides.items():
        monkeypatch.setattr(paths_mod, fname, lambda t=target: str(t))

    # Modules that bound the path helpers at TOP LEVEL via
    # ``from paths import get_run_dir`` hold a reference to the
    # original function — patching the module attribute alone leaves
    # them writing to the real run dir (a test run previously leaked
    # generated_credentials.env into the real %LOCALAPPDATA%).
    # Rebind the name inside every loaded vnc_remote_secure module —
    # walking sys.modules instead of a hardcoded list means NEW modules
    # (a fresh security/webauthn.py binding get_data_dir once leaked a
    # test credential store into the real data dir) are covered
    # automatically. Modules imported lazily at call time resolve the
    # patched source attribute anyway.
    import sys as _sys

    for mod in list(_sys.modules.values()):
        if mod is None or not getattr(mod, "__name__", "").startswith("vnc_remote_secure."):
            continue
        for fname, target in _overrides.items():
            if getattr(mod, fname, None) is not None:
                monkeypatch.setattr(mod, fname, lambda t=target: str(t))

    # Also reset the global ephemeral session store so each test starts
    # fresh (the store caches itself in a module-level singleton).
    import vnc_remote_secure.security.ephemeral_sessions as ephem_mod

    monkeypatch.setattr(ephem_mod, "_store", None)

    # shared_state._backend is also a process-wide singleton — created
    # lazily against the run_dir of whichever test touched it first.
    # Without a reset, revocations / operator-epoch bumps leak between
    # tests (a bump at T makes a sibling test's cookie created in the
    # same int(T) second verify as False — flake seen on Windows CI).
    from vnc_remote_secure.security import shared_state as shared_state_mod

    shared_state_mod.reset_backend()

    # TST-001: pin the sqlite backend to a per-test path via the env
    # override get_backend() honours first — no get_run_dir()/XDG
    # resolution can ever point a test at the real deployment state
    # (/run/user/1000/vnc-remote-secure/shared_state.db on this host),
    # and pytest-xdist workers get distinct files via tmp_path.
    monkeypatch.setenv("SHARED_STATE_DB_PATH", str(run_dir / "shared_state.db"))

    # Prevent ambient .env / config.env leakage: mark the default env
    # merge as already done so load_env_file() is a no-op during the
    # test. Tests that need a specific file can still call
    # load_env_file(path) explicitly (explicit paths always load).
    # Without this, the real .env on the developer machine changes
    # test outcomes (e.g. a LANDING_PASSWORD present locally turns
    # fallback-app tests into 401s).
    import vnc_remote_secure.core.config as config_mod

    monkeypatch.setattr(config_mod, "_ENV_LOADED", True)

    # Audit sinks are read from os.environ at call time — a developer
    # shell exporting AUDIT_LOG_FILE/AUDIT_MIRROR_FILE would write real
    # audit entries during tests. Scrub them unless a test sets them
    # explicitly (it can monkeypatch.setenv itself).
    monkeypatch.delenv("AUDIT_LOG_FILE", raising=False)
    monkeypatch.delenv("AUDIT_MIRROR_FILE", raising=False)
    yield
    # Close the backend before pytest reaps tmp_path — on Windows an
    # open SQLite handle makes the cleanup fail.
    shared_state_mod.reset_backend()


@pytest.fixture(autouse=True)
def _drain_ws_revocation_watchers():
    """Cancel revocation-watcher tasks orphaned by closed event loops.

    Services spawn ``watch_shared_revocation_async`` tasks with a 5 s
    poll interval; tests finish (and their ``asyncio.run`` loop dies)
    before the first tick, so the tasks are GC'd while pending — the
    ``Task was destroyed but it is pending`` noise. Cancelling them
    marks the future done even when the loop is already closed.
    """
    yield
    try:
        from vnc_remote_secure.security import websocket_registry as wr

        for task in list(wr._watcher_tasks):
            if not task.done():
                with contextlib.suppress(RuntimeError):
                    task.cancel()
        wr._watcher_tasks.clear()
        # Registered-but-never-closed fake connections leak across
        # tests via the process-global registry.
        reg = wr._registry
        if reg is not None:
            with reg._lock:
                reg._connections.clear()
                reg._by_session.clear()
                reg._by_ip.clear()
                reg._resource_counts.clear()
    except Exception:  # noqa: BLE001 - teardown best-effort
        pass


_SHARED_STATE_TEST_NAMESPACES = (
    "rate_limit_lockouts",
    "rate_limit_attempts",
    "rate_limit_general",
    "websocket_revoked_sessions",
    "ephemeral_revoked_sessions",
    "ephemeral_consumed",
    "ephemeral_uses",
    "mfa_last_step",
    "mfa_used_steps",
    "mfa_used_recovery_codes",
    "step_up_auth_times",
    "step_up_grants",
    "step_up_consumed",
    "webauthn_challenges",
    "maintenance",
    "api_rate",
    "op_revoked_sessions",
    "op_revoked_users",
    "op_sessions",
    "web_auth_context",
    "ops_jobs",
    "ops_job_claims",
    "ops_job_locks",
)


@pytest.fixture(autouse=True)
def _restore_environ():
    """Snapshot os.environ and restore it after every test.

    Code paths like ``apply_profile()`` and ``load_env_file()`` write
    os.environ permanently — monkeypatch cannot undo them. A leaked
    BIND_HOST=0.0.0.0 from a profile test silently flips every later
    get_config() host key, for example.
    """
    import os

    snapshot = dict(os.environ)
    yield
    for key in [k for k in os.environ if k not in snapshot]:
        os.environ.pop(key, None)
    for key, val in snapshot.items():
        if os.environ.get(key) != val:
            os.environ[key] = val


@pytest.fixture(autouse=True)
def _restore_package_log_propagation():
    """Restore the ``vnc_remote_secure`` logger's handlers/level/propagate
    after every test.

    ``core.logging.setup_logging()`` sets ``propagate = False`` on the
    ``vnc_remote_secure`` logger — deliberately, to avoid duplicate
    stderr output in production. But caplog captures at the *root*
    logger, so any test that triggers setup_logging() blinds caplog
    for every later test in the process (order-dependent flake).

    It also leaves a ``StreamHandler`` bound to *that test's*
    ``sys.stderr`` capture object: the next ``setup_logging()`` call
    sees non-empty ``logger.handlers`` and discards its fresh handler,
    so records go to a dead stream and ``capsys`` reads nothing —
    another order-dependent flake (pytest-randomly shuffles order).
    Snapshot and restore the whole mutable logging state instead.
    """
    import logging

    lg = logging.getLogger("vnc_remote_secure")
    saved = (lg.handlers[:], lg.level, lg.propagate)
    yield
    lg.handlers[:] = saved[0]
    lg.setLevel(saved[1])
    lg.propagate = saved[2]


@pytest.fixture(autouse=True)
def _clear_shared_state_namespaces():
    """Wipe shared-state test namespaces after every test.

    Lockouts, revocations, single-use claims and step-up times live in
    the sqlite backend, not the Python objects — a test that triggers
    one otherwise poisons every later test touching the same session
    id, client IP or username.
    """
    yield
    try:
        from vnc_remote_secure.security.shared_state import get_backend

        be = get_backend()
        for ns in _SHARED_STATE_TEST_NAMESPACES:
            for k in list(be.list_keys(ns)):
                be.delete(ns, k)
    except Exception:  # noqa: BLE001 - teardown best-effort
        pass


_CWD_LITTER_ALLOWLIST = {
    ".coverage",
    ".coverage.xml",
    "coverage.xml",
    "htmlcov",
    ".pytest_cache",
    ".hypothesis",
    "__pycache__",
    "mutants",
    "bandit-report.json",
    "test-results",
    "playwright-report",
    "audit-evidence",
    ".mutmut-cache",
}


@pytest.fixture(autouse=True, scope="session")
def _guard_cwd_litter():
    """Fail when a test leaves stray top-level artifacts in the repo.

    A code path resolving a bogus Windows-style drive name
    (``Z:/nonexistent``) or writing relative to cwd litters the repo
    root — the audit-mirror test silently mkdir()d ``./Z:`` on POSIX
    until the path was made deterministic. Comparing the top-level
    entry set before/after the session catches any cwd-relative
    write a test forgot to redirect to tmp_path.
    """
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    before = set(os.listdir(root))
    yield
    strays = {e for e in set(os.listdir(root)) - before if e not in _CWD_LITTER_ALLOWLIST}
    if strays:
        pytest.fail(f"Test session left stray artifacts in the repo root: {sorted(strays)}")


# ---------------------------------------------------------------------------
# Shared test helpers — reduce per-file boilerplate
# ---------------------------------------------------------------------------


@pytest.fixture
def ns():
    """Namespace factory: ns(session_action='list') -> argparse
    Namespace. Replaces the per-file _args() builders."""
    from argparse import Namespace

    return lambda **kw: Namespace(**kw)


@pytest.fixture
def asgi_server():
    """Spawn a FastAPI app on a real uvicorn instance (ephemeral port).

    The portal tests exercise the real HTTP surface — they must see a
    real socket, not the ASGI transport double. Usage::

        port = asgi_server(create_app())   # yields the bound port

    The uvicorn server runs in a daemon thread and is stopped on
    teardown.
    """
    import threading
    import time

    import uvicorn

    servers = []

    def _spawn(app):
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=0,
            log_level="error",
            access_log=False,
            # Same rule as production main(): the app's own
            # TRUSTED_PROXY gate decides whether X-Forwarded-* counts —
            # uvicorn must not trust them implicitly.
            proxy_headers=False,
            # NOTE: ws backend stays default — this fixture also hosts
            # WS apps whose send_denial_response() path breaks under
            # uvicorn's websockets-sansio (duplicated Content-Length).
        )
        server = uvicorn.Server(config)
        t = threading.Thread(target=server.run, daemon=True)
        t.start()
        deadline = time.time() + 10
        while not server.started:
            if time.time() > deadline:
                raise RuntimeError("uvicorn did not start")
            time.sleep(0.01)
        port = server.servers[0].sockets[0].getsockname()[1]
        servers.append((server, t))
        return port

    yield _spawn

    for server, t in servers:
        server.should_exit = True
        t.join(timeout=5)


@pytest.fixture
def stub_handler():
    """Bare handler/portal-context stub with mocked write paths.

    Used by novnc/portal tests that drive handler methods without a
    real socket: ``stub_handler(SomeHandler, headers={...},
    path='/?session=x')``.
    """
    from unittest.mock import MagicMock

    def _make(cls, headers=None, path="/", client=("127.0.0.1", 1)):
        h = object.__new__(cls)
        h.headers = headers or {}
        h.client_address = client
        h.path = path
        h.command = "GET"
        h.connection = MagicMock()
        h.wfile = MagicMock()
        h.send_response = MagicMock()
        h.send_header = MagicMock()
        h.end_headers = MagicMock()
        h._ws_error = MagicMock()
        h._record_ws_origin_failure = MagicMock()
        return h

    return _make


@pytest.fixture
def clear_env(monkeypatch):
    """Env scrubber: clear_env('A','B', set={'C':'1'}) — deletes the
    listed vars, then applies the set dict. Replaces the repeated
    delenv loops that precede env-sensitive assertions."""

    def _apply(*keys, set=None):  # noqa: A002 - mirror env API
        for k in keys:
            monkeypatch.delenv(k, raising=False)
        for k, v in (set or {}).items():
            monkeypatch.setenv(k, v)

    return _apply


# Standard metrics dict for landing-page tests (get_system_metrics stub).
FAKE_METRICS = {"hostname": "h", "os": "os", "uptime": "u", "cpu": "c", "memory": "m", "disk": "d"}


@pytest.fixture
def fake_metrics():
    return dict(FAKE_METRICS)
