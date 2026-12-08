#!/usr/bin/env python3
"""
Web Terminal server using FastAPI/Starlette WebSocket + xterm.js.

Canonical web terminal on both platforms (replaced ttyd; ConPTY has
issues on Windows 11 25H2).

Instead of using a PTY/ConPTY, this implements a command executor:
each command sent via WebSocket is executed as a subprocess and the
output is sent back.

Features:
  - Command history (arrow up/down)
  - Tab completion for files/dirs and basic commands
  - Multi-line paste support
  - Ctrl+C interrupt
  - cd/pwd/cls/exit/help built-in commands
  - ANSI color support
  - PowerShell/cmd.exe backend on Windows; POSIX shell (WEBTERM_SHELL,
    default bash) on Linux — the service manager runs this module on
    both platforms
"""

import asyncio
import json
import logging
import os
import subprocess
import sys
import threading

from vnc_remote_secure.core.errors import log_exception
from vnc_remote_secure.security.http_auth import (
    check_terminal_auth,
    client_ip_from,
    cookie_value,
    extract_bearer_token,
)

logger = logging.getLogger(__name__)

# Credentials are read from the environment via get_config()/env_flag —
# no import-time .env load: CFG-001 keeps os.environ mutation out of
# module scope; entry points load it at the composition root.
# Configuration - credentials read from environment, never hardcoded
from contextlib import suppress

from vnc_remote_secure.core.config import env_flag
from vnc_remote_secure.core.constants import (
    DEFAULT_CMD_TIMEOUT,
    DEFAULT_MAX_OUTPUT,
)
from vnc_remote_secure.services.terminal_common import _config
from vnc_remote_secure.services.terminal_completion import (
    _complete_path_glob,
    _complete_windows_command,
)
from vnc_remote_secure.services.terminal_spawn import (  # noqa: F401
    _assign_to_kill_job,
    _build_child_env,
    _build_subprocess_args,
    _bwrap_usable,
    _child_rlimits,
    _kill_process_tree,
    _restricted_user_prefix,
    _sandbox_prefix,
    _shell_allowed,
    _terminal_home,
)

# Common commands for tab completion (no duplicates)
if os.name == "posix":
    COMMON_COMMANDS = [
        "ls",
        "cd",
        "echo",
        "cat",
        "cp",
        "rm",
        "mv",
        "mkdir",
        "rmdir",
        "ps",
        "kill",
        "ip",
        "ss",
        "netstat",
        "ping",
        "traceroute",
        "uname",
        "python",
        "python3",
        "pip",
        "git",
        "node",
        "npm",
        "which",
        "grep",
        "find",
        "sort",
        "env",
        "export",
        "hostname",
        "whoami",
        "clear",
        "head",
        "tail",
        "df",
        "du",
        "top",
        "systemctl",
        "curl",
        "wget",
        "tar",
        "chmod",
        "chown",
        "ssh",
        "scp",
        "bash",
        "sh",
        "exit",
        "help",
    ]
else:
    COMMON_COMMANDS = [
        "dir",
        "cd",
        "echo",
        "type",
        "copy",
        "del",
        "move",
        "ren",
        "mkdir",
        "rmdir",
        "tasklist",
        "taskkill",
        "ipconfig",
        "netstat",
        "ping",
        "tracert",
        "systeminfo",
        "python",
        "python3",
        "pip",
        "git",
        "node",
        "npm",
        "where",
        "findstr",
        "sort",
        "set",
        "setx",
        "hostname",
        "whoami",
        "ver",
        "vol",
        "tree",
        "attrib",
        "fc",
        "powershell",
        "cmd",
        "cls",
        "exit",
        "help",
        "color",
        "title",
        "prompt",
        "netsh",
        "sc",
        "wmic",
        "chkdsk",
        "format",
        "label",
        "subst",
    ]


def _portal_terminal_url(host_header: str) -> str:
    """Landing-portal URL of the React terminal page.

    Deployments fronted by nginx (PUBLIC_BASE_URL / NGINX_ENABLED)
    serve the portal on the same public origin — appending
    ``:{landing_port}`` produced ``https://host:8000/terminal``, a
    port that is loopback-only behind the proxy (ERR_CONNECTION_REFUSED).
    Direct port-only access keeps the legacy ``host:landing_port`` form.
    """
    cfg = _config()
    from vnc_remote_secure.core.config import env_flag
    from vnc_remote_secure.core.share_url import share_base_url

    if os.environ.get("PUBLIC_BASE_URL", "").strip() or env_flag("NGINX_ENABLED", "false"):
        return f"{share_base_url()}/terminal"
    from vnc_remote_secure.security.certificates import create_ssl_context

    proto = "https" if create_ssl_context(cfg.get("ssl_cert"), cfg.get("ssl_key")) else "http"
    host = (host_header or "").split(":")[0] or "127.0.0.1"
    return f'{proto}://{host}:{cfg["landing_port"]}/terminal'


def _root_security_headers(tls_enabled: bool) -> dict:
    """Security headers for the redirect response."""
    from vnc_remote_secure.security.http_headers import get_security_headers

    headers = get_security_headers(tls_enabled=tls_enabled)
    # The only response this route emits is a redirect to the React
    # terminal page — the strict 'self' CSP applies (an explicit
    # CSP_POLICY env override still wins).
    if not os.environ.get("CSP_POLICY"):
        headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; "
            "connect-src 'self' wss: ws:; "
            "font-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'"
        )
    return headers


def _basic_auth_enabled() -> bool:
    """Whether the legacy TTYD_* Basic credential surface is enabled.

    ``TERMINAL_BASIC_AUTH=false`` removes it: Basic is the broadest
    credential type the terminal accepts (a reusable shared password
    with no expiry/revocation), so hardened deployments can force
    token-only auth (ephemeral cookie, bearer, operator session).
    """
    return env_flag("TERMINAL_BASIC_AUTH", "true")


def _is_origin_allowed(origin):
    """Reject WebSocket connections from unknown origins (prevents CSWSH).

    Delegates to the canonical auth-gateway origin list so every
    WebSocket service enforces the same policy (ALLOWED_ORIGINS +
    DUCK_DOMAIN + local service ports + LAN IPs).
    """
    if not origin:
        return False
    from vnc_remote_secure.security.auth_gateway import (
        check_origin as _gw_check_origin,
    )
    from vnc_remote_secure.security.auth_gateway import (
        get_allowed_origins as _gw_get_allowed_origins,
    )

    # The gateway check covers the allowlist AND the ALLOWED_LAN_IPS
    # exception — the same policy every other service enforces.
    if _gw_check_origin(origin, _gw_get_allowed_origins()):
        return True
    logger.warning("Rejected WebSocket from origin: %s", origin)
    return False


# Shell allowlist for WEBTERM_SHELL (§6): an arbitrary binary as
# "shell" would execute `binary -c <remote command>` — restricting
# to real shells keeps the env var from becoming a code-exec
# primitive via configuration.
def _help_text():
    """Return the help text shown by the 'help' built-in command."""
    return (
        "\r\n\x1b[36mAvailable commands:\x1b[0m\r\n"
        "  \x1b[33mAny system command\x1b[0m  - dir, echo, python, etc.\r\n"
        "  \x1b[33mcls/clear\x1b[0m          - Clear screen\r\n"
        "  \x1b[33mhistory\x1b[0m            - Show command history\r\n"
        "  \x1b[33mexit/quit\x1b[0m          - Disconnect\r\n"
        "  \x1b[33mhelp\x1b[0m               - Show this help\r\n"
        "\r\n\x1b[90mTips: Arrow Up/Down for history, Tab for completion\x1b[0m\r\n"
    )


def _history_text(history):
    """Return the text shown by the 'history' built-in command."""
    if not history:
        return "\r\n\x1b[90mNo commands in history.\x1b[0m\r\n"
    lines = ["\r\n"]
    for i, cmd in enumerate(history, 1):
        lines.append(f"  \x1b[90m{i:4d}\x1b[0m  {cmd}\r\n")
    return "".join(lines)


def _clear_text():
    """Return the escape sequence that clears the screen."""
    return "\x1b[2J\x1b[H"


def _interrupt_text():
    """Return the text emitted on Ctrl+C interrupt."""
    return "\r\n\x1b[31m^C\x1b[0m\r\n"


# REL-005 — concurrent connection cap. Each open terminal spawns shell
# processes on demand; an unbounded connection count is a resource-
# exhaustion vector even behind auth (stolen cookie, careless operator
# with 50 tabs). The cap is deliberately generous for interactive use
# and configurable via TERMINAL_MAX_CONNECTIONS (0 disables).
_active_connections = 0
_active_connections_lock = threading.Lock()


def _max_connections() -> int:
    try:
        return int(os.environ.get("TERMINAL_MAX_CONNECTIONS", "10"))
    except ValueError:
        return 10


def _try_acquire_connection() -> bool:
    """Atomically take a connection slot, respecting the configured cap."""
    global _active_connections
    limit = _max_connections()
    if limit <= 0:
        return True
    with _active_connections_lock:
        if _active_connections >= limit:
            return False
        _active_connections += 1
        return True


def _release_connection() -> None:
    global _active_connections
    with _active_connections_lock:
        _active_connections = max(0, _active_connections - 1)


class _WSRequest:
    """Duck-typed request shim over a Starlette WebSocket.

    Exposes ``headers``, ``remote_ip`` and ``host`` — the attributes
    the terminal auth path read off ``self.request``.
    """

    def __init__(self, websocket):
        self.headers = websocket.headers
        self.remote_ip = websocket.client.host if websocket.client else ""
        self.host = websocket.headers.get("host", "")


class _LoopAdapter:
    """Callback-scheduling shim over an asyncio loop.

    The drain threads call ``add_callback(fn, *args)``;
    ``call_soon_threadsafe`` is the asyncio equivalent. ``time()``
    returns the loop's monotonic clock — the idle watchdog compares
    it against ``_last_activity``.
    """

    def __init__(self, loop):
        self._loop = loop

    def add_callback(self, fn, *args, **kwargs):
        self._loop.call_soon_threadsafe(fn, *args, **kwargs)

    def time(self):
        return self._loop.time()


class _IdleWatcher:
    """Periodic idle check, framework-free (thread + Event)."""

    def __init__(self, check, interval=30.0):
        self._check = check
        self._interval = interval
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._stop.wait(self._interval):
            try:
                self._check()
            except Exception:  # noqa: BLE001 - watchdog never dies loud
                pass

    def stop(self):
        self._stop.set()


class TerminalWebSocket:
    """Command executor terminal — one instance per WebSocket.

    Not a framework handler anymore: the FastAPI route in
    :func:`make_app` owns the socket lifecycle and delegates to this
    session object, which keeps the same method surface the tests and
    drain threads use (``write_message``/``close`` schedule onto the
    running loop, so they are callable from any thread).
    """

    main_loop: "_LoopAdapter | None" = None
    # Terminal commands are short JSON envelopes — a multi-MB frame is
    # only a memory-exhaustion attempt.
    max_message_size = 64 * 1024

    def __init__(self, websocket):
        self.websocket = websocket
        self.request = _WSRequest(websocket)
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:  # pragma: no cover - outside a loop
            loop = None
        self._loop = loop
        self.current_process = None

    # -- transport primitives ----------------------------------------
    def write_message(self, message, binary=False):
        """Send a frame — callable from any thread (drain threads
        produce output off-loop)."""
        self._touch_activity()
        ws = self.websocket
        loop = self._loop
        if ws is None or loop is None:
            return
        coro = ws.send_bytes(message) if binary else ws.send_text(message)
        fut = asyncio.run_coroutine_threadsafe(coro, loop)

        def _discard(f):
            try:
                f.result()
            except Exception as e:  # noqa: BLE001 - socket may be closed
                logger.debug("Terminal send failed: %s", e)

        fut.add_done_callback(_discard)
        return fut

    def close(self, code=1000, reason=""):
        """Close the socket — callable pre- or post-accept."""
        ws = self.websocket
        loop = self._loop
        if ws is None or loop is None:
            return
        # Before accept, close must be awaited by the ASGI handler itself.
        # Scheduling it here only queues a coroutine on the same loop; the
        # auth method then returns immediately, uvicorn sees the app finish
        # without a websocket response and reports a spurious HTTP 500.
        try:
            from starlette.websockets import WebSocketState

            if getattr(ws, "client_state", None) == WebSocketState.CONNECTING:
                self._close_before_accept = (code, reason)
                return None
        except Exception:  # noqa: BLE001 - non-Starlette test doubles
            pass
        fut = asyncio.run_coroutine_threadsafe(ws.close(code=code, reason=reason), loop)

        def _discard(f):
            try:
                f.result()
            except Exception as e:  # noqa: BLE001
                logger.debug("Terminal close failed: %s", e)

        fut.add_done_callback(_discard)
        return fut

    def _step_up_required(self, session_cookie, bearer, op_sid="", close_on_fail=True):
        """Enforce AAL2 step-up for operator sessions — a fresh single-use
        grant bound to ``open_terminal`` on this session, minted by
        ``POST /api/v1/step-up`` after the operator re-presents password
        plus the enrolled second factor. A cookie-renewed session or a
        bare recent login is not enough to open an operator shell.

        Applies to operator sessions — skipped only when the ephemeral
        cookie is the SOLE credential: a session already permission-bound
        has no username for step-up to challenge.
        """
        if not (bearer or session_cookie):
            return True
        from vnc_remote_secure.security.auth_gateway import check_authenticated
        from vnc_remote_secure.security.step_up_auth import consume_step_up

        _authed, ws_user = check_authenticated(session_cookie, bearer)
        if ws_user:
            if not consume_step_up(ws_user, "open_terminal", "", sid=op_sid):
                if close_on_fail:
                    self.close(code=1008, reason="step-up required")
                return False
            from vnc_remote_secure.security.auth_policy import (
                auth_context_for,
                evaluate,
                session_id_for_cookie,
            )

            sid = session_id_for_cookie(session_cookie) if session_cookie else None
            decision = evaluate("open_terminal", auth_context_for(sid or ""))
            if not decision.allowed:
                if close_on_fail:
                    self.close(code=1008, reason=f"Auth policy: {decision.reason_code}")
                return False
        return True

    def _authenticate(self):
        """Authenticate the WebSocket upgrade. Returns True when allowed.

        Token credentials (ephemeral cookie, bearer, session cookie)
        resolve through the gateway's single enforcement tree; the
        legacy basic-auth path falls back to ``check_terminal_auth``.
        """
        auth = self.request.headers.get("Authorization", "")
        bearer = extract_bearer_token(auth)
        cookie = self.request.headers.get("Cookie", "")
        session_cookie = cookie_value(cookie, "vnc_session")
        eph = cookie_value(cookie, "vnc_ephemeral")
        if not (eph or bearer or session_cookie):
            if not _basic_auth_enabled():
                # TERMINAL_BASIC_AUTH=false: the legacy TTYD_*
                # credential surface is disabled — only token
                # credentials (ephemeral/bearer/session) authenticate.
                self.close(code=1008, reason="Basic auth disabled")
                return False
            if not check_terminal_auth(
                auth, client_ip=client_ip_from(self.request.headers, self.request.remote_ip)
            ):
                self.close(code=1008, reason="Unauthorized")
                return False
            self._ws_conn_id = None
            return True

        from vnc_remote_secure.security.auth_gateway import (
            check_websocket_upgrade,
            register_websocket_connection,
        )

        allowed, reason = check_websocket_upgrade(
            origin=self.request.headers.get("Origin", ""),
            cookie_value=session_cookie,
            bearer_token=bearer,
            resource="terminal",
            # terminal_view admits view-only sessions; command
            # execution is gated separately by terminal_write.
            required_permission="terminal_view",
            client_ip=client_ip_from(self.request.headers, self.request.remote_ip),
            ephemeral_cookie=eph,
        )
        if not allowed:
            # A stale/invalid cookie must not shadow valid Basic
            # credentials: token precedence means a VALID token wins,
            # never that a garbage token is worse than no token. The
            # edge-injected Basic identity (post-SSO) is exactly as
            # strong as the cookie path, so falling back costs nothing.
            if (
                _basic_auth_enabled()
                and auth
                and check_terminal_auth(
                    auth, client_ip=client_ip_from(self.request.headers, self.request.remote_ip)
                )
            ):
                self._ws_conn_id = None
                return True
            self.close(code=1008, reason=reason)
            return False
        # RBAC split: an ephemeral session needs terminal_write to run
        # commands; terminal_view only opens a read-only terminal
        # (builtins work, subprocesses don't). Operator sessions
        # (cookie/bearer/Basic) are not permission-bound.
        self._terminal_write = True
        if eph:
            from vnc_remote_secure.security.ephemeral_sessions import check_session_permission

            self._terminal_write = check_session_permission(
                eph,
                "terminal_write",
                resource="terminal",
                client_ip=client_ip_from(self.request.headers, self.request.remote_ip),
            )
        if not self._step_up_required(
            session_cookie, bearer, op_sid=cookie_value(cookie, "vnc_op"), close_on_fail=False
        ):
            if (
                _basic_auth_enabled()
                and auth
                and check_terminal_auth(
                    auth, client_ip=client_ip_from(self.request.headers, self.request.remote_ip)
                )
            ):
                self._ws_conn_id = None
                return True
            self.close(code=1008, reason="step-up required")
            return False
        # Register the connection so revocation can close it live.
        token = eph or bearer or session_cookie
        self._ws_conn_id = register_websocket_connection(
            token,
            self.close,
            resource="terminal",
            client_ip=self.request.remote_ip or "",
        )
        if self._ws_conn_id is None:
            self.close(code=1008, reason="Session revoked")
            return False
        # Cross-process revocation watcher — a CLI-issued revoke
        # only marks shared state; this closes the live socket.
        from vnc_remote_secure.security.websocket_registry import (
            start_revocation_watcher,
        )

        start_revocation_watcher(token)
        return True

    def open(self):
        """Open."""
        self.current_process = None
        import time as _time

        self._opened_at = _time.time()
        home = _terminal_home()
        self.cwd = home if os.path.isdir(home) else ("C:\\" if os.name == "nt" else "/")
        self.history = []
        logger.info("Client connected from %s", self.request.remote_ip)
        # A terminal is remote code execution — its open/close must
        # land in the audit trail (identity, duration; never commands).
        from vnc_remote_secure.security.audit import audit_event

        audit_event("terminal_open", detail="web terminal session started")

        # Idle timeout: an unattended terminal is an open shell on the
        # server — close it rather than leave it authenticated forever.
        # Activity = client input AND server output (a user watching a
        # long-running tail stays connected). 0 disables.
        try:
            self._idle_timeout = int(os.environ.get("TERMINAL_IDLE_TIMEOUT", "900"))
        except ValueError:
            self._idle_timeout = 900
        self._last_activity = self._now()
        self._idle_cb = None
        if self._idle_timeout > 0:
            self._idle_cb = _IdleWatcher(self._check_idle, 30.0)
            self._idle_cb.start()
        # Message rate cap: nobody types 30 commands/s — a flood is a
        # fork/spawn DoS against the shell channel, not usage.
        import collections

        self._msg_times = collections.deque()
        try:
            self._msg_rate = int(os.environ.get("TERMINAL_MSG_RATE", "30"))
        except ValueError:
            self._msg_rate = 30

        self.write_message("\x1b[36m\r\n  VNC Remote Secure - Web Terminal\r\n\x1b[0m")
        self.write_message(
            f"\x1b[90m  Shell: {_config()['webterm_shell']} | " f"OS: {os.name}\r\n\x1b[0m"
        )
        self.write_message(f"\x1b[90m  Working directory: {self.cwd}\r\n\x1b[0m")
        self.write_message("\x1b[90m  Type 'help' for commands, 'exit' to disconnect.\r\n\x1b[0m")
        self.write_message("\r\n")
        self._send_prompt()

    def _now(self) -> float:
        """Monotonic clock for the idle watchdog."""
        try:
            if self._loop is not None:
                return self._loop.time()
        except Exception:  # noqa: BLE001
            pass
        import time as _time

        return _time.monotonic()

    def _touch_activity(self):
        try:
            self._last_activity = self._now()
        except Exception:  # noqa: BLE001
            pass

    def _check_idle(self):
        """Close the socket when no input/output for idle_timeout s."""
        if self._now() - getattr(self, "_last_activity", 0) > self._idle_timeout:
            logger.info("Terminal idle for %ss — closing", self._idle_timeout)
            try:
                self.write_message("\r\n\x1b[33m[session closed: idle timeout]\x1b[0m\r\n")
            except Exception:  # noqa: BLE001
                pass
            self.close(code=1000, reason="idle timeout")

    def on_close(self):
        """Clean up on WebSocket close.

        Unregisters the connection from the revocation registry (so
        revoked sessions stop receiving terminal output) and terminates
        any running child process.
        """
        conn_id = getattr(self, "_ws_conn_id", None)
        if conn_id:
            from vnc_remote_secure.security.auth_gateway import (
                unregister_websocket_quiet,
            )

            unregister_websocket_quiet(conn_id)
            self._ws_conn_id = None
        idle_cb = getattr(self, "_idle_cb", None)
        if idle_cb is not None:
            idle_cb.stop()
            self._idle_cb = None
        opened_at = getattr(self, "_opened_at", None)
        if opened_at:
            import time as _time

            from vnc_remote_secure.security.audit import audit_event

            audit_event("terminal_close", detail=f"duration={_time.time() - opened_at:.0f}s")
            self._opened_at = None
        logger.info("Client disconnected")
        # current_process is only assigned after successful auth —
        # sockets rejected in open() raise AttributeError noise here.
        proc = getattr(self, "current_process", None)
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception as e:
                logger.warning("Failed to terminate process on close: %s", e)
            self.current_process = None

    def _send_prompt(self):
        """Send the shell prompt with ANSI color."""
        if _config()["webterm_shell"] == "powershell.exe":
            prompt = f"\x1b[33mPS {self.cwd}>\x1b[0m "
        else:
            short_cwd = self.cwd
            if len(short_cwd) > 35:
                short_cwd = "..." + os.sep + os.path.basename(short_cwd)
            prompt = f"\x1b[33m{short_cwd}>\x1b[0m"
        self.write_message(prompt)

    def _rate_limited(self) -> bool:
        """Sliding 1s-window message cap — a burst of input is fine, a
        sustained flood gets the socket closed."""
        import time as _time

        now = _time.monotonic()
        times = getattr(self, "_msg_times", None)
        if times is None or self._msg_rate <= 0:
            return False
        times.append(now)
        while times and times[0] < now - 1.0:
            times.popleft()
        if len(times) > self._msg_rate:
            logger.warning("Terminal message flood from %s — " "closing", self.request.remote_ip)
            self.close(code=1008, reason="rate limit")
            return True
        return False

    def _builtin_command(self, cmd: str) -> bool:
        """Handle read-only builtins; True when ``cmd`` was one."""
        low = cmd.lower()
        if low in ("exit", "quit"):
            self.write_message("\r\n\x1b[90mGoodbye.\x1b[0m\r\n")
            self.close()
            return True
        if low in ("cls", "clear"):
            self.write_message(_clear_text())
        elif low == "help":
            self.write_message(_help_text())
        elif low == "history":
            self.write_message(_history_text(self.history))
        else:
            return False
        self._send_prompt()
        self._set_busy(False)
        return True

    def _command_allowed(self, cmd: str) -> bool:
        """TERMINAL_COMMAND_ALLOWLIST gate (comma-separated regexes).

        A defense-in-depth knob for deployments where the shell cannot
        drop privileges and terminal access should be scoped to a few
        diagnostics commands.
        """
        allowlist = os.environ.get("TERMINAL_COMMAND_ALLOWLIST", "").strip()
        if not allowlist:
            return True
        import re

        patterns = [p.strip() for p in allowlist.split(",") if p.strip()]
        try:
            return any(re.fullmatch(p, cmd) for p in patterns)
        except re.error:
            logger.exception("Invalid TERMINAL_COMMAND_ALLOWLIST regex — " "denying command")
            return False

    def _on_command(self, msg):
        """Handle a ``command`` terminal message."""
        cmd = msg.get("cmd", "").strip()
        if not cmd:
            self.write_message("\r\n")
            self._send_prompt()
            self._set_busy(False)
            return
        self.history.append(cmd)
        if self._builtin_command(cmd):
            return
        # RBAC split: terminal_view connects and uses read-only
        # builtins, but only terminal_write spawns subprocesses.
        # Operator sessions (no ephemeral cookie) are not
        # permission-bound — _terminal_write stays True for them.
        if not getattr(self, "_terminal_write", True):
            self.write_message(
                "\r\n\x1b[31mView-only terminal session — "
                "command execution requires the terminal_write "
                "permission.\x1b[0m\r\n"
            )
            self._send_prompt()
            self._set_busy(False)
            return
        if not self._command_allowed(cmd):
            self.write_message(
                "\r\n\x1b[31mCommand not allowed by " "TERMINAL_COMMAND_ALLOWLIST\x1b[0m\r\n"
            )
            self._send_prompt()
            self._set_busy(False)
            return
        self._execute_command(cmd)

    def on_message(self, message):
        """On message."""
        self._touch_activity()
        if self._rate_limited():
            return
        try:
            msg = json.loads(message)
        except (json.JSONDecodeError, TypeError) as exc:
            logger.debug("Ignoring malformed terminal message: %s", exc)
            return

        msg_type = msg.get("type")

        if msg_type == "command":
            self._on_command(msg)

        elif msg_type == "interrupt":
            if self.current_process and self.current_process.poll() is None:
                try:
                    self.current_process.terminate()
                    self.current_process.wait(timeout=2)
                    self.write_message(_interrupt_text())
                    self._send_prompt()
                    self._set_busy(False)
                except Exception as e:
                    logger.warning("Failed to terminate process on interrupt: %s", e)
            else:
                self.write_message("\r\n")
                self._send_prompt()
                self._set_busy(False)

        elif msg_type == "complete":
            # Path completion globs the server filesystem — a
            # view-only session could enumerate filenames under the
            # cwd even though it cannot run commands. Gate it behind
            # the same permission as execution.
            if getattr(self, "_terminal_write", True):
                self._handle_completion(msg.get("input", ""))

    def _set_busy(self, busy):
        """Send busy state to client."""
        self.write_message(json.dumps({"type": "busy", "value": busy}))

    def _handle_completion(self, input_str):
        """Handle tab completion request."""
        suggestions = []

        parts = input_str.split()
        if len(parts) <= 1:
            # Completing the command itself
            prefix = parts[0] if parts else input_str
            suggestions = _complete_windows_command(prefix)
        else:
            # Completing a file/directory argument
            path_suggestions = _complete_path_glob(input_str, self.cwd)
            if path_suggestions is None:
                self.write_message(
                    json.dumps({"type": "completion", "suggestions": [], "input": input_str})
                )
                return
            suggestions = path_suggestions

        # Limit suggestions
        suggestions = suggestions[:20]

        self.write_message(
            json.dumps({"type": "completion", "suggestions": suggestions, "input": input_str})
        )

    def _execute_command(self, cmd):
        """Execute a command and stream output.

        SECURITY NOTE:
            This is a full interactive web terminal. Authenticated WebSocket
            clients can execute arbitrary shell commands, including command
            chaining (&&, ||, ;, |). This is intentional — the terminal
            provides full shell access, not a restricted command set.

            Security relies on:
              1. WebSocket authentication (Basic auth on the upgrade request)
              2. Origin checking (rejects cross-origin connections)
              3. ALLOWED_LAN_IPS filtering (optional IP allowlist)
              4. SSL/TLS encryption (when SSL_CERT/SSL_KEY are configured)

            If authentication is compromised, an attacker gains full shell
            access. Ensure strong credentials and network-level controls
            (firewall, VPN) are in place before exposing the terminal.
        """
        self.write_message("\r\n")
        self._set_busy(True)

        # Command timeout (seconds) - prevents infinite-running commands
        CMD_TIMEOUT = DEFAULT_CMD_TIMEOUT
        # Max output size (bytes) - prevents memory exhaustion
        MAX_OUTPUT = DEFAULT_MAX_OUTPUT

        args = _build_subprocess_args(cmd, _config()["webterm_shell"], self.cwd)

        try:
            # Build a sanitized environment for the child process so that
            # secrets loaded from .env (VNC_PASSWORD, TTYD_PASSWD, tokens, etc.)
            # are not exfiltrable via `set`/`env` commands run in the terminal.
            # NOTE: this only hides secrets from the environment — the
            # shell still runs as the service account, which owns
            # .env, <run_dir>/auth_secret.key and the session stores.
            # Real isolation: WEBTERM_USER uid drop or the bwrap
            # filesystem sandbox on POSIX (see _restricted_user_prefix
            # / _sandbox_prefix); AppContainer on Windows (see
            # platform/windows/sandbox.py, TERMINAL_WINDOWS_SANDBOX).
            child_env = _build_child_env()
            # CREATE_NO_WINDOW is Windows-only; on Linux the attribute does
            # not exist and passing it raises AttributeError.
            kwargs = {}
            if sys.platform == "win32":
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            else:
                # Own process group so _kill_process_tree can SIGKILL
                # the shell AND its children without hitting ours.
                kwargs["start_new_session"] = True
                # Resource limits bound a single command's blast
                # radius — a fork bomb or memory hog can otherwise
                # exhaust the host inside CMD_TIMEOUT seconds. The
                # nproc cap is skipped on bwrap: unshare() would be
                # charged against it and the sandbox would never
                # start — _sandbox_prefix re-applies it inside via
                # prlimit.
                kwargs["preexec_fn"] = _child_rlimits(
                    apply_nproc=os.path.basename(args[0]) != "bwrap"
                )
            # A previous command may still be running if two 'command'
            # messages raced — overwriting current_process here would
            # orphan it from interrupt/on_close cleanup.
            prev = self.current_process
            if prev is not None and prev.poll() is None:
                with suppress(Exception):  # best-effort cleanup
                    prev.terminate()
            # Windows: spawn inside an AppContainer when enabled —
            # the shell then cannot read the user profile holding the
            # service secrets (F-035 mitigation). 'auto' falls back to
            # an unsandboxed spawn on failure; 'strict' propagates;
            # 'off' skips the sandbox entirely.
            proc = None
            if sys.platform == "win32":
                from vnc_remote_secure.platform.windows.sandbox import sandbox_mode, spawn_sandboxed

                mode = sandbox_mode()
                if mode != "off":
                    try:
                        proc = spawn_sandboxed(args, cwd=self.cwd, env=child_env)
                    except Exception as e:  # noqa: BLE001
                        if mode == "strict":
                            raise
                        logger.warning(
                            "AppContainer spawn failed (%s) — terminal " "command runs unsandboxed",
                            e,
                        )
            if proc is None:
                proc = subprocess.Popen(
                    args,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    stdin=subprocess.DEVNULL,
                    cwd=self.cwd,
                    env=child_env,
                    **kwargs,
                )
            if sys.platform == "win32":
                # Orphan guard: shells die with this service even if
                # the service dies before running cleanup.
                _assign_to_kill_job(proc)
            try:
                from vnc_remote_secure.monitoring.prometheus import inc_counter

                inc_counter("vnc_remote_terminal_spawns_total")
            except Exception:  # noqa: BLE001 - metrics never break a shell
                pass
            self.current_process = proc
        except Exception as e:
            log_exception(e, "Web Terminal subprocess start")
            self.write_message(f"\x1b[31mError: {e}\x1b[0m\r\n")
            self._send_prompt()
            self._set_busy(False)
            return

        def read_output():
            proc = self.current_process
            if proc is None:
                return
            ioloop = TerminalWebSocket.main_loop

            try:
                # Drain stdout/stderr incrementally on helper threads so
                # BOTH limits actually hold: wait(timeout) alone cannot
                # fire while a blocking read() is still consuming a
                # never-ending stream (e.g. `yes`, `tail -f`), and an
                # uncapped buffer would grow without bound. The readers
                # kill the process once MAX_OUTPUT is exceeded.
                out_chunks, err_chunks = [], []
                overflow = {"hit": False}

                def _drain(stream, chunks):
                    try:
                        while True:
                            data = stream.read(65536)
                            if not data:
                                break
                            chunks.append(data)
                            if sum(len(c) for c in chunks) > MAX_OUTPUT:
                                overflow["hit"] = True
                                _kill_process_tree(proc)
                                break
                    except Exception:  # noqa: BLE001 - best-effort drain
                        pass

                t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
                t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
                t_out.start()
                t_err.start()

                timed_out = False
                try:
                    proc.wait(timeout=CMD_TIMEOUT)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    _kill_process_tree(proc)
                    with suppress(Exception):  # best-effort reap
                        proc.wait(timeout=5)
                t_out.join(timeout=5)
                t_err.join(timeout=5)

                output = b"".join(out_chunks)
                stderr_data = b"".join(err_chunks)
                if stderr_data:
                    if output:
                        output += b"\r\n"
                    output += stderr_data

                truncated = overflow["hit"] or len(output) > MAX_OUTPUT
                output = output[:MAX_OUTPUT]

                text = output.decode("utf-8", errors="replace") if output else ""
                if truncated:
                    text += "\r\n\x1b[33m[output truncated at 1MB]\x1b[0m\r\n"
                if timed_out:
                    text += "\r\n\x1b[33m[command timed out after " f"{CMD_TIMEOUT}s]\x1b[0m\r\n"
                ioloop.add_callback(self._send_output, text)
                ioloop.add_callback(self._after_command, cmd, -1 if timed_out else proc.returncode)
            except Exception as e:
                log_exception(e, "Web Terminal read output")
                ioloop.add_callback(self._send_output, f"\r\n\x1b[31mError: {e}\x1b[0m\r\n")
                ioloop.add_callback(self._after_command, cmd, -1)

        t = threading.Thread(target=read_output, daemon=True)
        t.start()

    def _send_output(self, text):
        """Send command output to client."""
        if text:
            text = text.replace("\n", "\r\n")
            try:
                self.write_message(text)
            except Exception as e:
                logger.warning("Failed to send terminal output: %s", e)
            if not text.endswith("\r\n"):
                self.write_message("\r\n")

    def _after_command(self, cmd, returncode):
        """Send final output after the command completes."""
        # Handle cd command
        parts = cmd.strip().split()
        if parts and parts[0].lower() == "cd":
            if len(parts) > 1:
                target = " ".join(parts[1:])
                if target == "..":
                    new_cwd = os.path.dirname(self.cwd)
                elif os.path.isabs(target):
                    new_cwd = target
                else:
                    new_cwd = os.path.join(self.cwd, target)
                if os.path.isdir(new_cwd):
                    self.cwd = os.path.normpath(new_cwd)
            else:
                home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
                self.cwd = home if os.path.isdir(home) else ("C:\\" if os.name == "nt" else "/")

        self.current_process = None
        self._send_prompt()
        self._set_busy(False)


def make_app():
    """Build the FastAPI terminal application.

    ``GET /`` redirects to the React terminal page on the portal;
    ``/ws`` carries the command-executor WebSocket.
    """
    from fastapi import FastAPI
    from starlette.requests import Request
    from starlette.responses import RedirectResponse
    from starlette.websockets import WebSocket

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/")
    def root(request: Request):
        """The terminal UI is a React page on the portal — redirect.

        The WebSocket endpoint (/ws) is unchanged: the React client
        connects cross-port with the same vnc_session/vnc_ephemeral
        cookie this page used to require.
        """
        host = request.headers.get("host", "")
        resp = RedirectResponse(_portal_terminal_url(host))
        for name, value in _root_security_headers(
            tls_enabled=request.url.scheme == "https"
        ).items():
            resp.headers[name] = value
        return resp

    @app.websocket("/ws")
    async def ws(websocket: WebSocket):
        origin = websocket.headers.get("origin", "")
        if not _is_origin_allowed(origin):
            await websocket.close(code=1008)
            return
        session = TerminalWebSocket(websocket)
        # Auth runs BEFORE accept — a rejected upgrade must not look
        # like an open socket to the client.
        if not session._authenticate():
            code, reason = getattr(
                session, "_close_before_accept", (1008, "Unauthorized")
            )
            await websocket.close(code=code, reason=reason)
            return
        # REL-005 — concurrency cap checked after auth (so probing the
        # limit requires valid credentials) and before accept (so the
        # rejection is a clean close, not an abrupt mid-session cut).
        # 1013 = try again later — the honest signal for a full server.
        if not _try_acquire_connection():
            logger.warning(
                "Terminal connection rejected: concurrent limit reached (%d)",
                _max_connections(),
            )
            await websocket.close(code=1013, reason="too many concurrent sessions")
            return
        await websocket.accept()
        loop = asyncio.get_running_loop()
        TerminalWebSocket.main_loop = _LoopAdapter(loop)
        session._loop = loop
        session.open()
        try:
            while True:
                message = await websocket.receive()
                if message["type"] == "websocket.disconnect":
                    break
                if message["type"] != "websocket.receive":
                    continue
                data = message.get("text")
                if data is None:
                    data = message.get("bytes") or b""
                    data = data.decode("utf-8", errors="replace")
                if len(data) > session.max_message_size:
                    await websocket.close(code=1009, reason="message too large")
                    break
                session.on_message(data)
        except Exception as e:  # noqa: BLE001 - disconnect mid-recv
            logger.debug("Terminal receive ended: %s", e)
        finally:
            _release_connection()
            session.on_close()

    return app


def main():
    """Start the web terminal server (uvicorn)."""
    import uvicorn

    from vnc_remote_secure.security.certificates import create_ssl_context

    ssl_options = create_ssl_context(_config()["ssl_cert"], _config()["ssl_key"])
    if ssl_options:
        logger.info("SSL enabled: %s", _config()["ssl_cert"])
    else:
        logger.warning("No SSL (HTTP mode)")
    kwargs = {}
    if ssl_options:
        kwargs = {"ssl_certfile": _config()["ssl_cert"], "ssl_keyfile": _config()["ssl_key"]}

    logger.info("Web Terminal running on %s:%s", _config()["ttyd_host"], _config()["ttyd_port"])
    logger.info(
        "URL: %s://127.0.0.1:%s", "https" if ssl_options else "http", _config()["ttyd_port"]
    )
    logger.info("Auth: %s:***", _config()["ttyd_username"])
    logger.info("Shell: %s", _config()["webterm_shell"])

    from vnc_remote_secure.core.processes import freeze_gc

    freeze_gc()
    uvicorn.run(
        make_app(),
        host=_config()["ttyd_host"],
        port=_config()["ttyd_port"],
        log_level="warning",
        access_log=False,
        proxy_headers=False,
        **kwargs,
    )


if __name__ == "__main__":
    main()
