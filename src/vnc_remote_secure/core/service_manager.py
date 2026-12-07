"""Unified service manager for VNC Remote Secure.

This is the single canonical orchestrator for all services. It replaces
the fragmented Bash/PowerShell lifecycle with a Python-native manager
that:

- Acquires a cross-process lock before start/stop/restart to prevent
  duplicate instances (INT-006).
- Tracks every child process PID in ``run/pids/<service>.pid`` so
  ``stop`` kills the exact process started by ``start`` (no
  ``pkill -f`` / ``taskkill /IM`` that can kill unrelated processes).
- Starts exactly the services enabled by the effective configuration
  (INT-001, INT-008, INT-009).
- Reports status from real PIDs, not from port probes that can be
  fooled by unrelated processes (INT-002).
- Cleans up all resources on stop/restart, including the temporary
  user unless ``KEEP_TEMP_USER=true``.

The manager is platform-aware: the global lock goes through
``filelock`` (flock on POSIX, msvcrt on Windows); process termination
uses ``kill`` by PID on Linux and ``taskkill /PID`` on Windows.

PID bookkeeping/process termination live in ``core.service_pids`` and
port probes/listener auditing in ``core.service_ports``; all their
names are re-exported here so ``service_manager.<name>`` keeps
resolving for existing callers and tests.
"""

import logging
import os
import subprocess
import sys
import time
from contextlib import suppress
from typing import Any

from vnc_remote_secure.core.config import env_flag, get_config, load_env_file
from vnc_remote_secure.core.constants import DEFAULT_NOVNC_WS_PORT, DEFAULT_VNC_PORT
from vnc_remote_secure.core.paths import find_project_root
from vnc_remote_secure.core.processes import run_cmd

# PID tracking and process termination live in ``core.service_pids``;
# port probes and the listener audit live in ``core.service_ports``.
# Everything is re-exported here so existing callers and tests keep
# resolving these names as ``service_manager.<name>``.
from vnc_remote_secure.core.service_pids import (
    _LOCK_FILE_NAME,  # noqa: F401
    _PID_DIR_NAME,  # noqa: F401
    _SERVICE_PROC_NEEDLES,  # noqa: F401
    _clear_pid,
    _clear_pid_by_value,  # noqa: F401
    _GlobalLock,
    _kill_descendants,  # noqa: F401
    _kill_pid,
    _lock_path,  # noqa: F401
    _pid_alive,
    _pid_dir,  # noqa: F401
    _pid_file,  # noqa: F401
    _pid_is_ours,
    _pid_meta_file,  # noqa: F401
    _proc_start_token,  # noqa: F401
    _read_pid,
    _read_pid_meta,  # noqa: F401
    _write_pid,
)
from vnc_remote_secure.core.service_ports import (
    _port_accepting,
    _port_in_use,
    _port_listening,
    _service_port_map,
    audit_internal_listeners,
)
from vnc_remote_secure.platform.detection import is_windows

logger = logging.getLogger(__name__)

# Services whose listener must be probed passively (socket table, not a
# TCP connect): TigerVNC's UseBlacklist counts every unauthenticated
# connect+close as a security failure — a periodic connect-probe
# self-DoSes the RFB port and locks out websockify/noVNC, which share
# the loopback source address.
_PASSIVE_PROBE_SERVICES = {"vnc"}


def _reap_stale_service(module: str, service_name: str, port: int):
    """Best-effort kill of an orphaned service process holding ``port``.

    A crashed/aborted run can leave a service process alive without a
    PID file — it then occupies the port forever and every subsequent
    start fails with EADDRINUSE. When psutil is available, look for a
    listener on ``port`` whose command line references this service's
    module and kill it. Foreign processes are never touched.
    """
    try:
        import psutil
    except ImportError:
        return
    marker = module
    own_pid = os.getpid()
    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            # Never match ourselves — a caller that embeds the module
            # name in its own command line (tests, wrappers) must not
            # be reaped.
            if proc.info["pid"] == own_pid:
                continue
            cmdline = " ".join(proc.info.get("cmdline") or [])
            if marker not in cmdline:
                continue
            # Process.connections() — kinds are 'inet'/'inet4'/'inet6'/
            # 'unix'; 'tcp' is only valid for the module-level
            # psutil.net_connections(). UDP conns never report LISTEN.
            for conn in proc.connections("inet"):
                if conn.laddr and conn.laddr.port == port and conn.status == "LISTEN":
                    logger.warning(
                        "Killing orphaned %s (PID %s) holding port %s",
                        service_name,
                        proc.info["pid"],
                        port,
                    )
                    proc.kill()
                    proc.wait(timeout=5)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue


def _start_python_service(
    module: str, service_name: str, extra_args: list | None = None, port: int | None = None
) -> int | None:
    """Start a Python service module as a subprocess and record its PID.

    Returns the PID on success, None on failure.
    """
    existing = _read_pid(service_name)
    if existing and _pid_alive(existing):
        if _pid_is_ours(existing, service_name) is False:
            # Stale pid file pointing at a reused foreign PID — drop the
            # record instead of reporting "already running" forever.
            logger.warning(
                "Service %s pid file points at foreign PID %d — " "clearing stale record",
                service_name,
                existing,
            )
            _clear_pid(service_name)
        else:
            logger.info("Service %s already running (PID %s)", service_name, existing)
            return existing
    # Pre-check: if the service port is already occupied, either an
    # orphaned copy of ours survived a crash (reap it) or a foreign
    # process owns it (fail loudly — never kill foreign processes).
    if port and _port_in_use(port):
        _reap_stale_service(module, service_name, port)
        if _port_in_use(port):
            logger.error(
                "%s port %s is already in use by another process — " "not starting %s",
                service_name,
                port,
                service_name,
            )
            return None
    cmd = [sys.executable, "-m", module] + list(extra_args or [])
    # websockify is an external binary that performs no auth and needs
    # none of our credentials — strip secret env vars so a compromise
    # of the bridge cannot read VNC_PASSWORD/AUTH_SECRET/etc. from its
    # environment. Our own service modules keep the full env (they
    # read .env themselves anyway).
    child_env = None
    if module == "websockify":
        # sanitized_child_env never returns None — an env=None fallback
        # would leak every secret to an unauthenticated helper.
        try:
            from vnc_remote_secure.security.redaction import (
                sanitized_child_env,
            )

            child_env = sanitized_child_env()
        except Exception:  # noqa: BLE001 - import broken entirely
            child_env = {"PATH": os.environ.get("PATH", "")}
    # Route service stdout/stderr to a per-service log file under the
    # canonical log dir — DEVNULL would silently discard every error
    # (import failures, bind errors, tracebacks) making a dead service
    # impossible to diagnose.
    from vnc_remote_secure.core.paths import get_log_dir

    log_fh: Any
    try:
        os.makedirs(get_log_dir(), exist_ok=True)
        log_fh = open(  # noqa: SIM115 - fd lives with the child process
            os.path.join(get_log_dir(), f"{service_name}.log"),
            "a",
            buffering=1,
            encoding="utf-8",
            errors="replace",
        )
    except OSError:
        log_fh = subprocess.DEVNULL
    # Own process group/session: services must outlive the terminal
    # that ran `vnc-remote start` (no SIGHUP/CTRL+C propagation), and
    # a group lets _kill_pid reach descendants that escaped the
    # pgrep recursion (double-forked grandchildren share the group).
    _popen_kw: dict = {}
    if is_windows():
        # New process group — console CTRL+C must not propagate to
        # services spawned from an interactive shell.
        _popen_kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        _popen_kw["start_new_session"] = True
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            env=child_env,
            **_popen_kw,
        )
    except OSError:
        # The child's log handle is ours on this path — without the
        # close, every failed spawn leaks one descriptor in the
        # (possibly long-lived) manager process.
        if log_fh is not subprocess.DEVNULL:
            log_fh.close()
        logger.exception("Failed to start %s:", service_name)
        return None
    # The child owns its duplicated descriptor now — keeping the
    # parent's copy open would leak an fd per started service.
    if log_fh is not subprocess.DEVNULL:
        log_fh.close()
    # Post-start verification: a process that is alive but never bound
    # its port (EADDRINUSE inside, import error that caught itself)
    # must not be reported as "started" — status would show "running"
    # for a functionally dead service.
    if port:
        deadline = time.time() + 5.0
        while time.time() < deadline:
            if proc.poll() is not None:
                logger.error(
                    "%s exited during startup (code %s) — see %s.log",
                    service_name,
                    proc.returncode,
                    service_name,
                )
                return None
            if _port_accepting(port):
                break
            time.sleep(0.15)
        else:
            logger.error("%s did not bind port %s within 5s — terminating", service_name, port)
            _kill_pid(proc.pid, service=service_name, force=True)
            return None
    _write_pid(service_name, proc.pid)
    logger.info("Started %s (PID %s)", service_name, proc.pid)
    return proc.pid


def _enabled_services(config: dict) -> list:
    """Return the list of service names to start, based on config.

    Core services are unconditional; optional services come from the
    plugin registry (``core.plugins``) which declares each one's
    config gate, required capability and platform constraint.
    """
    # websockify is unconditional like novnc: it is the WebSocket→RFB
    # bridge the browser actually reaches the VNC server through —
    # the authenticated noVNC static server proxies /websockify
    # upgrades to it after the auth-gateway check. It only listens on
    # loopback and is NOT an optional plugin: coupling it to the
    # 'health' plugin's registry slot meant renaming/reordering that
    # plugin silently broke noVNC (SRV-002).
    services = ["vnc", "terminal", "novnc", "websockify", "landing"]
    from vnc_remote_secure.core.plugins import iter_plugins, plugin_enabled

    windows = is_windows()
    # Optional services come from the plugin registry, each gated by
    # its own plugin_enabled() check — start order follows registry
    # order, deterministically.
    for plugin in iter_plugins():
        if plugin_enabled(plugin, config, windows):
            services.append(plugin.name)
    # Prometheus and Grafana are external binaries managed by the
    # platform adapter (systemd/Windows Service), not Python services.
    # They are not started here; configure them via the platform adapter.
    return services


def start_all(config: dict | None = None) -> dict:
    """Start all enabled services.

    Returns a dict mapping service name to PID (or None on failure).
    Acquires the global lock; if another instance is already running,
    returns the existing PIDs without starting duplicates.
    """
    if config is None:
        config = get_config()
    load_env_file()

    # Ensure the auth signing secret exists before starting services so
    # that ephemeral session tokens created by the CLI are valid in the
    # service processes (they all read the same secret file).
    from vnc_remote_secure.security.authentication import _get_secret

    _get_secret()

    with _GlobalLock() as lock:
        if not lock.acquired:
            logger.warning(
                "Another instance is already managing services; " "returning existing PIDs"
            )
            return status_all()

        # A crashed run (SIGKILL/power loss) never ran stop, so the
        # temp user may still exist — sweep it before services spawn.
        _sweep_stale_temp_user()

        results = {}
        for service in _enabled_services(config):
            results[service] = _start_service(service, config)

        # Service lifecycle belongs in the audit trail — a stopped or
        # respawned service is a security-relevant event, not just an
        # operational one.
        for service, pid in results.items():
            _audit_lifecycle("service_start" if pid else "service_start_failed", service, pid)

        # Alert on start failures (replaces the legacy Bash alerts).
        failed = [s for s, pid in results.items() if not pid]
        if failed:
            try:
                from vnc_remote_secure.monitoring.alerts import notify

                notify(
                    "Service start failure",
                    f"Failed to start: {', '.join(failed)}",
                    severity="error",
                )
            except Exception:  # noqa: BLE001 - alerting is best-effort
                pass

        # Listener audit: a service that bound publicly when it must be
        # loopback-only (RFB, websockify) is a perimeter breach even if
        # every service started "successfully".
        findings = audit_internal_listeners(config)
        for f in findings:
            logger.error("LISTENER AUDIT: %s", f)
        if findings:
            from vnc_remote_secure.security.audit import audit_event

            audit_event("listener_audit_failure", detail="; ".join(findings))
            if config.get("security_profile") in ("public-hardened", "private-overlay"):
                try:
                    from vnc_remote_secure.monitoring.alerts import notify

                    notify("Public listener detected", "; ".join(findings), severity="critical")
                except Exception:  # noqa: BLE001
                    pass
        return results


# Service name → config key holding the TCP port it binds. Used by
# the pre-start port check and the post-start bind verification.
_SERVICE_PORT_KEYS = {
    "terminal": "ttyd_port",
    "novnc": "novnc_port",
    "websockify": "novnc_ws_port",
    "health": "health_port",
    "landing": "landing_port",
    "user_ui": "user_ui_port",
    "audio": "audio_stream_port",
    "gamepad": "gamepad_port",
}


def _metric(name: str, labels: str = "") -> None:
    """Emit a Prometheus counter (best-effort — metrics never break lifecycle)."""
    from vnc_remote_secure.monitoring.prometheus import inc_counter

    inc_counter(name, labels)


def _audit_lifecycle(event: str, service: str, pid) -> None:
    """Record a service lifecycle transition in the audit log."""
    from vnc_remote_secure.security.audit import audit_event

    audit_event(event, detail=f"service={service} pid={pid}")


def _start_service(service: str, config: dict) -> int | None:
    """Start a single service by name. Returns PID or None."""
    port_key = _SERVICE_PORT_KEYS.get(service)
    port = config.get(port_key) if port_key else None
    if service == "vnc":
        return _start_vnc(config)
    if service == "terminal":
        return _start_terminal(config)
    if service == "novnc":
        return _start_novnc(config)
    if service == "websockify":
        return _start_websockify(config)
    if service == "health":
        return _start_python_service("vnc_remote_secure.services.health", "health", port=port)
    if service == "landing":
        return _start_python_service("vnc_remote_secure.services.landing", "landing", port=port)
    if service == "user_ui":
        return _start_python_service("vnc_remote_secure.web.application", "user_ui", port=port)
    if service == "audio":
        return _start_python_service("vnc_remote_secure.services.audio", "audio", port=port)
    if service == "gamepad":
        return _start_python_service("vnc_remote_secure.services.gamepad", "gamepad", port=port)
    if service == "nginx":
        return _start_nginx(config)
    if service == "dns_updater":
        # no port — the updater is a pure outbound loop, nothing to bind
        return _start_python_service(
            "vnc_remote_secure.services.dns_updater", "dns_updater", port=None
        )
    logger.warning("Unknown service: %s", service)
    return None


def _pid_holding_port(port: int) -> int | None:
    """PID of a process LISTENing on *port*, or ``None``.

    psutil first; falls back to the /proc socket tables + an fd scan so
    the check works where psutil is absent. Sockets owned by other
    users may not expose their fds to us — ``None`` then means
    'cannot determine', never 'not listening'.
    """
    try:
        import psutil

        for conn in psutil.net_connections("inet"):
            if conn.laddr and conn.laddr.port == port and conn.status == "LISTEN":
                if conn.pid:
                    return conn.pid
    except Exception:  # noqa: BLE001 - fall back to /proc
        pass
    inodes: set[str] = set()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(table) as fh:
                next(fh, None)
                for line in fh:
                    parts = line.split()
                    # State 0A = TCP_LISTEN; local_address is hex host:port.
                    if len(parts) > 9 and parts[3] == "0A" and int(
                        parts[1].rsplit(":", 1)[1], 16
                    ) == port:
                        inodes.add(parts[9])
        except OSError:
            continue
    if not inodes:
        return None
    for pid_s in os.listdir("/proc"):
        if not pid_s.isdigit():
            continue
        fd_dir = f"/proc/{pid_s}/fd"
        try:
            for fd in os.listdir(fd_dir):
                try:
                    target = os.readlink(os.path.join(fd_dir, fd))
                except OSError:
                    continue
                if target.startswith("socket:[") and target[8:-1] in inodes:
                    return int(pid_s)
        except OSError:
            continue
    return None


def _start_vnc(config: dict) -> int | None:
    """Start the VNC server via the platform adapter."""
    from vnc_remote_secure.services.vnc import start_vnc

    # 'start' is documented as idempotent — a server that is already
    # up satisfies it instead of failing on EADDRINUSE.
    existing = _read_pid("vnc")
    if existing and _pid_alive(existing):
        if _pid_is_ours(existing, "vnc") is False:
            logger.warning(
                "VNC pid file points at foreign PID %d — clearing stale record",
                existing,
            )
            _clear_pid("vnc")
        else:
            return existing
    # An untracked server holding the port (manager died before writing
    # the pid file, or a manually spawned wrapper) is still a running
    # service — adopt it rather than kill a live desktop session just
    # to satisfy 'start'.
    display = config.get("vnc_display", ":1")
    try:
        from vnc_remote_secure.services.vnc import _vnc_port

        holder = _pid_holding_port(_vnc_port(str(display)))
    except Exception:  # noqa: BLE001 - adoption is best-effort
        holder = None
    if holder and _pid_is_ours(holder, "vnc") is True:
        try:
            _write_pid("vnc", holder)
        except OSError:
            pass
        logger.info("Adopted untracked VNC server (PID %s)", holder)
        return holder

    geometry = config.get("vnc_geometry", "1280x720")
    depth = config.get("vnc_depth", 24)
    password = config.get("vnc_password")
    try:
        result = start_vnc(display, geometry, depth, password)
        pid = result if isinstance(result, int) else getattr(result, "pid", None)
        if pid:
            try:
                _write_pid("vnc", pid)
            except OSError as e:
                # An unrecorded PID orphans the process — stop() would
                # never find it. Kill the spawn we just made so the
                # reported failure matches reality.
                logger.exception(
                    "VNC started (PID %s) but pid-file write failed "
                    "(%s) — terminating the orphan",
                    pid,
                    e,
                )
                _kill_pid(pid, service="vnc", force=True)
                return None
        return pid
    except Exception:
        logger.exception("Failed to start VNC:")
        return None


def _start_terminal(config: dict) -> int | None:
    """Start the web terminal.

    The Python FastAPI terminal (services.terminal) runs on both
    platforms so that auth_gateway and WebSocket registry are
    connected (it was designed for ConPTY issues).
    """
    return _start_python_service(
        "vnc_remote_secure.services.terminal", "terminal", port=config.get("ttyd_port")
    )


def _resolve_novnc_dir() -> str | None:
    """Locate the noVNC static assets directory.

    Resolution order: ``NOVNC_DIR`` env var, then ``<project_root>/novnc``
    (where ``make setup-novnc`` clones noVNC). Returns ``None`` when no
    directory exists — the caller must not start the static server
    without one, or it would serve the process CWD (which may expose
    ``.env`` and the source tree).
    """
    candidate = os.environ.get("NOVNC_DIR", "").strip()
    if candidate and os.path.isdir(candidate):
        return candidate
    project_root = find_project_root()
    candidate = os.path.join(project_root, "novnc")
    if os.path.isdir(candidate):
        return candidate
    return None


def _start_novnc(config: dict) -> int | None:
    """Start the noVNC static server.

    The Python services.novnc serves static files; websockify is started
    separately by the platform adapter when needed. We start the Python
    static server so auth can be enforced.
    """
    novnc_dir = _resolve_novnc_dir()
    if not novnc_dir:
        logger.error(
            "noVNC assets directory not found. Run 'make setup-novnc' to "
            "clone noVNC into <project>/novnc, or set NOVNC_DIR in .env. "
            "Refusing to start the static server without a web root."
        )
        return None
    return _start_python_service(
        "vnc_remote_secure.services.novnc", "novnc", [novnc_dir], port=config.get("novnc_port")
    )


def _start_websockify(config: dict) -> int | None:
    """Start the WebSocket→RFB bridge on loopback.

    ``websockify`` listens on ``NOVNC_WS_PORT`` (default 5700, loopback
    only) and forwards to the VNC server. Clients never reach it
    directly: the authenticated noVNC static server proxies
    ``/websockify`` upgrades to it after the auth-gateway check.
    """
    ws_port = config.get("novnc_ws_port", DEFAULT_NOVNC_WS_PORT)
    vnc_port = config.get("vnc_port", DEFAULT_VNC_PORT)
    if not is_windows():
        # TigerVNC binds 5900+N for display :N regardless of an
        # explicit VNC_PORT (the adapter never passes -rfbport). The
        # bridge must target the port the server actually binds —
        # services/vnc._vnc_port() performs the same derivation for
        # its liveness probe; config['vnc_port'] may hold an explicit
        # value that points at a dead port.
        try:
            from vnc_remote_secure.services.vnc import _vnc_port

            vnc_port = _vnc_port(config.get("vnc_display", ":1"))
        except Exception:  # noqa: BLE001 - fall back to config value
            pass
    bind = os.environ.get("BIND_HOST", "127.0.0.1")
    if bind != "127.0.0.1":
        # The bridge must never be publicly reachable — it performs no
        # auth of its own; authentication happens at the noVNC static
        # server which proxies to it.
        logger.warning("BIND_HOST=%s but websockify has no auth — forcing loopback", bind)
    return _start_python_service(
        "websockify",
        "websockify",
        [f"127.0.0.1:{ws_port}", f"127.0.0.1:{vnc_port}"],
        port=ws_port,
    )


def _nginx_main_pid() -> int | None:
    """PID of a running nginx master, or ``None``.

    Read-only checks that need no root: the systemd unit's MainPID,
    then a /proc scan for a daemonized master (the master runs with
    ppid 1; workers reparent to it).
    """
    try:
        show = run_cmd(
            ["systemctl", "show", "-p", "MainPID", "--value", "nginx"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        mpid = int((show.stdout or "").strip())
        if mpid > 0:
            return mpid
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    for pid_s in os.listdir("/proc"):
        if not pid_s.isdigit():
            continue
        try:
            with open(f"/proc/{pid_s}/comm") as fh:
                if fh.read().strip() != "nginx":
                    continue
            with open(f"/proc/{pid_s}/stat") as fh:
                # stat field 4 (ppid) — after the comm ')' the fields
                # are: state(3) ppid(4) ...
                ppid = int(fh.read().rsplit(")", 1)[1].split()[1])
            if ppid == 1:
                return int(pid_s)
        except (OSError, ValueError, IndexError):
            continue
    return None


def _start_nginx(config: dict) -> int | None:
    """Start nginx via systemctl (Linux) or the platform adapter."""
    if is_windows():
        logger.info("nginx not supported on Windows via service manager; skipping")
        return None
    # 'start' is idempotent: nginx typically already runs as a system
    # service (boot/systemd, outside this manager). A running master
    # satisfies 'start' — adopt its PID so status/stop stay honest
    # instead of reporting a failure for a healthy proxy.
    existing = _read_pid("nginx")
    if existing and _pid_alive(existing):
        return existing
    running = _nginx_main_pid()
    if running:
        try:
            _write_pid("nginx", running)
        except OSError:
            pass
        logger.info("Adopted running nginx master (PID %s)", running)
        return running
    try:
        res = run_cmd(
            ["systemctl", "start", "nginx"],
            capture_output=True,
            timeout=15,
        )
        if res.returncode == 0:
            # Ask systemd for the unit's MainPID instead of pgrep —
            # pgrep order is arbitrary and can adopt a worker or a
            # foreign nginx for later SIGKILL.
            try:
                show = run_cmd(
                    ["systemctl", "show", "-p", "MainPID", "--value", "nginx"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                mpid = int(show.stdout.strip())
                if mpid > 0:
                    _write_pid("nginx", mpid)
                    return mpid
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
            return None
        # Fallback: try direct nginx binary
        res = run_cmd(
            ["nginx"],
            capture_output=True,
            timeout=10,
        )
        if res.returncode == 0:
            # Find the nginx master PID — ppid==1 distinguishes the
            # daemonized master from its workers (ppid=master). pgrep
            # order is arbitrary, so picking pids[0] could adopt a
            # worker (or a foreign nginx) for later SIGKILL.
            try:
                res = run_cmd(
                    ["pgrep", "-x", "nginx"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                pids = [int(p) for p in res.stdout.split() if p.strip().isdigit()]
                for pid in pids:
                    try:
                        with open(f"/proc/{pid}/stat", encoding="ascii") as fh:
                            stat = fh.read()
                        if int(stat[stat.rfind(")") + 2 :].split()[1]) == 1:
                            _write_pid("nginx", pid)
                            return pid
                    except (OSError, ValueError, IndexError):
                        continue
            except (OSError, ValueError):
                pass
        return None
    except (OSError, subprocess.SubprocessError):
        logger.exception("Failed to start nginx:")
        return None


# Canonical stop order (reverse of the canonical start order). The
# single source of truth for stop/restart/save_state — until the
# declarative service registry lands (SRV-001), any service holding a
# live PID file that is not listed here is swept first so a plugin
# started outside this list can never be orphaned by a stale name.
_STOP_ORDER = [
    "nginx",
    "gamepad",
    "audio",
    "user_ui",
    "websockify",
    "health",
    "landing",
    "novnc",
    "terminal",
    "vnc",
]


def _services_with_pid_files() -> list:
    """Service names holding a PID file — the on-disk truth about what
    this manager started, independent of any hardcoded list."""
    try:
        return [name[: -len(".pid")] for name in os.listdir(_pid_dir()) if name.endswith(".pid")]
    except OSError:
        return []


def _stop_plan() -> list:
    """Orphan-safe stop order: live but unlisted services (plugins
    added after the canonical list) stop first, then the canonical
    reverse-start order runs."""
    extras = [s for s in _services_with_pid_files() if s not in _STOP_ORDER]
    return extras + _STOP_ORDER


def stop_all(force: bool = False) -> dict:
    """Stop all managed services by PID. Returns a dict of service -> stopped_bool."""
    with _GlobalLock() as lock:
        if not lock.acquired:
            # Proceeding without the lock can kill services a concurrent
            # start_all is mid-spawn on (PID written, port still binding)
            # leaving a half-dead deployment — refuse instead.
            logger.error("Another instance holds the lock; refusing to " "stop without it")
            return {"error": "lock held by another instance"}
        results = {}
        # Stop in reverse order of start; unlisted live services first.
        for service in _stop_plan():
            pid = _read_pid(service)
            if pid:
                results[service] = _kill_pid(pid, service=service, force=force)
                if service == "vnc":
                    _sweep_vnc_desktop_processes()
                _audit_lifecycle(
                    "service_stop" if results[service] else "service_stop_failed", service, pid
                )
                if results[service]:
                    _clear_pid(service)
                # else: keep the pid file so a --force retry (or a
                # later stop once identity is readable) can still
                # find the process.
            else:
                results[service] = True
        # Clean up the temporary user unless KEEP_TEMP_USER is set.
        _cleanup_temp_user()
        return results


def restart_service(service: str, config: dict | None = None) -> int | None:
    """Restart ONE service in place — REL-003 selective deployment.

    Unlike ``restart_all`` this never touches sibling services: a
    terminal fix must not bounce the VNC desktop out from under active
    sessions. Returns the new PID, or None on failure.
    """
    if config is None:
        config = get_config()
    if service not in _service_port_map(config):
        logger.warning("restart_service: unknown service %s", service)
        return None
    with _GlobalLock() as lock:
        if not lock.acquired:
            logger.warning(
                "Another instance is managing services; cannot restart %s", service
            )
            return None
        pid = _read_pid(service)
        if pid and _pid_alive(pid):
            _kill_pid(pid, service=service)
            if service == "vnc":
                _sweep_vnc_desktop_processes()
        _clear_pid(service)
        new_pid = _start_service(service, config)
        _audit_lifecycle(
            "service_restart" if new_pid else "service_restart_failed", service, new_pid
        )
        return new_pid


def restart_all(config: dict | None = None) -> dict:
    """Stop all services, clean up, then start them again.

    Holds the cross-process lock across both phases so a concurrent
    ``start``/``stop`` cannot race in the gap between stop and start.
    """
    from vnc_remote_secure.security.authentication import _get_secret

    _get_secret()
    if config is None:
        config = get_config()

    with _GlobalLock() as lock:
        if not lock.acquired:
            logger.warning("Another instance is already managing services; " "skipping restart")
            return status_all()
        t0 = time.monotonic()
        _audit_lifecycle("service_restart_requested", "all", "begin")
        # Stop in reverse order of start (same plan as stop_all), and
        # audit each phase like the standalone commands do — previously
        # restart left no lifecycle trail at all (SRV-003).
        for service in _stop_plan():
            pid = _read_pid(service)
            if pid:
                stopped = _kill_pid(pid, service=service)
                if service == "vnc":
                    _sweep_vnc_desktop_processes()
                _audit_lifecycle("service_stop" if stopped else "service_stop_failed", service, pid)
                _clear_pid(service)
        _cleanup_temp_user()
        # Brief pause to let sockets release; bounded and inside the lock.
        time.sleep(0.5)
        # Start all services with the requested config.
        results = {}
        for service in _enabled_services(config):
            results[service] = _start_service(service, config)
        for service, pid in results.items():
            _audit_lifecycle("service_start" if pid else "service_start_failed", service, pid)
        _audit_lifecycle(
            "service_restart",
            "all",
            f"duration_s={time.monotonic() - t0:.2f} failed={[s for s, p in results.items() if not p]}",
        )
        return results


def status_all() -> dict:
    """Return real status of every managed service from PIDs.

    Each entry includes ``running``, ``pid``, and ``port`` (when known)
    so the health endpoints can report the documented schema.
    """
    config = get_config()
    # On Linux TigerVNC binds 5900+display regardless of an explicit
    # VNC_PORT — report the effective port so status agrees with the
    # doctor probe and the landing portal (same derivation as
    # services/vnc._vnc_port and _start_websockify).
    port_map = _service_port_map(config)
    services = list(port_map.keys())
    enabled = set(_enabled_services(config))
    result = {}
    for service in services:
        pid = _read_pid(service)
        if service == "nginx" and not pid:
            # nginx is normally system-managed rather than spawned by
            # this manager. Re-adopt a healthy master at read time: the
            # initial adoption happens in start, but older builds could
            # mistake EPERM for ESRCH and delete the pid file while the
            # proxy stayed healthy.
            with suppress(Exception):
                adopted = _nginx_main_pid()
                if adopted:
                    try:
                        _write_pid("nginx", adopted)
                    except OSError:
                        pass
                    pid = adopted
        alive = _pid_alive(pid) if pid else False
        # PID reuse check: a stale pid file pointing at a foreign,
        # still-living process must not report the service as running.
        if alive and pid is not None and _pid_is_ours(pid, service) is False:
            alive = False
        port = port_map.get(service)
        # A live PID is not enough: a hung service (deadlocked event
        # loop, crashed acceptor) keeps the process alive while the
        # listener is gone. Probe the port when known — but only for
        # services this manager spawned; nginx may be system-managed.
        if alive and port and service != "nginx":
            # probe is best-effort
            with suppress(Exception):
                if service in _PASSIVE_PROBE_SERVICES:
                    # Cannot-determine (None) never marks a service down.
                    alive = _port_listening(port) is not False
                else:
                    alive = _port_accepting(port)
        # REL-008 — canonical per-service state. Process existence alone
        # is never 'healthy': the functional probe decides. ``failed``
        # means a pid file existed but the process is dead (crashed
        # without cleanup); once the stale file is cleared, subsequent
        # reads honestly report ``stopped`` — the crash itself is in the
        # audit log and watchdog transition alerts.
        probe_indeterminate = False
        if alive and port and service != "nginx" and service in _PASSIVE_PROBE_SERVICES:
            probe_indeterminate = _port_listening(port) is None
        entry = {
            "pid": pid,
            "running": alive,
        }
        if service not in enabled:
            # Intentionally disabled — report as such instead of
            # looking like a crashed service.
            entry["enabled"] = False
            entry["state"] = "disabled"
        elif alive and probe_indeterminate:
            entry["state"] = "unknown"
        elif alive and port and service != "nginx":
            # The probe already ran above: alive is only still True when
            # it passed — a live process with a dead listener has
            # alive=False by now.
            entry["state"] = "healthy"
        elif alive:
            entry["state"] = "healthy"
        elif pid:
            entry["state"] = "failed"
        elif alive is False and pid is None and service in enabled:
            # Never started (or crashed and already cleaned): cannot
            # distinguish operator stop from post-cleanup crash here —
            # but a service that SHOULD be up and is not is 'stopped',
            # not 'healthy', and that distinction is what matters.
            entry["state"] = "stopped"
        else:
            entry["state"] = "unknown"
        # A live-but-not-serving process is degraded, not failed: the
        # functional probe failed while the pid is alive.
        if pid and alive is False and _pid_alive(pid):
            entry["state"] = "degraded"
            # REL-008 — startup grace: a service whose pid file is
            # younger than the startup window is still booting (uvicorn
            # imports, cert loading, sqlite init). Reporting degraded
            # in that window is a false negative that pages operators
            # for a healthy-in-progress boot.
            try:
                import time as _time

                pid_file = os.path.join(str(_pid_dir()), f"{service}.pid")
                age = _time.time() - os.path.getmtime(pid_file)
                if age < _STARTUP_GRACE_S:
                    entry["state"] = "starting"
                    entry["startup_age_s"] = round(age, 1)
            except (OSError, AttributeError):
                pass
        if port:
            entry["port"] = port
        result[service] = entry
        if not alive and pid:
            _clear_pid(service)
    return result


# Services found dead on the previous watchdog iteration. Module-level
# so alerts fire only on state transitions (a service that stays down
# is not re-alerted every interval).
_last_watchdog_dead: set = set()

# Restart throttling: timestamps of recent auto-restarts per service.
# Without a cap, a permanently broken service would be respawned every
# watchdog tick forever (~2880 restarts/day at the 30s default).
# Startup grace window: services younger than this whose probe has
# not yet succeeded report 'starting' instead of 'degraded' (REL-008 —
# no false negatives during boot).
_STARTUP_GRACE_S = 45

_RESTART_WINDOW_S = 600
_RESTART_MAX = 5
_restart_history: dict = {}

# REL-002 — recovery matrix: service -> restart policy. ``depends_on``
# lists services that must be alive for a restart to be worthwhile —
# respawning websockify while the vnc backend is down only adds churn
# (it would flap against a dead upstream), so the watchdog waits for
# the dependency instead. Unknown services default to no dependencies.
_RECOVERY_MATRIX = {
    "vnc": {"depends_on": (), "critical": True},
    "terminal": {"depends_on": (), "critical": True},
    "websockify": {"depends_on": ("vnc",), "critical": True},
    "novnc": {"depends_on": ("websockify",), "critical": True},
    "health": {"depends_on": (), "critical": False},
    "landing": {"depends_on": (), "critical": False},
    "nginx": {"depends_on": (), "critical": False},
}

# REL-002 — exponential backoff on top of the flat window cap above.
# Consecutive FAILURES (a restart whose spawn returned no pid) push the
# next eligible restart out geometrically: a service that cannot start
# because its backing binary/config is broken must not be respawned at
# every tick. A successful spawn resets the counter. The flat
# _RESTART_MAX/_RESTART_WINDOW_S cap stays as the outer safety net.
_BACKOFF_BASE_S = 30
_BACKOFF_CAP_S = 600
# service -> {"failures": int, "next_at": float (monotonic)}
_restart_backoff: dict = {}

# Services currently in the restart-suppressed state (alert once on
# entry, not every tick).
_last_throttled: set = set()

# Blocking posture findings seen on the last tick — transitions only:
# a finding that stays active is not re-alerted every interval.
_last_blocking: frozenset = frozenset()


def _alert_new_blocking_findings() -> None:
    """Page the operator when a NEW blocking security finding appears.

    Posture is recomputed on every watchdog tick already; what was
    missing is the push side — a degraded-config regression found at
    3am should reach the configured channels instead of waiting for
    someone to open /admin/security."""
    global _last_blocking
    try:
        from vnc_remote_secure.security.profiles import (
            get_blocking_findings,
        )

        findings = frozenset(
            str(f.get("code") or f.get("message", "?")) for f in get_blocking_findings()
        )
    except Exception:  # noqa: BLE001 - never break the watchdog
        return
    if findings == _last_blocking:
        return
    new = sorted(findings - _last_blocking)
    _last_blocking = findings
    if not new:
        return
    logger.error("Blocking security finding(s) appeared: %s", new)
    try:
        from vnc_remote_secure.monitoring.alerts import notify

        notify(
            "Blocking security finding",
            "New blocking finding(s): " + ", ".join(new) + " — see /admin/security",
            severity="critical",
        )
    except Exception:  # noqa: BLE001 - alerting is best-effort
        pass


def last_watchdog_dead() -> frozenset:
    """Read-only view of the services found dead on the last tick.

    The tick's return value is restart results only (and empty when
    ``auto_restart`` is off), so supervisors that need the degraded
    state itself — e.g. for sd_notify STATUS — read it here instead of
    re-probing every service.
    """
    return frozenset(_last_watchdog_dead)


def _flat_cap_exceeded(service: str, now: float) -> bool:
    """True when the service exhausted its restart budget for the window.

    This is the severe gate: it means the service spawns fine but keeps
    dying — retrying harder fixes nothing, so the watchdog suppresses
    restarts and pages the operator once.
    """
    hist = [t for t in _restart_history.get(service, []) if now - t < _RESTART_WINDOW_S]
    _restart_history[service] = hist
    return len(hist) >= _RESTART_MAX


def _in_backoff(service: str, now: float) -> bool:
    """True while a failed-spawn backoff is still cooling down.

    Unlike the flat cap this is a PLANNED wait, not a suppression: the
    service becomes eligible again on its own and no alert should fire.
    """
    backoff = _restart_backoff.get(service)
    return bool(backoff and now < backoff.get("next_at", 0))


def _restart_allowed(service: str, now: float) -> bool:
    """Return True if ``service`` may be auto-restarted (rate-limited).

    Two gates, both must pass:

    - flat window cap: at most _RESTART_MAX attempts per _RESTART_WINDOW_S
      (guards against tight crash loops of a service that spawns fine
      but dies quickly);
    - exponential backoff: after each FAILED spawn the next attempt is
      delayed geometrically (guards against respawn churn of a service
      that cannot even start).
    """
    if _flat_cap_exceeded(service, now):
        return False
    return not _in_backoff(service, now)


def _backoff_delay(failures: int) -> float:
    """Geometric delay for the given consecutive-failure count."""
    return min(_BACKOFF_BASE_S * (2 ** max(failures - 1, 0)), _BACKOFF_CAP_S)


def _record_restart_outcome(service: str, now: float, pid) -> None:
    """Feed the spawn result into the backoff state.

    ``pid`` truthy means the service spawned: clear the failure state.
    Falsy means even the spawn failed — the fastest possible churn —
    so push the next eligible attempt out geometrically.
    """
    state = _restart_backoff.setdefault(service, {"failures": 0, "next_at": 0.0})
    if pid:
        state["failures"] = 0
        state["next_at"] = 0.0
        return
    state["failures"] = int(state.get("failures", 0)) + 1
    state["next_at"] = now + _backoff_delay(state["failures"])


def _record_restart(service: str, now: float) -> None:
    _restart_history.setdefault(service, []).append(now)


def watchdog_tick(config: dict | None = None) -> dict:
    """One watchdog iteration over all enabled services.

    Checks every enabled service's recorded PID. When ``auto_restart``
    is enabled, dead services are restarted in place. An alert is
    dispatched (subject to ALERTS_ENABLED) on state transitions only.

    Args:
        config: Effective config dict (``healthcheck_enabled``,
            ``auto_restart``).

    Returns:
        Dict of service -> new PID (or None) for services found dead;
        empty dict when everything is healthy or the watchdog is
        disabled.
    """
    if config is None:
        config = get_config()
    if not config.get("healthcheck_enabled", True):
        return {}

    # A scheduled maintenance drain must not wait for the next user
    # request to fire — the watchdog ticks periodically anyway.
    try:
        from vnc_remote_secure.security.maintenance import enforce_drain_deadline

        enforce_drain_deadline()
    except Exception:  # noqa: BLE001 - never break the watchdog
        logger.debug("Drain check failed", exc_info=True)

    # Posture edge detection belongs to the tick, not to the service
    # check below — it must run even when every service is healthy.
    _alert_new_blocking_findings()

    dead = _find_dead_services(config)
    global _last_watchdog_dead
    dead_set = set(dead)
    auto = config.get("auto_restart", False)
    # The dedup early-return must not apply while auto-restart is on:
    # a service whose restart attempt failed stays in dead_set, and
    # skipping the tick would mean never retrying it.
    if dead_set == _last_watchdog_dead and not auto:
        return {}
    newly_dead = dead_set - _last_watchdog_dead
    _last_watchdog_dead = dead_set
    if not dead_set:
        return {}

    results = _auto_restart_dead(dead, config) if auto else {}
    _alert_watchdog_transitions(newly_dead, dead, results, auto)
    return results


def _find_dead_services(config: dict) -> list:
    """Return enabled services whose PID is dead or port is hung."""
    dead = []
    port_map = _service_port_map(config)
    for service in _enabled_services(config):
        pid = _read_pid(service)
        if not pid or not _pid_alive(pid):
            dead.append(service)
            continue
        # A hung process (alive PID, dead listener) is as dead as a
        # crashed one — the watchdog exists to catch exactly this.
        port = port_map.get(service)
        if port and service != "nginx":
            try:
                if service in _PASSIVE_PROBE_SERVICES:
                    if _port_listening(port) is False:
                        dead.append(service)
                elif not _port_accepting(port):
                    dead.append(service)
            except Exception:  # noqa: BLE001 - probe is best-effort
                pass
    return dead


def _dependency_blocked(service: str, dead: set) -> str | None:
    """Name of a dead dependency blocking ``service``'s restart, or None.

    REL-002 — restarting a service whose upstream is dead is pure churn:
    websockify respawned against a dead vnc backend flaps every tick
    without ever serving a byte. The watchdog restarts the dependency
    first; the dependent becomes eligible on the next tick once the
    dependency is alive again.
    """
    deps = _RECOVERY_MATRIX.get(service, {}).get("depends_on", ())
    for dep in deps:
        if dep in dead:
            return dep
    return None


def _auto_restart_dead(dead: list, config: dict) -> dict:
    """Restart dead services, honouring matrix, backoff and rate limits.

    Diagnostic mode (``watchdog_dry_run`` in config) computes the same
    decisions but executes nothing — the audit trail records what would
    have happened so the mode is observable end-to-end.
    """
    results = {}
    now = time.monotonic()
    throttled = []
    dead_set = set(dead)
    dry_run = bool(config.get("watchdog_dry_run", False))
    for service in dead:
        blocker = _dependency_blocked(service, dead_set)
        if blocker:
            # Not a failure, not throttled — deliberately waiting for the
            # dependency. Log once per tick at info level: the dead set
            # already pages the operator through the transition alerts.
            logger.info(
                "Auto-restart of %s deferred: dependency %s is down",
                service,
                blocker,
            )
            _metric("vnc_remote_service_restart_deferred_total", f"service={service}")
            continue
        if _flat_cap_exceeded(service, now):
            throttled.append(service)
            _metric("vnc_remote_service_restart_throttled_total", f"service={service}")
            continue
        if _in_backoff(service, now):
            # Planned wait after a failed spawn — neither a restart nor
            # a suppression. Metric only: paging for a deliberate delay
            # would be a false positive.
            _metric("vnc_remote_service_restart_backoff_total", f"service={service}")
            continue
        if dry_run:
            logger.warning(
                "watchdog dry-run: would restart %s (no action taken)", service
            )
            _audit_lifecycle("service_restart_dry_run", service, None)
            _metric("vnc_remote_service_restart_dry_run_total", f"service={service}")
            continue
        _record_restart(service, now)
        _metric("vnc_remote_service_restarts_total", f"service={service}")
        # A hung-but-alive service (dead listener, live PID) must be
        # killed before respawn — otherwise it orphans and the next
        # watchdog cycle finds it again.
        pid = _read_pid(service)
        if pid and _pid_alive(pid):
            _kill_pid(pid, service=service)
        _clear_pid(service)
        results[service] = _start_service(service, config)
        _record_restart_outcome(service, now, results[service])
        _audit_lifecycle(
            "service_restart" if results[service] else "service_restart_failed",
            service,
            results[service],
        )
    if throttled:
        _alert_throttled(throttled)
    return results


def _alert_throttled(throttled: list):
    """Log and alert once on the transition into the throttled state."""
    # Not on every tick while the service stays down.
    newly_throttled = [s for s in throttled if s not in _last_throttled]
    _last_throttled.update(throttled)
    for s in set(_last_throttled) - set(throttled):
        _last_throttled.discard(s)
    logger.error(
        "Auto-restart suppressed (>%d restarts in %ds): %s — "
        "the service is kept down; fix the cause and run "
        "'vnc-remote start' manually",
        _RESTART_MAX,
        _RESTART_WINDOW_S,
        ", ".join(throttled),
    )
    if newly_throttled:
        try:
            from vnc_remote_secure.monitoring.alerts import notify

            notify(
                "Auto-restart suppressed",
                "Restart limit reached for: " + ", ".join(newly_throttled),
                severity="error",
            )
        except Exception:  # noqa: BLE001 - alerting is best-effort
            pass


def _alert_watchdog_transitions(newly_dead, dead, results, auto):
    """Fire service-down/restarted alerts on state transitions only.

    Restarting every tick is correct, but re-alerting every tick would
    be notification spam.
    """
    if not newly_dead:
        return
    try:
        from vnc_remote_secure.monitoring.alerts import notify

        still_dead = [s for s in dead if not results.get(s)]
        if still_dead:
            notify(
                "Services down",
                "Dead services: "
                + ", ".join(still_dead)
                + ("" if auto else " (AUTO_RESTART disabled)"),
                severity="error",
            )
        elif auto:
            notify(
                "Services restarted",
                "Watchdog restarted: " + ", ".join(results),
                severity="warning",
            )
    except Exception:  # noqa: BLE001 - alerting is best-effort
        pass


def _sweep_stale_temp_user() -> None:
    """Remove a temp user left behind by a crashed run.

    ``stop`` removes the temp user, but SIGKILL/power loss never ran
    stop — on the next start the account would linger indefinitely.
    Removal is guarded: if the account still OWNS processes, an
    active (orphaned) session may be using it and deleting the user
    under live processes orphans their files/IPC — warn instead.
    """
    if is_windows():
        return
    if env_flag("KEEP_TEMP_USER", "false"):
        return
    temp_user = os.environ.get("TEMP_USER", "remote")
    if not temp_user:
        return
    try:
        import pwd

        pwd.getpwnam(temp_user)  # type: ignore[attr-defined, unused-ignore]
    except KeyError:
        return  # not present — nothing stale
    except ImportError:
        return
    try:
        r = subprocess.run(["pgrep", "-u", temp_user], capture_output=True, timeout=10, check=False)
        if r.returncode == 0 and r.stdout.strip():
            logger.warning(
                "Temp user %s still owns processes (orphaned session?) "
                "— left in place; clean it up manually or via stop",
                temp_user,
            )
            return
    except Exception:  # noqa: BLE001 - can't prove it's safe
        logger.debug("Could not enumerate %s processes — skipping temp-user " "sweep", temp_user)
        return
    try:
        from vnc_remote_secure.platform.base import get_adapter

        if get_adapter().remove_runtime_user(temp_user):
            logger.info("Swept stale temp user %s left by a crashed run", temp_user)
    except Exception as e:  # noqa: BLE001
        logger.debug("Stale temp-user sweep failed for %s: %s", temp_user, e)


def _sweep_vnc_desktop_processes() -> None:
    """Kill every leftover process of the VNC desktop session user.

    ``tigervncserver -fg`` spawns the LXDE session (lxsession →
    openbox/panel/gvfs/dbus/ssh-agent…); its descendants reparent to
    PID 1 across several process groups, so killing the tracked wrapper
    leaves the whole session tree orphaned — inside our cgroup under
    systemd, where daemons ignore SIGINT and every stop ate the full
    TimeoutStopSec (plus leaked ssh-agents accumulating per restart).

    Runs as the desktop user itself via the same ``sudo -u`` privilege
    the spawn path already holds: ``kill -TERM -1`` delivers to every
    process owned by the user in one atomic sweep (the /bin/sh running
    it is killed too — expected; callers treat the result as
    best-effort).
    """
    if is_windows():
        return
    desktop_user = os.environ.get("VNC_DESKTOP_USER", "").strip()
    if not desktop_user:
        return
    try:
        import subprocess

        subprocess.run(
            ["sudo", "-n", "-u", desktop_user, "/bin/sh", "-c", "kill -TERM -1"],
            capture_output=True,
            timeout=10,
            check=False,
        )
    except Exception as e:  # noqa: BLE001 - sweep must never break stop
        logger.debug("vnc-desktop session sweep failed: %s", e, exc_info=True)


def _cleanup_temp_user() -> None:
    """Remove the temporary user unless KEEP_TEMP_USER=true."""
    if env_flag("KEEP_TEMP_USER", "false"):
        return
    temp_user = os.environ.get("TEMP_USER", "remote")
    if not temp_user:
        return
    try:
        from vnc_remote_secure.platform.base import get_adapter

        adapter = get_adapter()
        if adapter.remove_runtime_user(temp_user):
            logger.info("Removed temporary user %s", temp_user)
        else:
            logger.debug("Temporary user %s was not present or could not be removed", temp_user)
    except Exception as e:  # noqa: BLE001 - cleanup must never crash shutdown
        logger.debug("Could not remove temp user %s: %s", temp_user, e, exc_info=True)


def save_state() -> dict:
    """Persist current service state for backup/restore."""
    # Canonical services plus any live service holding a pid file —
    # the same single source the stop plan uses, so a service added
    # later cannot be left out of saved state (SRV-001 increment).
    services = list(reversed(_STOP_ORDER)) + [
        s for s in _services_with_pid_files() if s not in _STOP_ORDER
    ]
    return {
        "pids": {svc: _read_pid(svc) for svc in services},
        "timestamp": time.time(),
    }


def restore_state(state: dict) -> None:
    """Restore service state (best-effort: re-reads PIDs).

    Only records a PID when it still belongs to this deployment —
    PID reuse between backup and restore would otherwise adopt a
    foreign process into status output.
    """
    pids = state.get("pids", {})
    for svc, pid in pids.items():
        if pid and _pid_alive(pid) and _pid_is_ours(pid, svc) is not False:
            _write_pid(svc, pid)
