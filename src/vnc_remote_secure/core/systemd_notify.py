"""Minimal sd_notify(3) client — REL-001 systemd health integration.

systemd watchdog integration lets the *init system* detect a hung or
deadlocked service manager: the internal watchdog (``watchdog_tick``)
restarts individual services, but nobody watches the watcher. When the
unit sets ``WatchdogSec=``, systemd exports ``WATCHDOG_USEC`` and this
module pings at half that interval; if the supervisor loop stalls
(blocked health probe, deadlock, disk hang), the pings stop and systemd
restart logic applies.

Everything is a no-op when ``NOTIFY_SOCKET`` is absent (not running
under systemd, or running from a shell for development) — never raise
from here into the supervisor loop.
"""

from __future__ import annotations

import os
import socket


def _notify_socket_path() -> str | None:
    """Return the NOTIFY_SOCKET path, or None when not under systemd."""
    path = os.environ.get("NOTIFY_SOCKET", "").strip()
    if not path:
        return None
    # Abstract namespace sockets are written as "@/run/systemd/notify"
    # in the environment but must be sent to "\0/run/systemd/notify".
    if path.startswith("@"):
        path = "\0" + path[1:]
    return path


def notify(state: str) -> bool:
    """Send a single ``sd_notify`` state line. Returns True on success.

    Never raises: notification failure (socket gone, permissions,
    non-systemd environment) must not break service management.
    """
    path = _notify_socket_path()
    if not path:
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect(path)
            sock.sendall(state.encode("utf-8"))
        return True
    except OSError:
        return False


def ready(status: str = "") -> bool:
    """Tell systemd the service finished startup (Type=notify-ready)."""
    parts = ["READY=1"]
    if status:
        parts.append(f"STATUS={status}")
    return notify("\n".join(parts))


def watchdog_ping() -> bool:
    """Single watchdog keepalive — see module docstring for cadence."""
    return notify("WATCHDOG=1")


def set_status(text: str) -> bool:
    """Update the human-readable status shown by ``systemctl status``."""
    # systemd truncates overly long STATUS lines; keep it terse and
    # strip newlines (they would split the datagram into extra fields).
    return notify("STATUS=" + " ".join(str(text).split())[:200])


def watchdog_interval() -> float | None:
    """Configured watchdog interval in seconds, or None if not armed.

    ``WATCHDOG_USEC`` is exported by systemd when the unit sets
    ``WatchdogSec=``. Returns half the interval — the recommended ping
    cadence — so callers can schedule keepalives without re-doing the
    conversion everywhere.
    """
    raw = os.environ.get("WATCHDOG_USEC", "").strip()
    try:
        usec = int(raw)
    except (TypeError, ValueError):
        return None
    if usec <= 0:
        return None
    return usec / 2_000_000  # half interval, in seconds


def watchdog_armed() -> bool:
    """True when running under systemd with an active watchdog."""
    return watchdog_interval() is not None and _notify_socket_path() is not None
