"""VNC server management for VNC Remote Secure.

Starts and stops a VNC server (TigerVNC on Linux, UltraVNC on Windows)
for a given display and reports its status. The actual process
management is delegated to platform-specific binaries via the platform
adapter.

The base VNC port is read from the ``VNC_PORT`` environment variable
(falling back to ``DEFAULT_VNC_PORT``) so the service honors the
operator's configured port, not just the compile-time default.
"""

import os
import platform

from vnc_remote_secure.core.constants import (
    DEFAULT_VNC_DEPTH,
    DEFAULT_VNC_GEOMETRY,
)
from vnc_remote_secure.core.exceptions import ServiceError
from vnc_remote_secure.core.processes import is_port_available
from vnc_remote_secure.platform.base import get_adapter


def _vnc_base_port():
    """Return the configured base VNC port — delegates to
    ``core.portal.vnc_base_port`` (single derivation for services and
    engine read models)."""
    from vnc_remote_secure.core.portal import vnc_base_port

    return vnc_base_port()


def _vnc_port(display):
    """Return the RFB port a ``vncserver :N`` display binds — delegates
    to ``core.portal.vnc_display_port`` (TigerVNC 5900+N convention)."""
    from vnc_remote_secure.core.portal import vnc_display_port

    return vnc_display_port(display)


def _describe_display_conflict(display_str: str, port: int) -> str:
    """Explain WHY a display cannot be claimed, as an actionable error.

    REL-004: a raw 'already running' conflated three situations that
    demand opposite operator actions:

    * a live Xvnc genuinely serving the display — use another display
      or stop it deliberately;
    * a FOREIGN process squatting on the RFB port — Xvnc never bound,
      so killing 'the vnc server' cannot fix anything;
    * a stale X11 lock/socket with no live process — crash residue
      that is safe to clean, not a running server.
    """
    import platform as _plat

    owner = ""
    if _plat.system() != "Windows":
        try:
            import subprocess as _sp

            out = _sp.run(
                ["ss", "-ltnp", f"sport = :{port}"],
                capture_output=True, text=True, timeout=5,
            ).stdout
            if "Xvnc" in out or "Xtigervnc" in out:
                owner = "xvnc"
            elif out.strip():
                owner = "foreign"
        except (OSError, _sp.SubprocessError):
            owner = ""
    num = display_str.lstrip(":")
    lock = f"/tmp/.X{num}-lock"
    lock_state = ""
    if _plat.system() != "Windows":
        if os.path.exists(lock):
            lock_state = (
                f" X11 lock {lock} exists — if no Xvnc is running it is"
                f" crash residue: remove it and the matching"
                f" /tmp/.X11-unix/X{num} socket, then retry."
            )
    if owner == "xvnc":
        return (
            f"display {display_str} is genuinely served by a running Xvnc"
            f" (port {port}). Use 'vnc-remote stop' to stop it deliberately"
            f" or pick another display."
        )
    if owner == "foreign":
        return (
            f"port {port} is held by a NON-Xvnc process — no VNC server is"
            f" actually running on {display_str}. Identify the squatter with"
            f" 'ss -ltnp sport = :{port}' and free the port or move VNC to"
            f" another display."
        )
    return (
        f"cannot claim display {display_str} (port {port} occupied,"
        f" owner unidentified).{lock_state or ' Check ss -ltnp for the owner.'}"
    )


def start_vnc(display=":1", geometry=DEFAULT_VNC_GEOMETRY, depth=DEFAULT_VNC_DEPTH, password=None):
    """Start a VNC server for ``display``.

    Args:
        display: Display number (e.g. ``:1`` or ``1``).
        geometry: Desktop resolution (e.g. ``1280x720``).
        depth: Color depth (e.g. ``24``).
        password: VNC password. Required by the server for authentication.

    Returns:
        The subprocess.Popen instance (or PID on Windows) on success.

    Raises:
        ServiceError: if the server binary is missing or fails to start.
    """
    display_str = str(display)
    if not display_str.startswith(":"):
        display_str = f":{display_str}"
    if platform.system() == "Windows":
        # UltraVNC shares the console session on the configured
        # VNC_PORT; the ``:N`` display offset is a TigerVNC-ism the
        # Windows adapter does not apply.
        port = _vnc_base_port()
    else:
        port = _vnc_port(display_str)

    if not is_port_available(port):
        raise ServiceError(_describe_display_conflict(display_str, port))

    # VNC legacy DES auth uses only the first 8 bytes of the password.
    # Warn (but do not reject) when a longer password is supplied so the
    # operator is aware of the protocol limitation.
    if password and len(password) > 8:
        import logging

        logging.getLogger(__name__).warning(
            "VNC password is %d characters long; legacy DES auth only uses "
            "the first 8 characters. Consider a shorter, strong password.",
            len(password),
        )
    elif not password:
        # No -PasswordFile / ini passwd → the RFB server accepts
        # unauthenticated connections from whoever can reach the port
        # (loopback at minimum). get_config() normally enforces
        # VNC_PASSWORD, so warn loudly on the direct-call path.
        import logging

        logging.getLogger(__name__).warning(
            "Starting VNC server WITHOUT a password — RFB accepts "
            "unauthenticated connections. Set VNC_PASSWORD."
        )

    adapter = get_adapter()
    proc = adapter.start_vnc_server(display_str, geometry, depth, password)
    if hasattr(proc, "pid"):
        # Windows adapter contract: return PID; Linux: return Popen
        if platform.system() == "Windows":
            return proc.pid
        return proc
    return proc
