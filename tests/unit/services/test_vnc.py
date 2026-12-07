"""Unit tests for services.vnc module.

All external dependencies (PATH lookups, subprocess, port availability,
session registry, platform adapter) are mocked so the tests are
deterministic and do not require UltraVNC/TigerVNC to be installed.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))

from vnc_remote_secure.core.exceptions import ServiceError
from vnc_remote_secure.services import vnc


class _FakeLinuxAdapter:
    """Fake Linux adapter for testing."""

    def start_vnc_server(self, display, geometry, depth, password):
        import shutil

        exe = shutil.which("tigervncserver") or shutil.which("vncserver")
        if not exe:
            raise ServiceError("VNC server binary not found on PATH")
        import subprocess

        return subprocess.Popen([exe, display, "-geometry", geometry, "-depth", str(depth)])

    def stop_vnc_process(self, pid):
        import subprocess

        subprocess.run(["kill", "-TERM", str(pid)], capture_output=True)


class _FakeWindowsAdapter:
    """Fake Windows adapter for testing."""

    def start_vnc_server(self, display, geometry, depth, password):
        import shutil

        exe = shutil.which("winvnc")
        if not exe:
            raise ServiceError("UltraVNC winvnc.exe not found on PATH")
        import subprocess

        return subprocess.Popen([exe])

    def stop_vnc_process(self, pid):
        import subprocess

        subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True)


def _patch_adapter(monkeypatch, adapter):
    """Patch get_adapter() to return the given fake adapter."""
    monkeypatch.setattr(vnc, "get_adapter", lambda: adapter)


# ---------------------------------------------------------------------------
# _vnc_port
# ---------------------------------------------------------------------------


def test_vnc_port_from_display_number():
    from vnc_remote_secure.core.constants import DEFAULT_VNC_PORT, TIGERVNC_BASE_PORT

    assert vnc._vnc_port(":1") == TIGERVNC_BASE_PORT + 1
    assert vnc._vnc_port(":0") == TIGERVNC_BASE_PORT
    assert vnc._vnc_port("5") == TIGERVNC_BASE_PORT + 5
    # None falls back to the configured/default base port.
    assert DEFAULT_VNC_PORT >= 5900


def test_vnc_port_none_defaults_to_base(monkeypatch):
    from vnc_remote_secure.core.constants import DEFAULT_VNC_PORT

    # act injects the developer's gitignored .env as real env vars —
    # an operator-set VNC_PORT/VNC_DISPLAY must not leak into the
    # default check (the base port derives from VNC_DISPLAY on Linux).
    monkeypatch.delenv("VNC_PORT", raising=False)
    monkeypatch.delenv("VNC_DISPLAY", raising=False)
    assert vnc._vnc_port(None) == DEFAULT_VNC_PORT


# ---------------------------------------------------------------------------
# start_vnc (Linux path)
# ---------------------------------------------------------------------------


def test_start_vnc_linux_returns_popen(monkeypatch):
    """On Linux, start_vnc returns the Popen instance when the binary exists."""
    _patch_adapter(monkeypatch, _FakeLinuxAdapter())
    monkeypatch.setattr(vnc, "is_port_available", lambda port: True)
    import shutil

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/tigervncserver")

    class _FakeProc:
        pid = 12345

    import subprocess

    monkeypatch.setattr(subprocess, "Popen", lambda cmd: _FakeProc())
    # Force platform.system() to return 'Linux' so vnc.py returns Popen
    import platform as _pf

    monkeypatch.setattr(_pf, "system", lambda: "Linux")
    result = vnc.start_vnc(display=":1", geometry="1280x720", depth=24, password="secret")
    assert isinstance(result, _FakeProc)


def test_start_vnc_linux_missing_binary_raises(monkeypatch):
    """On Linux, start_vnc raises ServiceError if no VNC binary is on PATH."""
    _patch_adapter(monkeypatch, _FakeLinuxAdapter())
    monkeypatch.setattr(vnc, "is_port_available", lambda port: True)
    import shutil

    monkeypatch.setattr(shutil, "which", lambda name: None)

    with pytest.raises(ServiceError, match="VNC server binary not found"):
        vnc.start_vnc(display=":1", password="secret")


# ---------------------------------------------------------------------------
# start_vnc (Windows path)
# ---------------------------------------------------------------------------


def test_start_vnc_windows_returns_pid(monkeypatch):
    """On Windows, start_vnc returns the PID when winvnc is found."""
    _patch_adapter(monkeypatch, _FakeWindowsAdapter())
    monkeypatch.setattr(vnc, "is_port_available", lambda port: True)
    import shutil

    monkeypatch.setattr(shutil, "which", lambda name: "C:/ultravnc/winvnc.exe")

    class _FakeProc:
        pid = 9999

    import subprocess

    monkeypatch.setattr(subprocess, "Popen", lambda cmd: _FakeProc())
    # Force platform.system() to return 'Windows' so vnc.py returns PID
    import platform as _pf

    monkeypatch.setattr(_pf, "system", lambda: "Windows")

    result = vnc.start_vnc(display=":0", password="secret")
    assert result == 9999


def test_start_vnc_windows_missing_binary_raises(monkeypatch):
    """On Windows, start_vnc raises ServiceError if winvnc is not on PATH."""
    _patch_adapter(monkeypatch, _FakeWindowsAdapter())
    monkeypatch.setattr(vnc, "is_port_available", lambda port: True)
    import shutil

    monkeypatch.setattr(shutil, "which", lambda name: None)

    with pytest.raises(ServiceError, match="UltraVNC winvnc.exe not found"):
        vnc.start_vnc(display=":0", password="secret")


# ---------------------------------------------------------------------------
# start_vnc (port already in use)
# ---------------------------------------------------------------------------


def test_start_vnc_port_in_use_raises(monkeypatch):
    """start_vnc raises ServiceError when the VNC port is already taken."""
    import subprocess as sp

    monkeypatch.setattr(vnc, "is_port_available", lambda port: False)

    class _NoOwner:
        stdout = ""

    # Pin the owner probe: the real host's ss output must not decide
    # which diagnostic branch a unit test exercises.
    monkeypatch.setattr(sp, "run", lambda *a, **k: _NoOwner())
    monkeypatch.setattr(vnc.os.path, "exists", lambda p: False)
    with pytest.raises(ServiceError, match="cannot claim display"):
        vnc.start_vnc(display=":1", password="secret")


class TestVncPortEdges:
    def test_malformed_display_fails_closed(self):
        """_vnc_port on a garbage display must not silently bind 5900."""
        import pytest

        from vnc_remote_secure.services.vnc import _vnc_port

        for bad in ("abc", ":", "::1", "", ":x", ":"):
            with pytest.raises((ValueError, RuntimeError)):
                _vnc_port(bad)

    def test_display_zero_and_high(self):
        from vnc_remote_secure.services.vnc import _vnc_port

        assert _vnc_port(":0") == 5900
        assert _vnc_port(":99") == 5999

    def test_display_above_range_rejected(self):
        """A display that would push the port past 65535 must fail."""
        import pytest

        from vnc_remote_secure.services.vnc import _vnc_port

        with pytest.raises((ValueError, RuntimeError)):
            _vnc_port(":60000")
