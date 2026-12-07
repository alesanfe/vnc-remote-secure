"""REL-004 — regression tests for VNC startup invariants.

Covers the checklist items verifiable at unit level: geometry/depth
validation, RFB not exposed externally when nginx fronts, password
never on argv, foreground flag for correct PID lifecycle.
"""

import os

import pytest


class TestGeometryDepthValidation:
    def test_invalid_geometry_falls_back_to_default(self, monkeypatch):
        monkeypatch.setenv("VNC_GEOMETRY", "garbage!")
        from vnc_remote_secure.core.config import DEFAULT_VNC_GEOMETRY, get_config

        assert get_config()["vnc_geometry"] == DEFAULT_VNC_GEOMETRY

    def test_valid_geometry_accepted(self, monkeypatch):
        monkeypatch.setenv("VNC_GEOMETRY", "1920x1080")
        from vnc_remote_secure.core.config import get_config

        assert get_config()["vnc_geometry"] == "1920x1080"

    def test_absurd_geometry_rejected(self, monkeypatch):
        # matches the schema pattern but is not a plausible desktop —
        # the runtime sanity-bound catches what the regex cannot
        monkeypatch.setenv("VNC_GEOMETRY", "99999x99999")
        from vnc_remote_secure.core.config import DEFAULT_VNC_GEOMETRY, get_config

        assert get_config()["vnc_geometry"] == DEFAULT_VNC_GEOMETRY

    def test_injection_shape_rejected(self, monkeypatch):
        # argv is passed as a list so injection cannot execute — but the
        # value must still not reach Xvnc as a confusing flag
        monkeypatch.setenv("VNC_GEOMETRY", "1024x768 -evil")
        from vnc_remote_secure.core.config import DEFAULT_VNC_GEOMETRY, get_config

        assert get_config()["vnc_geometry"] == DEFAULT_VNC_GEOMETRY

    def test_invalid_depth_falls_back(self, monkeypatch):
        monkeypatch.setenv("VNC_DEPTH", "7")
        from vnc_remote_secure.core.config import DEFAULT_VNC_DEPTH, get_config

        assert get_config()["vnc_depth"] == DEFAULT_VNC_DEPTH

    def test_valid_depth_accepted(self, monkeypatch):
        monkeypatch.setenv("VNC_DEPTH", "24")
        from vnc_remote_secure.core.config import get_config

        assert get_config()["vnc_depth"] == 24


class TestRfbNotExposed:
    """REL-004: the RFB port must not listen on all interfaces when
    nginx is the single entry point (ADR-0002)."""

    def _build_cmd(self, monkeypatch, nginx_enabled):
        from vnc_remote_secure.platform.linux.adapter import LinuxAdapter

        monkeypatch.setattr("shutil.which", lambda x: "/usr/bin/tigervncserver")
        monkeypatch.setattr(
            "vnc_remote_secure.core.config.get_config",
            lambda: {"nginx_enabled": nginx_enabled},
        )
        adapter = LinuxAdapter()
        captured = {}

        class FakePopen:
            def __init__(self, cmd, **kw):
                captured["cmd"] = cmd
                self.pid = 1234

        monkeypatch.setattr("subprocess.Popen", FakePopen)
        monkeypatch.setattr(
            LinuxAdapter, "_write_vnc_password_file", lambda self, pw: "/tmp/fake-passwd"
        )
        monkeypatch.delenv("VNC_DESKTOP_USER", raising=False)
        try:
            adapter.start_vnc_server(":2", "1280x720", 24, "secret-pw")
        except Exception:
            pass  # post-spawn hooks may fail in test — cmdline is captured already
        return captured.get("cmd", [])

    def test_localhost_binding_when_nginx_enabled(self, monkeypatch):
        cmd = self._build_cmd(monkeypatch, nginx_enabled=True)
        assert "-localhost" in cmd
        assert "yes" in cmd

    def test_no_localhost_binding_without_nginx(self, monkeypatch):
        cmd = self._build_cmd(monkeypatch, nginx_enabled=False)
        assert "-localhost" not in cmd

    def test_password_never_on_argv(self, monkeypatch):
        cmd = self._build_cmd(monkeypatch, nginx_enabled=True)
        assert "secret-pw" not in cmd
        # passed via -PasswordFile reference instead
        assert "-PasswordFile" in cmd

    def test_foreground_flag_for_pid_lifecycle(self, monkeypatch):
        # without -fg the tigervncserver wrapper daemonizes and the
        # recorded PID dies instantly — breaking start/stop/status
        cmd = self._build_cmd(monkeypatch, nginx_enabled=True)
        assert "-fg" in cmd

    def test_geometry_and_depth_in_argv(self, monkeypatch):
        cmd = self._build_cmd(monkeypatch, nginx_enabled=True)
        assert "1280x720" in cmd
        assert "24" in [str(c) for c in cmd]


class TestDisplayConflictDiagnostics:
    """REL-004 — occupied display errors distinguish cause, not a
    blanket 'already running' that sends operators hunting wrong."""

    def test_foreign_process_message_is_actionable(self, monkeypatch):
        import subprocess as sp
        from vnc_remote_secure.services.vnc import _describe_display_conflict

        class FakeProc:
            stdout = 'LISTEN 0 100 *:5999 users:(("python3",pid=1,fd=3))'

        monkeypatch.setattr(sp, "run", lambda *a, **k: FakeProc())
        msg = _describe_display_conflict(":99", 5999 + 99)
        assert "NON-Xvnc" in msg
        assert "ss -ltnp" in msg  # operator gets the exact next command

    def test_real_xvnc_message_points_to_stop(self, monkeypatch):
        import subprocess as sp
        from vnc_remote_secure.services.vnc import _describe_display_conflict

        class FakeProc:
            stdout = 'LISTEN 0 100 *:5999 users:(("Xvnc",pid=2,fd=3))'

        monkeypatch.setattr(sp, "run", lambda *a, **k: FakeProc())
        msg = _describe_display_conflict(":99", 5999 + 99)
        assert "running Xvnc" in msg
        assert "vnc-remote stop" in msg

    def test_unknown_owner_mentions_lock_cleanup(self, monkeypatch, tmp_path):
        import subprocess as sp
        from vnc_remote_secure.services import vnc as vnc_mod

        class FakeProc:
            stdout = ""

        monkeypatch.setattr(sp, "run", lambda *a, **k: FakeProc())
        # Simulate crash residue: lock file exists, no live owner.
        real_exists = vnc_mod.os.path.exists

        def fake_exists(path):
            if path == "/tmp/.X99-lock":
                return True
            return real_exists(path)

        monkeypatch.setattr(vnc_mod.os.path, "exists", fake_exists)
        msg = vnc_mod._describe_display_conflict(":99", 5999 + 99)
        assert "crash residue" in msg
        assert "/tmp/.X99-lock" in msg
