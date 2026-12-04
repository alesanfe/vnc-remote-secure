"""Orchestration-path tests for the service manager (TD-13).

These branches only ever ran on live hosts — daemon spawn/adoption,
port-holder discovery, nginx systemctl/binary fallback, the locked
start/restart phases. Here they run with the process layer mocked so
CI actually gates them.
"""

import builtins
import io
import os
import socket
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))

from vnc_remote_secure.core import service_manager as sm


def _stub_lock(monkeypatch, acquired=True):
    class _Lock:
        def __init__(self):
            self.acquired = acquired

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(sm, "_GlobalLock", lambda *a, **k: _Lock())


def _stub_secret(monkeypatch):
    import vnc_remote_secure.security.authentication as auth

    monkeypatch.setattr(auth, "_get_secret", lambda *a, **k: b"test-secret")


# ---------------------------------------------------------------------------
# _pid_holding_port — real socket (we own the fds, so both the psutil
# path and the /proc fallback resolve our PID)
# ---------------------------------------------------------------------------


def test_pid_holding_port_finds_own_listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    try:
        assert sm._pid_holding_port(s.getsockname()[1]) == os.getpid()
    finally:
        s.close()


def test_pid_holding_port_none_when_free():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert sm._pid_holding_port(port) is None


# ---------------------------------------------------------------------------
# _start_vnc — idempotency, foreign-pid sweep, port adoption, orphan kill
# ---------------------------------------------------------------------------


def _vnc_mod(monkeypatch):
    import vnc_remote_secure.services.vnc as vnc

    monkeypatch.setattr(vnc, "_vnc_port", lambda d: 5901)
    return vnc


def test_start_vnc_returns_existing_owned_pid(monkeypatch):
    monkeypatch.setattr(sm, "_read_pid", lambda s: 4321)
    monkeypatch.setattr(sm, "_pid_alive", lambda p: True)
    monkeypatch.setattr(sm, "_pid_is_ours", lambda p, s: True)
    assert sm._start_vnc({}) == 4321


def test_start_vnc_clears_foreign_pid_and_spawns(monkeypatch):
    vnc = _vnc_mod(monkeypatch)
    cleared = []
    monkeypatch.setattr(sm, "_read_pid", lambda s: 4321)
    monkeypatch.setattr(sm, "_pid_alive", lambda p: True)
    monkeypatch.setattr(sm, "_pid_is_ours", lambda p, s: False)
    monkeypatch.setattr(sm, "_clear_pid", lambda s: cleared.append(s))
    monkeypatch.setattr(sm, "_pid_holding_port", lambda p: None)
    monkeypatch.setattr(sm, "_write_pid", lambda s, p: None)
    monkeypatch.setattr(vnc, "start_vnc", lambda *a: 7777)
    assert sm._start_vnc({}) == 7777
    assert cleared == ["vnc"]


def test_start_vnc_adopts_port_holder(monkeypatch):
    _vnc_mod(monkeypatch)
    written = []
    monkeypatch.setattr(sm, "_read_pid", lambda s: None)
    monkeypatch.setattr(sm, "_pid_holding_port", lambda p: 5555)
    monkeypatch.setattr(sm, "_pid_is_ours", lambda p, s: True)
    monkeypatch.setattr(sm, "_write_pid", lambda s, p: written.append((s, p)))
    assert sm._start_vnc({"vnc_display": ":1"}) == 5555
    assert written == [("vnc", 5555)]


def test_start_vnc_kills_orphan_when_pidfile_write_fails(monkeypatch):
    vnc = _vnc_mod(monkeypatch)
    killed = []
    monkeypatch.setattr(sm, "_read_pid", lambda s: None)
    monkeypatch.setattr(sm, "_pid_holding_port", lambda p: None)
    monkeypatch.setattr(vnc, "start_vnc", lambda *a: 8888)

    def _boom(s, p):
        raise OSError("disk full")

    monkeypatch.setattr(sm, "_write_pid", _boom)
    monkeypatch.setattr(
        sm,
        "_kill_pid",
        lambda p, service=None, force=False: killed.append((p, service, force)) or True,
    )
    assert sm._start_vnc({}) is None
    assert killed == [(8888, "vnc", True)]


def test_start_vnc_spawn_exception_returns_none(monkeypatch):
    vnc = _vnc_mod(monkeypatch)
    monkeypatch.setattr(sm, "_read_pid", lambda s: None)
    monkeypatch.setattr(sm, "_pid_holding_port", lambda p: None)

    def _boom(*a):
        raise RuntimeError("spawn failed")

    monkeypatch.setattr(vnc, "start_vnc", _boom)
    assert sm._start_vnc({}) is None


# ---------------------------------------------------------------------------
# _start_novnc / _start_websockify
# ---------------------------------------------------------------------------


def test_start_novnc_refuses_without_assets(monkeypatch):
    monkeypatch.setattr(sm, "_resolve_novnc_dir", lambda: None)
    assert sm._start_novnc({}) is None


def test_start_novnc_starts_python_service(monkeypatch):
    calls = []
    monkeypatch.setattr(sm, "_resolve_novnc_dir", lambda: "/opt/novnc")
    monkeypatch.setattr(
        sm, "_start_python_service", lambda *a, **k: calls.append((a, k)) or 9090
    )
    assert sm._start_novnc({"novnc_port": 6080}) == 9090
    args, kwargs = calls[0]
    assert args[0] == "vnc_remote_secure.services.novnc"
    assert args[2] == ["/opt/novnc"]
    assert kwargs["port"] == 6080


def test_start_websockify_targets_real_vnc_port_on_linux(monkeypatch):
    vnc = _vnc_mod(monkeypatch)
    monkeypatch.setattr(vnc, "_vnc_port", lambda d: 5903)
    monkeypatch.setattr(sm, "is_windows", lambda: False)
    calls = []
    monkeypatch.setattr(
        sm, "_start_python_service", lambda *a, **k: calls.append((a, k)) or 7000
    )
    assert sm._start_websockify({"vnc_display": ":3"}) == 7000
    args, _ = calls[0]
    # The bridge must target the port TigerVNC actually binds for :3,
    # not config['vnc_port'] (absent here → would have defaulted 5900).
    assert args[2] == ["127.0.0.1:5700", "127.0.0.1:5903"]


# ---------------------------------------------------------------------------
# _nginx_main_pid / _start_nginx
# ---------------------------------------------------------------------------


def test_nginx_main_pid_from_systemctl(monkeypatch):
    class _R:
        stdout = "4242\n"

    monkeypatch.setattr(sm, "run_cmd", lambda *a, **k: _R())
    assert sm._nginx_main_pid() == 4242


def test_nginx_main_pid_proc_scan(monkeypatch):
    def _boom(*a, **k):
        raise subprocess.SubprocessError("no systemd")

    monkeypatch.setattr(sm, "run_cmd", _boom)
    real_listdir = os.listdir
    monkeypatch.setattr(
        os, "listdir", lambda p: ["10", "20"] if p == "/proc" else real_listdir(p)
    )
    real_open = open

    def _fake_open(path, *a, **k):
        if path == "/proc/10/comm":
            return io.StringIO("nginx\n")
        if path == "/proc/10/stat":
            return io.StringIO("10 (nginx) S 1 0 0")
        if path == "/proc/20/comm":
            return io.StringIO("bash\n")
        return real_open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", _fake_open)
    assert sm._nginx_main_pid() == 10


def test_nginx_main_pid_none_when_absent(monkeypatch):
    def _boom(*a, **k):
        raise subprocess.SubprocessError("no systemd")

    monkeypatch.setattr(sm, "run_cmd", _boom)
    real_listdir = os.listdir
    monkeypatch.setattr(
        os, "listdir", lambda p: ["20"] if p == "/proc" else real_listdir(p)
    )
    real_open = open

    def _fake_open(path, *a, **k):
        if path == "/proc/20/comm":
            return io.StringIO("bash\n")
        return real_open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", _fake_open)
    assert sm._nginx_main_pid() is None


def test_start_nginx_windows_skips(monkeypatch):
    monkeypatch.setattr(sm, "is_windows", lambda: True)
    assert sm._start_nginx({}) is None


def test_start_nginx_returns_existing_pid(monkeypatch):
    monkeypatch.setattr(sm, "is_windows", lambda: False)
    monkeypatch.setattr(sm, "_read_pid", lambda s: 300)
    monkeypatch.setattr(sm, "_pid_alive", lambda p: True)
    assert sm._start_nginx({}) == 300


def test_start_nginx_adopts_running_master(monkeypatch):
    written = []
    monkeypatch.setattr(sm, "is_windows", lambda: False)
    monkeypatch.setattr(sm, "_read_pid", lambda s: None)
    monkeypatch.setattr(sm, "_nginx_main_pid", lambda: 777)
    monkeypatch.setattr(sm, "_write_pid", lambda s, p: written.append((s, p)))
    assert sm._start_nginx({}) == 777
    assert written == [("nginx", 777)]


def test_start_nginx_systemctl_start_uses_mainpid(monkeypatch):
    monkeypatch.setattr(sm, "is_windows", lambda: False)
    monkeypatch.setattr(sm, "_read_pid", lambda s: None)
    monkeypatch.setattr(sm, "_nginx_main_pid", lambda: None)
    written = []
    monkeypatch.setattr(sm, "_write_pid", lambda s, p: written.append((s, p)))

    class _R:
        def __init__(self, rc=0, out=""):
            self.returncode = rc
            self.stdout = out

    def _run(cmd, **k):
        if cmd[:2] == ["systemctl", "start"]:
            return _R(0)
        if cmd[:2] == ["systemctl", "show"]:
            return _R(0, "6001\n")
        return _R(1)

    monkeypatch.setattr(sm, "run_cmd", _run)
    assert sm._start_nginx({}) == 6001
    assert written == [("nginx", 6001)]


def test_start_nginx_binary_fallback_adopts_master_not_worker(monkeypatch):
    monkeypatch.setattr(sm, "is_windows", lambda: False)
    monkeypatch.setattr(sm, "_read_pid", lambda s: None)
    monkeypatch.setattr(sm, "_nginx_main_pid", lambda: None)
    monkeypatch.setattr(sm, "_write_pid", lambda s, p: None)

    class _R:
        def __init__(self, rc=0, out=""):
            self.returncode = rc
            self.stdout = out

    def _run(cmd, **k):
        if cmd[:2] == ["systemctl", "start"]:
            return _R(1)
        if cmd == ["nginx"]:
            return _R(0)
        if cmd[:1] == ["pgrep"]:
            # Worker listed FIRST — pgrep order is arbitrary; the code
            # must pick by ppid==1, not position.
            return _R(0, "902\n901\n")
        return _R(1)

    monkeypatch.setattr(sm, "run_cmd", _run)
    real_open = open

    def _fake_open(path, *a, **k):
        if path == "/proc/902/stat":
            return io.StringIO("902 (nginx) S 901 0 0")  # worker: ppid=901
        if path == "/proc/901/stat":
            return io.StringIO("901 (nginx) S 1 0 0")  # master: ppid=1
        return real_open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", _fake_open)
    assert sm._start_nginx({}) == 901


def test_start_nginx_all_paths_fail(monkeypatch):
    monkeypatch.setattr(sm, "is_windows", lambda: False)
    monkeypatch.setattr(sm, "_read_pid", lambda s: None)
    monkeypatch.setattr(sm, "_nginx_main_pid", lambda: None)

    class _R:
        returncode = 1
        stdout = ""

    monkeypatch.setattr(sm, "run_cmd", lambda *a, **k: _R())
    assert sm._start_nginx({}) is None


# ---------------------------------------------------------------------------
# start_all / stop_all / restart_all — the locked phases
# ---------------------------------------------------------------------------


def _start_all_stubs(monkeypatch, services):
    monkeypatch.setattr(sm, "load_env_file", lambda *a, **k: None)
    _stub_secret(monkeypatch)
    _stub_lock(monkeypatch, acquired=True)
    monkeypatch.setattr(sm, "_sweep_stale_temp_user", lambda: None)
    monkeypatch.setattr(sm, "_enabled_services", lambda c: services)
    monkeypatch.setattr(sm, "_audit_lifecycle", lambda *a, **k: None)
    monkeypatch.setattr(sm, "audit_internal_listeners", lambda c: [])


def test_start_all_starts_each_enabled_service(monkeypatch):
    _start_all_stubs(monkeypatch, ["vnc", "terminal"])
    monkeypatch.setattr(
        sm, "_start_service", lambda s, c: {"vnc": 111, "terminal": 222}[s]
    )
    assert sm.start_all({"x": 1}) == {"vnc": 111, "terminal": 222}


def test_start_all_lock_held_returns_existing_status(monkeypatch):
    monkeypatch.setattr(sm, "load_env_file", lambda *a, **k: None)
    _stub_secret(monkeypatch)
    _stub_lock(monkeypatch, acquired=False)
    monkeypatch.setattr(sm, "status_all", lambda: {"existing": 1})
    assert sm.start_all({}) == {"existing": 1}


def test_start_all_failed_service_triggers_alert(monkeypatch):
    import vnc_remote_secure.monitoring.alerts as alerts

    notified = []
    _start_all_stubs(monkeypatch, ["vnc", "terminal"])
    monkeypatch.setattr(
        sm, "_start_service", lambda s, c: {"vnc": 111, "terminal": None}[s]
    )
    monkeypatch.setattr(alerts, "notify", lambda *a, **k: notified.append((a, k)))
    assert sm.start_all({}) == {"vnc": 111, "terminal": None}
    assert notified and notified[0][0][0] == "Service start failure"


def test_start_all_listener_findings_audited(monkeypatch):
    import vnc_remote_secure.monitoring.alerts as alerts
    import vnc_remote_secure.security.audit as audit

    events, notified = [], []
    _start_all_stubs(monkeypatch, ["vnc"])
    monkeypatch.setattr(sm, "_start_service", lambda s, c: 111)
    monkeypatch.setattr(
        sm, "audit_internal_listeners", lambda c: ["vnc bound on 0.0.0.0"]
    )
    monkeypatch.setattr(audit, "audit_event", lambda e, **k: events.append(e))
    monkeypatch.setattr(alerts, "notify", lambda *a, **k: notified.append(a))
    sm.start_all({"security_profile": "public-hardened"})
    assert events == ["listener_audit_failure"]
    assert notified and notified[0][0] == "Public listener detected"


def test_stop_all_refuses_without_lock(monkeypatch):
    _stub_lock(monkeypatch, acquired=False)
    res = sm.stop_all()
    assert res == {"error": "lock held by another instance"}


def test_stop_all_kills_in_reverse_plan_and_clears(monkeypatch):
    _stub_lock(monkeypatch, acquired=True)
    killed, cleared = [], []
    monkeypatch.setattr(sm, "_stop_plan", lambda: ["extra", "vnc", "nginx"])
    monkeypatch.setattr(sm, "_read_pid", lambda s: {"extra": 5, "vnc": 10}.get(s))
    monkeypatch.setattr(sm, "_kill_pid", lambda p, service=None, force=False: killed.append((service, p)) or True)
    monkeypatch.setattr(sm, "_clear_pid", lambda s: cleared.append(s))
    monkeypatch.setattr(sm, "_audit_lifecycle", lambda *a, **k: None)
    monkeypatch.setattr(sm, "_cleanup_temp_user", lambda: None)
    res = sm.stop_all()
    assert res == {"extra": True, "vnc": True, "nginx": True}
    assert killed == [("extra", 5), ("vnc", 10)]
    assert cleared == ["extra", "vnc"]


def test_restart_all_stops_then_starts_under_lock(monkeypatch):
    _stub_secret(monkeypatch)
    _stub_lock(monkeypatch, acquired=True)
    cleared = []
    monkeypatch.setattr(sm, "_stop_plan", lambda: ["vnc"])
    monkeypatch.setattr(sm, "_read_pid", lambda s: 111)
    monkeypatch.setattr(sm, "_kill_pid", lambda p, service=None: True)
    monkeypatch.setattr(sm, "_clear_pid", lambda s: cleared.append(s))
    monkeypatch.setattr(sm, "_cleanup_temp_user", lambda: None)
    monkeypatch.setattr(sm, "_enabled_services", lambda c: ["vnc"])
    monkeypatch.setattr(sm, "_start_service", lambda s, c: 222)
    monkeypatch.setattr(sm, "_audit_lifecycle", lambda *a, **k: None)
    assert sm.restart_all({}) == {"vnc": 222}
    assert cleared == ["vnc"]


def test_restart_all_lock_held_returns_status(monkeypatch):
    _stub_secret(monkeypatch)
    _stub_lock(monkeypatch, acquired=False)
    monkeypatch.setattr(sm, "status_all", lambda: {"running": True})
    assert sm.restart_all({}) == {"running": True}
