"""REL-001 — sd_notify client tests.

Uses a real unix datagram listener in tmp_path: no systemd needed,
no mocking of the socket layer itself.
"""

import os
import socket
import threading

from vnc_remote_secure.core import systemd_notify as sn


class _Listener:
    def __init__(self, path):
        self.path = path
        self.received = []
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.sock.bind(path)
        self.sock.settimeout(2)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        try:
            while len(self.received) < 4:
                data = self.sock.recv(4096)
                self.received.append(data.decode())
        except (socket.timeout, OSError):
            pass

    def close(self):
        self.sock.close()


def _set_socket(monkeypatch, path):
    monkeypatch.setenv("NOTIFY_SOCKET", path)


def test_notify_noop_without_socket(monkeypatch):
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    assert sn.notify("READY=1") is False
    assert sn.ready() is False
    assert sn.watchdog_ping() is False
    assert sn.watchdog_armed() is False


def test_notify_delivers_state(monkeypatch, tmp_path):
    path = str(tmp_path / "notify.sock")
    listener = _Listener(path)
    try:
        _set_socket(monkeypatch, path)
        assert sn.notify("WATCHDOG=1") is True
        listener.thread.join(timeout=3)
        assert listener.received == ["WATCHDOG=1"]
    finally:
        listener.close()


def test_ready_includes_status(monkeypatch, tmp_path):
    path = str(tmp_path / "notify2.sock")
    listener = _Listener(path)
    try:
        _set_socket(monkeypatch, path)
        assert sn.ready("supervisor running") is True
        listener.thread.join(timeout=3)
        assert listener.received == ["READY=1\nSTATUS=supervisor running"]
    finally:
        listener.close()


def test_abstract_socket_path_unmangled(monkeypatch):
    monkeypatch.setenv("NOTIFY_SOCKET", "@/run/systemd/notify")
    assert sn._notify_socket_path() == "\0/run/systemd/notify"


def test_watchdog_interval_from_env(monkeypatch):
    monkeypatch.setenv("WATCHDOG_USEC", "120000000")  # 120 s
    assert sn.watchdog_interval() == 60.0  # half, in seconds
    monkeypatch.setenv("WATCHDOG_USEC", "garbage")
    assert sn.watchdog_interval() is None
    monkeypatch.setenv("WATCHDOG_USEC", "0")
    assert sn.watchdog_interval() is None


def test_watchdog_armed_requires_both(monkeypatch, tmp_path):
    monkeypatch.setenv("WATCHDOG_USEC", "120000000")
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    assert sn.watchdog_armed() is False
    _set_socket(monkeypatch, str(tmp_path / "n.sock"))
    assert sn.watchdog_armed() is True


def test_notify_failure_never_raises(monkeypatch, tmp_path):
    # Socket path exists but nobody listens (and it's a file, not a socket)
    bogus = tmp_path / "bogus.sock"
    bogus.write_text("x")
    _set_socket(monkeypatch, str(bogus))
    assert sn.notify("READY=1") is False


def test_set_status_sanitizes_and_truncates(monkeypatch, tmp_path):
    path = str(tmp_path / "notify3.sock")
    listener = _Listener(path)
    try:
        _set_socket(monkeypatch, path)
        assert sn.set_status("degraded:\n1 down\n" + "x" * 300) is True
        listener.thread.join(timeout=3)
        assert len(listener.received) == 1
        body = listener.received[0]
        assert body.startswith("STATUS=")
        assert "\n" not in body
        assert len(body) <= 207  # "STATUS=" + 200 chars
    finally:
        listener.close()


def test_last_watchdog_dead_accessor():
    from vnc_remote_secure.core import service_manager as sm

    sm._last_watchdog_dead = {"terminal", "novnc"}
    dead = sm.last_watchdog_dead()
    assert dead == frozenset({"terminal", "novnc"})
    assert isinstance(dead, frozenset)
    sm._last_watchdog_dead = set()
    assert sm.last_watchdog_dead() == frozenset()
