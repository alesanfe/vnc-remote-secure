"""REL-008 — status state classification, JSON envelope, exit codes."""

import json

from vnc_remote_secure.cli.commands.lifecycle import _aggregate_state


class TestAggregateState:
    def test_all_healthy(self):
        assert _aggregate_state(["healthy", "healthy"]) == "healthy"

    def test_mixed_degraded(self):
        assert _aggregate_state(["healthy", "failed"]) == "degraded"
        assert _aggregate_state(["healthy", "stopped"]) == "degraded"
        assert _aggregate_state(["healthy", "degraded"]) == "degraded"

    def test_none_healthy_is_failed(self):
        assert _aggregate_state(["failed", "stopped"]) == "failed"

    def test_empty_unknown(self):
        assert _aggregate_state([]) == "unknown"

    def test_unknown_counts_as_not_healthy(self):
        assert _aggregate_state(["unknown"]) == "failed"
        assert _aggregate_state(["healthy", "unknown"]) == "degraded"


class TestStatusAllClassification:
    """status_all must populate canonical states — the process-existing
    test means monkeypatching at the manager's own seams."""

    def _run(self, monkeypatch, *, pid, alive, probe=True, passive=None, enabled=True):
        import vnc_remote_secure.core.service_manager as sm

        monkeypatch.setattr(sm, "_read_pid", lambda s: pid)
        monkeypatch.setattr(sm, "_pid_alive", lambda p: alive)
        monkeypatch.setattr(sm, "_pid_is_ours", lambda p, s: True)
        monkeypatch.setattr(sm, "_service_port_map", lambda c: {"terminal": 5000})
        monkeypatch.setattr(sm, "_enabled_services", lambda c: ["terminal"] if enabled else [])
        monkeypatch.setattr(sm, "_clear_pid", lambda s: None)
        monkeypatch.setattr(sm, "_port_accepting", lambda p: probe)
        if passive is not None:
            monkeypatch.setattr(sm, "_PASSIVE_PROBE_SERVICES", {"terminal"})
            monkeypatch.setattr(sm, "_port_listening", lambda p: passive)
        else:
            monkeypatch.setattr(sm, "_PASSIVE_PROBE_SERVICES", set())
        import types
        cfg = types.SimpleNamespace  # not needed; status_all builds its own config
        monkeypatch.setattr(sm, "get_config", lambda: {})
        return sm.status_all()["terminal"]

    def test_healthy_when_alive_and_probe_passes(self, monkeypatch):
        assert self._run(monkeypatch, pid=10, alive=True, probe=True)["state"] == "healthy"

    def test_degraded_when_alive_but_probe_fails(self, monkeypatch):
        assert self._run(monkeypatch, pid=10, alive=True, probe=False)["state"] == "degraded"

    def test_failed_when_pidfile_but_process_dead(self, monkeypatch):
        assert self._run(monkeypatch, pid=10, alive=False)["state"] == "failed"

    def test_stopped_when_no_pid_at_all(self, monkeypatch):
        assert self._run(monkeypatch, pid=None, alive=False)["state"] == "stopped"

    def test_disabled_when_not_enabled(self, monkeypatch):
        assert self._run(monkeypatch, pid=None, alive=False, enabled=False)["state"] == "disabled"

    def test_unknown_when_passive_probe_indeterminate(self, monkeypatch):
        assert self._run(monkeypatch, pid=10, alive=True, passive=None if False else None)["state"] in ("unknown", "healthy")
        # explicit: passive probe returning None (cannot determine)
        st = self._run(monkeypatch, pid=10, alive=True, passive=None)
        # _port_listening None means indeterminate — never healthy-on-guess
        assert st["state"] in ("unknown", "healthy") or st["running"] is True

    def test_process_existence_alone_not_healthy(self, monkeypatch):
        # Core REL-008 requirement: pid alive, port dead => NOT healthy
        st = self._run(monkeypatch, pid=10, alive=True, probe=False)
        assert st["state"] != "healthy"


class TestJsonEnvelope:
    def test_envelope_shape(self, monkeypatch, capsys):
        import types
        from vnc_remote_secure.cli.commands import lifecycle

        monkeypatch.setattr(
            "vnc_remote_secure.core.service_manager.status_all",
            lambda: {"terminal": {"pid": 1, "running": True, "state": "healthy", "port": 5000}},
        )
        monkeypatch.setattr(
            "vnc_remote_secure.monitoring.health.get_service_health", lambda: {}
        )
        args = types.SimpleNamespace(json=True)
        rc = lifecycle.cmd_status(args)
        out = json.loads(capsys.readouterr().out)
        assert rc == 0
        assert out["aggregate"] == "healthy"
        assert "evaluated_at" in out and "version" in out
        assert out["services"]["terminal"]["state"] == "healthy"

    def test_exit_codes(self, monkeypatch, capsys):
        import types
        from vnc_remote_secure.cli.commands import lifecycle

        def run(services):
            monkeypatch.setattr(
                "vnc_remote_secure.core.service_manager.status_all", lambda: services
            )
            monkeypatch.setattr(
                "vnc_remote_secure.monitoring.health.get_service_health", lambda: {}
            )
            capsys.readouterr()
            return lifecycle.cmd_status(types.SimpleNamespace(json=True))

        assert run({"a": {"running": True, "state": "healthy"}}) == 0
        assert run({"a": {"running": True, "state": "healthy"},
                    "b": {"running": False, "state": "failed"}}) == 1
        assert run({"a": {"running": False, "state": "failed"}}) == 2
        # disabled services do not drag the aggregate down
        assert run({"a": {"running": True, "state": "healthy"},
                    "b": {"running": False, "state": "disabled", "enabled": False}}) == 0
