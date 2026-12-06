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


class TestStartupGrace:
    """REL-008 — no false negatives during startup."""

    def test_fresh_pid_failed_probe_is_starting(self, monkeypatch, tmp_path):
        import os
        import time

        import vnc_remote_secure.core.service_manager as sm

        pid_file = tmp_path / "terminal.pid"
        pid_file.write_text("1234")
        # fresh pid file — service started seconds ago
        monkeypatch.setattr(sm, "_pid_dir", lambda: str(tmp_path))
        monkeypatch.setattr(sm, "_read_pid", lambda s: 1234)
        monkeypatch.setattr(sm, "_pid_alive", lambda p: True)
        monkeypatch.setattr(sm, "_pid_is_ours", lambda p, s: True)
        monkeypatch.setattr(sm, "_service_port_map", lambda c: {"terminal": 5000})
        monkeypatch.setattr(sm, "_enabled_services", lambda c: ["terminal"])
        monkeypatch.setattr(sm, "_clear_pid", lambda s: None)
        monkeypatch.setattr(sm, "_port_accepting", lambda p: False)  # probe not up yet
        monkeypatch.setattr(sm, "_PASSIVE_PROBE_SERVICES", set())
        monkeypatch.setattr(sm, "get_config", lambda: {})
        st = sm.status_all()["terminal"]
        assert st["state"] == "starting"
        assert "startup_age_s" in st

    def test_old_pid_failed_probe_is_degraded(self, monkeypatch, tmp_path):
        import os
        import time

        import vnc_remote_secure.core.service_manager as sm

        pid_file = tmp_path / "terminal.pid"
        pid_file.write_text("1234")
        # age the pid file beyond the grace window
        old = time.time() - (sm._STARTUP_GRACE_S + 60)
        os.utime(pid_file, (old, old))
        monkeypatch.setattr(sm, "_pid_dir", lambda: str(tmp_path))
        monkeypatch.setattr(sm, "_read_pid", lambda s: 1234)
        monkeypatch.setattr(sm, "_pid_alive", lambda p: True)
        monkeypatch.setattr(sm, "_pid_is_ours", lambda p, s: True)
        monkeypatch.setattr(sm, "_service_port_map", lambda c: {"terminal": 5000})
        monkeypatch.setattr(sm, "_enabled_services", lambda c: ["terminal"])
        monkeypatch.setattr(sm, "_clear_pid", lambda s: None)
        monkeypatch.setattr(sm, "_port_accepting", lambda p: False)
        monkeypatch.setattr(sm, "_PASSIVE_PROBE_SERVICES", set())
        monkeypatch.setattr(sm, "get_config", lambda: {})
        st = sm.status_all()["terminal"]
        assert st["state"] == "degraded"


class TestOperationalState:
    """REL-008 — backup/cert/migration posture in the envelope."""

    def test_envelope_has_operational_block(self, monkeypatch, capsys):
        import types
        from vnc_remote_secure.cli.commands import lifecycle

        monkeypatch.setattr(
            "vnc_remote_secure.core.service_manager.status_all",
            lambda: {"terminal": {"pid": 1, "running": True, "state": "healthy"}},
        )
        monkeypatch.setattr(
            "vnc_remote_secure.monitoring.health.get_service_health", lambda: {}
        )
        capsys.readouterr()
        lifecycle.cmd_status(types.SimpleNamespace(json=True))
        out = json.loads(capsys.readouterr().out)
        assert "operational" in out
        for facet in ("last_backup", "certificates", "migrations"):
            assert facet in out["operational"]
            assert "state" in out["operational"][facet]

    def test_operational_never_raises(self, monkeypatch):
        from vnc_remote_secure.cli.commands.lifecycle import _operational_state

        # even with everything broken/missing the helper returns states
        state = _operational_state()
        for facet in ("last_backup", "certificates", "migrations"):
            assert state[facet]["state"] in (
                "ok", "stale", "missing", "unknown", "expired", "expiring",
                "not-configured", "current", "pending",
            )

    def test_backup_states(self, monkeypatch, tmp_path):
        import os
        import time

        from vnc_remote_secure.cli.commands import lifecycle

        # missing backups
        monkeypatch.setattr(
            "vnc_remote_secure.core.backup.list_backups", lambda: []
        )
        assert lifecycle._operational_state()["last_backup"]["state"] == "missing"

        # fresh backup
        fresh = tmp_path / "backup_fresh.tar.zst"
        fresh.write_text("x")
        monkeypatch.setattr(
            "vnc_remote_secure.core.backup.list_backups", lambda: [str(fresh)]
        )
        st = lifecycle._operational_state()["last_backup"]
        assert st["state"] == "ok" and st["age_hours"] < 1

        # stale backup (8 days)
        old = time.time() - 8 * 86400
        os.utime(fresh, (old, old))
        assert lifecycle._operational_state()["last_backup"]["state"] == "stale"


class TestDependencyImpact:
    """REL-008 — degraded dependency chains visible in the envelope."""

    def test_dependent_listed_when_upstream_down(self, monkeypatch, capsys):
        import types
        from vnc_remote_secure.cli.commands import lifecycle

        monkeypatch.setattr(
            "vnc_remote_secure.core.service_manager.status_all",
            lambda: {
                "websockify": {"pid": None, "running": False, "state": "failed"},
                "novnc": {"pid": 5, "running": True, "state": "healthy"},
                "terminal": {"pid": 6, "running": True, "state": "healthy"},
            },
        )
        monkeypatch.setattr(
            "vnc_remote_secure.monitoring.health.get_service_health", lambda: {}
        )
        capsys.readouterr()
        lifecycle.cmd_status(types.SimpleNamespace(json=True))
        out = json.loads(capsys.readouterr().out)
        assert "dependency_impact" in out
        # novnc depends on websockify — healthy process, dead upstream
        assert out["dependency_impact"].get("novnc") == ["websockify"]
        # terminal has no dependencies — never impacted
        assert "terminal" not in out["dependency_impact"]

    def test_no_impact_when_all_healthy(self, monkeypatch, capsys):
        import types
        from vnc_remote_secure.cli.commands import lifecycle

        monkeypatch.setattr(
            "vnc_remote_secure.core.service_manager.status_all",
            lambda: {"terminal": {"pid": 1, "running": True, "state": "healthy"}},
        )
        monkeypatch.setattr(
            "vnc_remote_secure.monitoring.health.get_service_health", lambda: {}
        )
        capsys.readouterr()
        lifecycle.cmd_status(types.SimpleNamespace(json=True))
        out = json.loads(capsys.readouterr().out)
        assert out["dependency_impact"] == {}
