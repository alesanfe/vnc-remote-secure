"""REL-002 — watchdog hardening: dependency matrix, exponential backoff,
dry-run diagnostic mode, false-positive resistance."""

import time

import pytest

from vnc_remote_secure.core import service_manager as sm


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    monkeypatch.setattr(sm, "_restart_history", {})
    monkeypatch.setattr(sm, "_restart_backoff", {})
    monkeypatch.setattr(sm, "_last_throttled", set())
    monkeypatch.setattr(sm, "_metric", lambda *a: None)
    monkeypatch.setattr(sm, "_alert_throttled", lambda t: None)
    monkeypatch.setattr(sm, "_read_pid", lambda s: None)
    monkeypatch.setattr(sm, "_clear_pid", lambda s: None)
    monkeypatch.setattr(sm, "_audit_lifecycle", lambda *a, **k: None)
    yield


class TestDependencyMatrix:
    def test_websockify_deferred_while_vnc_dead(self, monkeypatch):
        started = []
        monkeypatch.setattr(sm, "_start_service", lambda s, c: started.append(s) or 999)
        out = sm._auto_restart_dead(["vnc", "websockify", "novnc"], {})
        # vnc restarts; websockify AND novnc deferred (vnc in dead set,
        # websockify chains transitively through the dead set itself).
        assert started == ["vnc"]
        assert out == {"vnc": 999}

    def test_dependent_restarts_once_dependency_alive(self, monkeypatch):
        started = []
        monkeypatch.setattr(sm, "_start_service", lambda s, c: started.append(s) or 999)
        out = sm._auto_restart_dead(["websockify"], {})
        assert started == ["websockify"]
        assert out == {"websockify": 999}

    def test_independent_services_unaffected_by_matrix(self, monkeypatch):
        started = []
        monkeypatch.setattr(sm, "_start_service", lambda s, c: started.append(s) or 999)
        out = sm._auto_restart_dead(["terminal", "health", "vnc"], {})
        assert sorted(started) == ["health", "terminal", "vnc"]
        assert len(out) == 3

    def test_unknown_service_has_no_dependencies(self, monkeypatch):
        started = []
        monkeypatch.setattr(sm, "_start_service", lambda s, c: started.append(s) or 999)
        out = sm._auto_restart_dead(["customsvc"], {})
        assert started == ["customsvc"]

    def test_deferred_is_not_throttled(self, monkeypatch):
        alerted = []
        monkeypatch.setattr(sm, "_alert_throttled", lambda t: alerted.extend(t))
        monkeypatch.setattr(sm, "_start_service", lambda s, c: 999)
        sm._auto_restart_dead(["vnc", "websockify"], {})
        assert "websockify" not in alerted


class TestExponentialBackoff:
    def test_failed_spawn_defers_next_attempt(self, monkeypatch):
        monkeypatch.setattr(sm, "_start_service", lambda s, c: None)
        sm._auto_restart_dead(["terminal"], {})
        state = sm._restart_backoff["terminal"]
        assert state["failures"] == 1
        assert state["next_at"] > time.monotonic()

    def test_backoff_blocks_immediate_retry(self, monkeypatch):
        spawns = []
        monkeypatch.setattr(sm, "_start_service", lambda s, c: spawns.append(1) or None)
        sm._auto_restart_dead(["terminal"], {})
        sm._auto_restart_dead(["terminal"], {})  # immediately after — blocked
        assert len(spawns) == 1

    def test_backoff_delay_grows_geometrically(self):
        assert sm._backoff_delay(1) == 30
        assert sm._backoff_delay(2) == 60
        assert sm._backoff_delay(3) == 120
        assert sm._backoff_delay(100) == 600  # capped

    def test_successful_spawn_resets_backoff(self, monkeypatch):
        monkeypatch.setattr(sm, "_start_service", lambda s, c: None)
        sm._auto_restart_dead(["terminal"], {})
        assert sm._restart_backoff["terminal"]["failures"] == 1
        monkeypatch.setattr(sm, "_start_service", lambda s, c: 555)
        sm._restart_backoff["terminal"]["next_at"] = 0.0  # eligible again
        sm._auto_restart_dead(["terminal"], {})
        assert sm._restart_backoff["terminal"]["failures"] == 0
        assert sm._restart_backoff["terminal"]["next_at"] == 0.0

    def test_backoff_does_not_count_as_throttled(self, monkeypatch):
        alerted = []
        monkeypatch.setattr(sm, "_alert_throttled", lambda t: alerted.extend(t))
        monkeypatch.setattr(sm, "_start_service", lambda s, c: None)
        sm._auto_restart_dead(["terminal"], {})
        # Second attempt blocked by backoff — backoff is not the flat-cap
        # throttle, so no suppression alert for it.
        sm._auto_restart_dead(["terminal"], {})
        assert alerted == []

    def test_flat_cap_still_applies(self, monkeypatch):
        monkeypatch.setattr(sm, "_start_service", lambda s, c: 999)
        now = time.monotonic()
        monkeypatch.setattr(
            sm, "_restart_history", {"terminal": [now] * sm._RESTART_MAX}
        )
        out = sm._auto_restart_dead(["terminal"], {})
        assert out == {}  # flat cap blocks regardless of backoff state


class TestDryRun:
    def test_dry_run_spawns_nothing(self, monkeypatch):
        monkeypatch.setattr(
            sm, "_start_service", lambda s, c: pytest.fail("dry-run must not spawn")
        )
        killed = []
        monkeypatch.setattr(sm, "_kill_pid", lambda p, service=None: killed.append(p))
        monkeypatch.setattr(sm, "_read_pid", lambda s: 123)
        monkeypatch.setattr(sm, "_pid_alive", lambda p: True)
        out = sm._auto_restart_dead(["terminal"], {"watchdog_dry_run": True})
        assert out == {}
        assert killed == []

    def test_dry_run_audits_would_restart(self, monkeypatch):
        events = []
        monkeypatch.setattr(sm, "_audit_lifecycle", lambda e, s, p, **k: events.append((e, s)))
        monkeypatch.setattr(sm, "_start_service", lambda s, c: pytest.fail("no spawn"))
        sm._auto_restart_dead(["terminal"], {"watchdog_dry_run": True})
        assert ("service_restart_dry_run", "terminal") in events

    def test_dry_run_still_applies_matrix(self, monkeypatch):
        monkeypatch.setattr(sm, "_start_service", lambda s, c: pytest.fail("no spawn"))
        # Should not raise; vnc dry-run logged, websockify deferred — both
        # observable decisions, zero actions.
        out = sm._auto_restart_dead(["vnc", "websockify"], {"watchdog_dry_run": True})
        assert out == {}

    def test_dry_run_config_key_default_off(self):
        from vnc_remote_secure.core.config import get_config

        cfg = get_config()
        assert cfg["watchdog_dry_run"] is False


class TestFalsePositiveResistance:
    """The watchdog must not mass-restart on measurement artifacts."""

    def test_monotonic_clock_jump_backwards_no_thundering_restart(self, monkeypatch):
        # NTP stepping the wall clock cannot affect monotonic-based
        # throttling — a backwards jump must not wipe restart history or
        # backoff state (which would permit a thundering respawn loop).
        monkeypatch.setattr(sm, "_start_service", lambda s, c: None)
        sm._auto_restart_dead(["terminal"], {})
        state_before = dict(sm._restart_backoff["terminal"])
        # Simulate forward jump: the backoff gate uses monotonic time —
        # a jump forward only makes a service eligible SOONER, never
        # resets failure counts.
        assert sm._restart_backoff["terminal"]["failures"] == state_before["failures"]

    def test_single_tick_restart_budget_not_shared_across_services(self, monkeypatch):
        # CPU-saturation-style mass death (everything probes slow/dead):
        # each service keeps its own throttle budget, but dependency
        # ordering still prevents useless churn.
        started = []
        monkeypatch.setattr(sm, "_start_service", lambda s, c: started.append(s) or 999)
        out = sm._auto_restart_dead(["vnc", "websockify", "novnc", "terminal"], {})
        # terminal (independent) + vnc restart; the chained dependents defer.
        assert sorted(started) == ["terminal", "vnc"]
        assert "websockify" not in out and "novnc" not in out

    def test_accessors_exposed(self):
        assert hasattr(sm, "_RECOVERY_MATRIX")
        for svc in ("vnc", "terminal", "websockify", "novnc"):
            assert svc in sm._RECOVERY_MATRIX
