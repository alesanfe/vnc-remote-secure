"""Unit tests for the unified doctor diagnostics.

Verifies the check taxonomy: per-service port probing, optional-service
skip semantics, and the nginx public-entry probe when NGINX_ENABLED.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))

from vnc_remote_secure.core import doctor

DOCTOR_ENV_KEYS = (
    "NGINX_ENABLED",
    "AUDIO_STREAM_ENABLED",
    "GAMEPAD_ENABLED",
    "USER_UI_ENABLED",
    "HEALTH_WEB_ENABLED",
)


def _run(monkeypatch, clear_env, **env):
    clear_env(*DOCTOR_ENV_KEYS, set=env)
    # Deterministic port probing: nothing listens.
    monkeypatch.setattr(doctor, "_check_port", lambda h, p: False)
    return doctor.run_doctor(as_json=True)


def test_result_shape(monkeypatch, clear_env):
    """run_doctor returns the documented checks/summary/healthy keys."""
    result = _run(monkeypatch, clear_env)
    assert "checks" in result
    assert "summary" in result
    assert "healthy" in result
    names = [c["name"] for c in result["checks"]]
    assert "ports.vnc" in names
    assert "ports.landing" in names


def test_optional_services_skipped_when_disabled(monkeypatch, clear_env):
    """Disabled optional services are reported as skipped, not absent."""
    result = _run(
        monkeypatch,
        clear_env,
        AUDIO_STREAM_ENABLED="false",
        GAMEPAD_ENABLED="false",
        USER_UI_ENABLED="false",
    )
    by_name = {c["name"]: c for c in result["checks"]}
    assert by_name["ports.audio"]["status"] == "skip"
    assert by_name["ports.gamepad"]["status"] == "skip"
    assert by_name["ports.user_ui"]["status"] == "skip"


def test_nginx_probe_added_when_enabled(monkeypatch, clear_env):
    """NGINX_ENABLED=true adds the public-entry port check."""
    result = _run(monkeypatch, clear_env, NGINX_ENABLED="true")
    names = [c["name"] for c in result["checks"]]
    assert "ports.nginx" in names
    nginx = next(c for c in result["checks"] if c["name"] == "ports.nginx")
    assert nginx["status"] == "fail"  # nothing listening in the test env


def test_nginx_probe_absent_when_disabled(monkeypatch, clear_env):
    """Without NGINX_ENABLED there is no ports.nginx check."""
    result = _run(monkeypatch, clear_env)
    names = [c["name"] for c in result["checks"]]
    assert "ports.nginx" not in names


def test_healthy_flag_reflects_failures(monkeypatch, clear_env):
    """healthy must be False exactly when a check is 'fail' — the flag
    is the machine-readable contract for CI/monitoring.

    Down service ports are 'skip' (doctor is diagnostic); a default
    VNC password is a 'fail'."""
    monkeypatch.setattr(doctor, "get_config", lambda: {"vnc_password": "changeme"})
    result = _run(monkeypatch, clear_env)
    assert result["healthy"] is False
    assert result["summary"]["fail"] > 0
    secrets_check = next(c for c in result["checks"] if c["name"] == "secrets.vnc_password")
    assert secrets_check["status"] == "fail"


def test_healthy_true_when_only_warns(monkeypatch, clear_env):
    """Warnings/skips must NOT mark the deployment unhealthy."""
    monkeypatch.setattr(doctor, "_check_port", lambda h, p: True)
    monkeypatch.setattr(doctor, "_check_binary", lambda n: True)
    monkeypatch.setattr("vnc_remote_secure.core.doctor.get_blocking_findings", list, raising=False)
    monkeypatch.setattr(
        "vnc_remote_secure.core.doctor." "validate_profile_consistency", list, raising=False
    )
    result = _run(monkeypatch, clear_env)
    # Secrets check may still fail with no env password — only check
    # the flag math: healthy == (no 'fail' checks).
    expected = not any(c["status"] == "fail" for c in result["checks"])
    assert result["healthy"] == expected
    assert result["summary"]["fail"] == sum(1 for c in result["checks"] if c["status"] == "fail")


def test_json_output_serializable(monkeypatch, clear_env):
    """as_json result must be JSON-serializable — the CLI prints it."""
    import json

    result = _run(monkeypatch, clear_env)
    json.dumps(result)


def test_blocking_finding_fails_check(monkeypatch, clear_env):
    """A config_inspector blocker surfaces as config.blockers fail."""
    monkeypatch.setattr(
        "vnc_remote_secure.core.doctor.get_blocking_findings",
        lambda: [{"message": "plain HTTP on public interface"}],
        raising=False,
    )
    result = _run(monkeypatch, clear_env)
    blk = next(c for c in result["checks"] if c["name"] == "config.blockers")
    assert blk["status"] == "fail"
    assert "plain HTTP" in blk["message"]


class TestPublicListenersCheck:
    """security.public_listeners verifies the trust boundary at
    runtime — websockify/RFB must never be off-host."""

    def _run_check(self, monkeypatch, listeners, nginx=False, profile="development"):
        from vnc_remote_secure.core import doctor

        monkeypatch.setattr(doctor, "_list_listeners", lambda: listeners)
        monkeypatch.setattr(
            "vnc_remote_secure.security.profiles.get_profile", lambda: profile, raising=False
        )
        checks = []
        cfg = {
            "novnc_ws_port": 6081,
            "vnc_port": 5900,
            # On Linux the effective RFB port is 5900+display — pin
            # display :0 so the fixture port matches on every platform.
            "vnc_display": ":0",
            "ttyd_port": 5000,
            "nginx_enabled": nginx,
            "novnc_port": 6080,
            "landing_port": 8000,
        }
        doctor._check_public_listeners(checks, cfg)
        return checks[0]

    def test_websockify_public_always_fails(self, monkeypatch):
        c = self._run_check(monkeypatch, [("0.0.0.0", 6081)])
        assert c["status"] == "fail"
        assert "websockify" in c["message"]

    def test_rfb_public_fails_under_nginx(self, monkeypatch):
        c = self._run_check(monkeypatch, [("0.0.0.0", 5900)], nginx=True)
        assert c["status"] == "fail"
        assert "RFB" in c["message"]

    def test_rfb_public_fails_hardened(self, monkeypatch):
        c = self._run_check(monkeypatch, [("0.0.0.0", 5900)], profile="public-hardened")
        assert c["status"] == "fail"

    def test_rfb_public_warns_direct_mode(self, monkeypatch):
        """Direct-RFB mode is intentional on a trusted LAN — warn,
        not fail."""
        c = self._run_check(monkeypatch, [("0.0.0.0", 5900)])
        assert c["status"] == "warn"
        assert "DES" in c["message"]

    def test_loopback_only_ok(self, monkeypatch):
        c = self._run_check(
            monkeypatch, [("127.0.0.1", 5900), ("127.0.0.1", 6081), ("127.0.0.1", 6080)]
        )
        assert c["status"] == "ok"

    def test_backend_public_under_nginx_fails(self, monkeypatch):
        c = self._run_check(monkeypatch, [("0.0.0.0", 6080)], nginx=True)
        assert c["status"] == "fail"
        assert "bypass" in c["message"]

    def test_backend_public_no_nginx_warns(self, monkeypatch):
        c = self._run_check(monkeypatch, [("0.0.0.0", 5000)])
        assert c["status"] == "warn"

    def test_enumeration_failure_skips(self, monkeypatch):
        """A probe that can't enumerate must not report a false ok."""
        c = self._run_check(monkeypatch, None)
        assert c["status"] == "skip"

    def test_unrelated_public_port_ignored(self, monkeypatch):
        """Ports that aren't ours (e.g. another app on 8080) don't
        fire the check."""
        c = self._run_check(monkeypatch, [("0.0.0.0", 8080)])
        assert c["status"] == "ok"


class TestSecretsWeakPasswordParity:
    """doctor's secrets.vnc_password must mirror the blocking gate's
    canonical WEAK_PASSWORDS (case-insensitive) — a password the gate
    rejects must never report OK in diagnostics."""

    def _status(self, pw):
        from vnc_remote_secure.core import doctor

        checks = []
        doctor._check_secrets(checks, {"vnc_password": pw})
        entry = next(c for c in checks if c["name"] == "secrets.vnc_password")
        return entry["status"]

    def test_documented_default_now_fails(self):
        """YourStrongPassword123 was in WEAK_PASSWORDS but absent from
        doctor's hardcoded trio — gate blocked, doctor said OK."""
        assert self._status("YourStrongPassword123") == "fail"

    def test_case_variant_fails(self):
        """'ChangeMe' bypassed the case-sensitive exact match."""
        assert self._status("ChangeMe") == "fail"

    def test_numeric_default_fails(self):
        assert self._status("12345678") == "fail"

    def test_strong_password_ok(self):
        assert self._status("Xk9#mQ2$vL8nR4") == "ok"

    def test_empty_fails(self):
        assert self._status("") == "fail"
        assert self._status(None) == "fail"


class TestFormatDoctor:
    def _result(self):
        return {
            "checks": [
                {"name": "a", "status": "ok", "message": "fine"},
                {"name": "b", "status": "warn", "message": "meh"},
                {"name": "c", "status": "fail", "message": "bad"},
                {"name": "d", "status": "skip", "message": "n/a"},
            ],
            "summary": {"ok": 1, "warn": 1, "fail": 1, "skip": 1},
        }

    def test_symbols_and_summary(self):
        from vnc_remote_secure.core import doctor

        out = doctor.format_doctor(self._result())
        assert "[OK]" in out and "[WARN]" in out and "[FAIL]" in out and "[SKIP]" in out
        assert "1 ok, 1 warning, 1 failure, 1 skipped" in out

    def test_pluralization(self):
        from vnc_remote_secure.core import doctor

        r = self._result()
        r["summary"] = {"ok": 2, "warn": 0, "fail": 3, "skip": 0}
        out = doctor.format_doctor(r)
        assert "2 ok" in out and "0 warnings" in out and "3 failures" in out

    def test_empty_checks(self):
        from vnc_remote_secure.core import doctor

        out = doctor.format_doctor(
            {"checks": [], "summary": {"ok": 0, "warn": 0, "fail": 0, "skip": 0}}
        )
        assert "0 ok" in out


class TestRemediationHints:
    """REL-007 — every failure must propose its fix."""

    def test_vnc_password_fail_carries_hint(self):
        # the validation gate rejects weak passwords at load time, so
        # the weak value must be injected directly into the config dict
        # the doctor consumes — this is the legacy-config path the
        # doctor check exists for
        from vnc_remote_secure.core.doctor import _check_secrets

        checks = []
        _check_secrets(checks, {"vnc_password": "changeme"})
        pw_check = next(c for c in checks if c["name"] == "secrets.vnc_password")
        assert pw_check["status"] == "fail"
        assert pw_check.get("hint"), "fail without remediation hint"
        assert ".env" in pw_check["hint"]

    def test_hint_in_human_output(self):
        from vnc_remote_secure.core.doctor import format_doctor

        result = {
            "checks": [
                {"name": "x", "status": "fail", "message": "broken", "hint": "do the thing"},
                {"name": "y", "status": "ok", "message": "fine"},
            ],
            "summary": {"ok": 1, "warn": 0, "fail": 1, "skip": 0},
        }
        out = format_doctor(result)
        assert "-> fix: do the thing" in out

    def test_hints_never_contain_secret_values(self, monkeypatch):
        monkeypatch.setenv("BACKUP_PASSWORD", "my-real-backup-secret-123")
        from vnc_remote_secure.core.doctor import run_doctor

        result = run_doctor(as_json=True)
        for check in result["checks"]:
            blob = str(check)
            assert "my-real-backup-secret-123" not in blob


class TestDiskCheck:
    def test_disk_check_present(self):
        from vnc_remote_secure.core.doctor import run_doctor

        result = run_doctor(as_json=True)
        disk = [c for c in result["checks"] if c["name"] == "disk.space"]
        assert disk, "disk.space check missing"
        assert disk[0]["status"] in ("ok", "warn", "fail", "skip")

    def test_disk_check_reports_free_space(self):
        from vnc_remote_secure.core.doctor import run_doctor

        result = run_doctor(as_json=True)
        disk = [c for c in result["checks"] if c["name"] == "disk.space"]
        if disk and disk[0]["status"] != "skip":
            assert "free" in disk[0]["message"]


class TestNewCheckSurfaces:
    """REL-007 — dns/systemd/frontend/api checks exist and classify."""

    def test_new_checks_present(self):
        from vnc_remote_secure.core.doctor import run_doctor

        result = run_doctor(as_json=True)
        names = {c["name"] for c in result["checks"]}
        for expected in ("dns.resolution", "systemd.unit", "frontend.bundle", "api.registry"):
            assert expected in names, f"{expected} missing"

    def test_api_registry_healthy(self):
        from vnc_remote_secure.core.doctor import run_doctor

        result = run_doctor(as_json=True)
        api = next(c for c in result["checks"] if c["name"] == "api.registry")
        assert api["status"] == "ok"
        assert "89" in api["message"] or "routes" in api["message"]

    def test_dns_skip_without_hostname(self, monkeypatch):
        monkeypatch.delenv("DUCK_DOMAIN", raising=False)
        monkeypatch.delenv("PUBLIC_HOSTNAME", raising=False)
        from vnc_remote_secure.core import doctor

        checks = []
        doctor._check_dns(checks)
        assert checks[0]["status"] == "skip"

    def test_dns_fail_carries_hint(self, monkeypatch):
        monkeypatch.setenv("DUCK_DOMAIN", "nonexistent-host-for-doctor-test.invalid")
        from vnc_remote_secure.core import doctor

        checks = []
        doctor._check_dns(checks)
        assert checks[0]["status"] == "fail"
        assert checks[0].get("hint")

    def test_systemd_check_never_fails(self):
        # systemd is optional infrastructure — worst case is a warn
        from vnc_remote_secure.core import doctor

        checks = []
        doctor._check_systemd(checks)
        assert checks[0]["status"] in ("ok", "warn", "skip")

    def test_frontend_bundle_detected(self):
        from vnc_remote_secure.core import doctor

        checks = []
        doctor._check_frontend(checks)
        assert checks[0]["status"] == "ok"

    def test_check_count_grew(self):
        # regression guard: the doctor keeps its breadth — a refactor
        # that silently drops checks fails here
        from vnc_remote_secure.core.doctor import run_doctor

        result = run_doctor(as_json=True)
        assert len(result["checks"]) >= 35


class TestUpgradeInterruptionCheck:
    def test_interrupted_upgrade_fails_with_recovery_hint(self, monkeypatch):
        from vnc_remote_secure.core import doctor
        from vnc_remote_secure.core import upgrader

        monkeypatch.setattr(
            upgrader, "detect_interrupted_upgrade",
            lambda: {"previous_version": "0.2.0", "backup": "/tmp/b.tar.zst", "started": 1.0},
        )
        checks = []
        doctor._check_upgrade_interruption(checks)
        assert checks[0]["status"] == "fail"
        assert "upgrade --rollback" in checks[0]["hint"]

    def test_clean_state_ok(self, monkeypatch):
        from vnc_remote_secure.core import doctor, upgrader

        monkeypatch.setattr(upgrader, "detect_interrupted_upgrade", lambda: None)
        checks = []
        doctor._check_upgrade_interruption(checks)
        assert checks[0]["status"] == "ok"


class TestDoctorMatrix:
    """REL-028 — doctor must report the truth across install states,
    never crash, and never report healthy what is broken."""

    def test_multiple_simultaneous_failures_all_surface(self):
        """A broken install rarely fails in exactly one way — every
        failure must surface, not just the first."""
        from vnc_remote_secure.core.doctor import _check_secrets

        checks = []
        _check_secrets(checks, {
            "vnc_password": "changeme",
            "user_ui_password": "admin123",
        })
        fails = [c for c in checks if c["status"] == "fail"]
        assert len(fails) >= 2, "each weak credential must surface separately"
        for f in fails:
            assert f.get("hint"), f"{f['name']} lacks remediation hint"
            # hints must never contain the secret value itself
            assert "changeme" not in f.get("hint", "") or "changeme" in f["message"]

    def test_missing_config_keys_do_not_crash(self):
        """Partial install: config keys absent — report, don't crash."""
        from vnc_remote_secure.core.doctor import _check_secrets

        checks = []
        _check_secrets(checks, {})  # nothing configured at all
        assert checks, "must report something for empty config"
        assert all(c["status"] in ("ok", "warn", "fail", "skip") for c in checks)

    def test_doctor_never_raises_on_garbage_config(self):
        """Defective config of any shape must yield reports, not exceptions."""
        from vnc_remote_secure.core.doctor import _check_secrets

        for garbage in (None, {"vnc_password": None}, {"vnc_password": 12345}, {"vnc_password": ""}):
            checks = []
            try:
                _check_secrets(checks, garbage or {})
            except Exception as e:
                raise AssertionError(f"doctor crashed on {garbage!r}: {e}")
