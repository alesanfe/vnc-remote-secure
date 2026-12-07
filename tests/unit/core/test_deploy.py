"""REL-003 — selective deployment: file→service mapping, nginx
validation/rollback, journaling, dry-run execution."""

import json

import pytest

from vnc_remote_secure.core import deploy


class TestFileMapping:
    def test_terminal_module_only_restarts_terminal(self):
        imp = deploy.map_files_to_services(["src/vnc_remote_secure/services/terminal.py"])
        assert imp["services"] == ["terminal"]
        assert not imp["supervisor"] and not imp["nginx_reload"]

    def test_security_module_restarts_all_python_services_not_binaries(self):
        imp = deploy.map_files_to_services(["src/vnc_remote_secure/security/sessions.py"])
        assert sorted(imp["services"]) == sorted(deploy.PYTHON_SERVICES)
        # NEVER the external binaries — Xvnc does not reload python code.
        for svc in deploy.EXTERNAL_BINARIES:
            assert svc not in imp["services"]

    def test_vnc_spawn_logic_is_spawn_only(self):
        imp = deploy.map_files_to_services(["src/vnc_remote_secure/services/vnc.py"])
        assert imp["services"] == []
        assert "vnc" in imp["spawn_only"]

    def test_supervisor_files_flagged_not_restarted(self):
        imp = deploy.map_files_to_services(["src/vnc_remote_secure/core/service_manager.py"])
        assert imp["supervisor"] is True
        assert imp["services"] == []

    def test_nginx_config_needs_reload_not_restart(self):
        imp = deploy.map_files_to_services(["src/vnc_remote_secure/config/nginx.conf"])
        assert imp["nginx_reload"] is True
        assert imp["services"] == []

    def test_pyproject_flags_reinstall(self):
        imp = deploy.map_files_to_services(["pyproject.toml"])
        assert imp["reinstall"] is True

    def test_unknown_file_conservative_python_shared(self):
        imp = deploy.map_files_to_services(["some/random/thing.py"])
        assert sorted(imp["services"]) == sorted(deploy.PYTHON_SERVICES)

    def test_multiple_files_union(self):
        imp = deploy.map_files_to_services([
            "src/vnc_remote_secure/services/terminal.py",
            "src/vnc_remote_secure/services/novnc.py",
        ])
        assert sorted(imp["services"]) == ["novnc", "terminal"]

    def test_detail_records_per_file_impact(self):
        imp = deploy.map_files_to_services(["src/vnc_remote_secure/services/terminal.py"])
        assert imp["detail"]["src/vnc_remote_secure/services/terminal.py"] == ["terminal"]


class TestPlanOrdering:
    def test_dependency_order(self):
        imp = {"services": ["novnc", "websockify", "terminal", "vnc"]}
        steps = deploy.plan_restart(imp)
        order = [s["service"] for s in steps]
        # websockify must come before novnc (its dependency chain)
        assert order.index("websockify") < order.index("novnc")
        assert order.index("vnc") < order.index("websockify")

    def test_binaries_excluded_unless_opted_in(self):
        imp = {"services": [], "spawn_only": ["vnc"]}
        assert deploy.plan_restart(imp) == []
        steps = deploy.plan_restart(imp, include_binaries=True)
        assert steps[0]["service"] == "vnc"
        assert "opt-in" in steps[0]["reason"]


class TestNginxValidation:
    def test_invalid_config_restores_backup(self, tmp_path, monkeypatch):
        conf = tmp_path / "nginx.conf"
        conf.write_text("broken config")
        monkeypatch.setattr(deploy, "validate_nginx_config", lambda b="nginx": (False, "syntax error"))
        monkeypatch.setattr(deploy.subprocess, "run", lambda *a, **k: pytest.fail("must not reload"))
        res = deploy.reload_nginx_with_validation(config_path=conf, dry_run=False)
        assert res["ok"] is False
        assert res["restored"] is True

    def test_valid_config_dry_run_no_reload(self, tmp_path, monkeypatch):
        conf = tmp_path / "nginx.conf"
        conf.write_text("ok")
        monkeypatch.setattr(deploy, "validate_nginx_config", lambda b="nginx": (True, "ok"))
        monkeypatch.setattr(deploy.subprocess, "run", lambda *a, **k: pytest.fail("dry-run must not exec"))
        res = deploy.reload_nginx_with_validation(config_path=conf, dry_run=True)
        assert res["ok"] is True and res["dry_run"] is True

    def test_backup_taken_before_validation(self, tmp_path, monkeypatch):
        conf = tmp_path / "nginx.conf"
        conf.write_text("content-v2")
        monkeypatch.setattr(deploy, "validate_nginx_config", lambda b="nginx": (False, "bad"))
        deploy.reload_nginx_with_validation(config_path=conf, dry_run=False)
        backup = tmp_path / "nginx.conf.pre-reload.bak"
        assert backup.exists()
        assert backup.read_text() == "content-v2"

    def test_validate_never_raises_on_missing_binary(self):
        ok, out = deploy.validate_nginx_config("definitely-not-a-real-binary-xyz")
        assert ok is False
        assert "could not run" in out


class TestJournal:
    def test_journal_records_steps_and_finish(self, tmp_path):
        j = deploy.DeployJournal(tmp_path)
        j.begin_step("restart-terminal", "file-impact")
        j.end_step("restart-terminal", True, "pid=123")
        j.finish(True)
        data = json.loads(j.path.read_text())
        assert data["status"] == "ok"
        assert data["steps"][0]["status"] == "ok"
        assert data["steps"][0]["detail"] == "pid=123"

    def test_interrupted_step_left_started(self, tmp_path):
        j = deploy.DeployJournal(tmp_path)
        j.begin_step("restart-novnc", "file-impact")
        # crash: no end_step — the journal must show 'started'
        data = json.loads(j.path.read_text())
        assert data["steps"][0]["status"] == "started"

    def test_failed_finish_marked(self, tmp_path):
        j = deploy.DeployJournal(tmp_path)
        j.finish(False)
        assert json.loads(j.path.read_text())["status"] == "failed"


class TestExecuteDeploy:
    def test_dry_run_restarts_nothing(self, tmp_path, monkeypatch):
        import vnc_remote_secure.core.service_manager as sm
        monkeypatch.setattr(sm, "restart_service",
                            lambda s, c: pytest.fail("dry-run must not restart"))
        impact = deploy.map_files_to_services(["src/vnc_remote_secure/services/terminal.py"])
        res = deploy.execute_deploy(impact, tmp_path, {}, dry_run=True)
        assert res["ok"] is True
        assert res["restarted"][0]["dry_run"] is True

    def test_real_restart_reports_pid_and_reason(self, tmp_path, monkeypatch):
        import vnc_remote_secure.core.service_manager as sm
        monkeypatch.setattr(sm, "restart_service", lambda s, c: 4242)
        impact = deploy.map_files_to_services(["src/vnc_remote_secure/services/terminal.py"])
        res = deploy.execute_deploy(impact, tmp_path, {}, dry_run=False)
        assert res["restarted"] == [{"service": "terminal", "pid": 4242, "reason": "file-impact"}]

    def test_failed_restart_marks_not_ok(self, tmp_path, monkeypatch):
        import vnc_remote_secure.core.service_manager as sm
        monkeypatch.setattr(sm, "restart_service", lambda s, c: None)
        impact = deploy.map_files_to_services(["src/vnc_remote_secure/services/terminal.py"])
        res = deploy.execute_deploy(impact, tmp_path, {}, dry_run=False)
        assert res["ok"] is False
        assert res["failed"][0]["service"] == "terminal"

    def test_supervisor_change_noted_not_executed(self, tmp_path, monkeypatch):
        import vnc_remote_secure.core.service_manager as sm
        monkeypatch.setattr(sm, "restart_service", lambda s, c: 1)
        impact = deploy.map_files_to_services(["src/vnc_remote_secure/core/service_manager.py"])
        res = deploy.execute_deploy(impact, tmp_path, {}, dry_run=True)
        assert res["restarted"] == []
        assert any("supervisor" in n for n in res["notes"])

    def test_journal_written_during_execution(self, tmp_path, monkeypatch):
        import vnc_remote_secure.core.service_manager as sm
        monkeypatch.setattr(sm, "restart_service", lambda s, c: 99)
        impact = deploy.map_files_to_services(["src/vnc_remote_secure/services/terminal.py"])
        res = deploy.execute_deploy(impact, tmp_path, {}, dry_run=False)
        journal = json.loads((tmp_path / "deploy-journal.json").read_text())
        assert journal["status"] == "ok"
        assert any("terminal" in st["name"] for st in journal["steps"])
        assert res["journal"].endswith("deploy-journal.json")

    def test_spawn_only_skipped_with_reason(self, tmp_path, monkeypatch):
        import vnc_remote_secure.core.service_manager as sm
        monkeypatch.setattr(sm, "restart_service", lambda s, c: 1)
        impact = deploy.map_files_to_services(["src/vnc_remote_secure/services/vnc.py"])
        res = deploy.execute_deploy(impact, tmp_path, {}, dry_run=True)
        assert any(sk["service"] == "vnc" for sk in res["skipped"])
        assert res["restarted"] == []


class TestRestartService:
    """The selective restart primitive in service_manager."""

    def test_restart_only_target_service(self, monkeypatch):
        import vnc_remote_secure.core.service_manager as sm

        killed, started, cleared = [], [], []
        monkeypatch.setattr(sm, "_read_pid", lambda s: 111)
        monkeypatch.setattr(sm, "_pid_alive", lambda p: True)
        monkeypatch.setattr(sm, "_kill_pid", lambda p, service=None, **k: killed.append((p, service)) or True)
        monkeypatch.setattr(sm, "_clear_pid", lambda s: cleared.append(s))
        monkeypatch.setattr(sm, "_start_service", lambda s, c: started.append(s) or 222)
        monkeypatch.setattr(sm, "_audit_lifecycle", lambda *a, **k: None)
        monkeypatch.setattr(sm, "_service_port_map", lambda c: {"terminal": 5000, "vnc": 5902})

        class FakeLock:
            acquired = True
            def __enter__(self): return self
            def __exit__(self, *a): return False
        monkeypatch.setattr(sm, "_GlobalLock", FakeLock)

        pid = sm.restart_service("terminal", {})
        assert pid == 222
        assert killed == [(111, "terminal")]
        assert started == ["terminal"]  # ONLY terminal — vnc untouched

    def test_unknown_service_returns_none(self):
        import vnc_remote_secure.core.service_manager as sm
        assert sm.restart_service("not-a-service", {}) is None


class TestPostDeployPermissionValidation:
    """REL-015 — a deploy validates secret-file permissions and reports
    findings in the structured result without failing the restart verdict."""

    def _base_impact(self):
        return {"services": [], "nginx_reload": False, "detail": {}}

    def test_findings_included_in_result(self, tmp_path, monkeypatch):
        from vnc_remote_secure.core.deploy import execute_deploy

        findings = [{"severity": "high", "file": "/x/.env", "message": "too open"}]
        monkeypatch.setattr(
            "vnc_remote_secure.security.file_permissions.validate_secret_files",
            lambda *a, **k: findings,
        )
        result = execute_deploy(self._base_impact(), state_dir=tmp_path, config={})
        assert result["permissions"] == findings
        assert any("permission" in n for n in result["notes"])
        # findings must not flip the restart verdict — they may pre-date
        # this deploy and the operator still needs the deploy result
        assert result["ok"] is True

    def test_clean_permissions_mean_empty_report(self, tmp_path, monkeypatch):
        from vnc_remote_secure.core.deploy import execute_deploy

        monkeypatch.setattr(
            "vnc_remote_secure.security.file_permissions.validate_secret_files",
            lambda *a, **k: [],
        )
        result = execute_deploy(self._base_impact(), state_dir=tmp_path, config={})
        assert result["permissions"] == []
        assert not any("permission" in n for n in result["notes"])

    def test_dry_run_skips_validation(self, tmp_path, monkeypatch):
        from vnc_remote_secure.core.deploy import execute_deploy

        monkeypatch.setattr(
            "vnc_remote_secure.security.file_permissions.validate_secret_files",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not run")),
        )
        result = execute_deploy(
            self._base_impact(), state_dir=tmp_path, config={}, dry_run=True
        )
        assert "permissions" not in result

    def test_validation_crash_never_breaks_deploy(self, tmp_path, monkeypatch):
        """The validation is a safety net — its own failure must not
        turn a good deploy into a failed one."""
        from vnc_remote_secure.core.deploy import execute_deploy

        monkeypatch.setattr(
            "vnc_remote_secure.security.file_permissions.validate_secret_files",
            lambda *a, **k: (_ for _ in ()).throw(OSError("disk gone")),
        )
        result = execute_deploy(self._base_impact(), state_dir=tmp_path, config={})
        assert result["ok"] is True
        assert result["permissions"] == []
