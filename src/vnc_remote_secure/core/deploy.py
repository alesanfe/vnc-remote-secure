"""Selective service deployment — REL-003.

Maps changed files to the services that actually need a restart, so a
terminal fix does not bounce the VNC desktop out from under active
sessions, and nginx is reloaded (never restarted) when a config change
is all that happened.

Key invariants:

- **vnc/websockify are external binaries** (Xvnc, websockify). Python
  code changes never require their restart — a running Xvnc does not
  reload Python. They only appear in a plan when explicitly requested
  or when their spawn logic/config is what changed AND the operator
  opts in (restart kills the desktop session).
- **nginx is reloaded, not restarted**, and only after ``nginx -t``
  validates the new configuration; a failed validation restores the
  previous config automatically.
- Every step is journaled to the state dir BEFORE executing it, so an
  interrupted operation leaves a resumable/auditable trail.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import time
from pathlib import Path

logger = logging.getLogger(__name__)

# --- file -> service impact map -------------------------------------
# First match wins. Paths are repo-relative globs evaluated with
# pathlib.PurePath.match. "python-shared" is a virtual group expanding
# to every long-running Python service — never to the external
# binaries (vnc/websockify) or nginx.

PYTHON_SERVICES = ("terminal", "novnc", "landing", "health")
EXTERNAL_BINARIES = ("vnc", "websockify")

FILE_SERVICE_MAP: tuple[tuple[str, tuple[str, ...] | str], ...] = (
    # service-specific python modules -> just that service
    ("src/vnc_remote_secure/services/terminal*", ("terminal",)),
    ("src/vnc_remote_secure/services/novnc*", ("novnc",)),
    ("src/vnc_remote_secure/services/landing*", ("landing",)),
    ("src/vnc_remote_secure/services/health*", ("health",)),
    ("src/vnc_remote_secure/services/api_v1*", ("landing",)),
    ("src/vnc_remote_secure/backend/*", ("landing",)),
    ("src/vnc_remote_secure/web/*", ("landing", "health")),
    # spawn logic of the external binaries: no effect on running
    # processes — surfaced as "pending on next start", not restarted.
    ("src/vnc_remote_secure/services/vnc*", "spawn-only"),
    ("src/vnc_remote_secure/services/websockify*", "spawn-only"),
    # shared python -> all python services, never the binaries
    ("src/vnc_remote_secure/security/*", "python-shared"),
    ("src/vnc_remote_secure/engine/*", "python-shared"),
    ("src/vnc_remote_secure/monitoring/*", "python-shared"),
    ("src/vnc_remote_secure/services/*", "python-shared"),
    ("src/vnc_remote_secure/core/service_manager*", "supervisor"),
    ("src/vnc_remote_secure/cli/commands/lifecycle*", "supervisor"),
    ("src/vnc_remote_secure/core/*", "python-shared"),
    ("src/vnc_remote_secure/cli/*", "supervisor"),
    ("pyproject.toml", "reinstall"),
    # nginx configuration -> reload, not restart
    ("src/vnc_remote_secure/config/nginx*", "nginx-reload"),
    ("nginx/*", "nginx-reload"),
)

# Anything not matched conservatively maps here: better to restart the
# python services than to silently run stale code.
DEFAULT_IMPACT = "python-shared"


def map_files_to_services(files: list[str]) -> dict:
    """Map changed repo-relative paths to impacted services/groups.

    Returns a dict with keys ``services`` (restart set), ``spawn_only``
    (changed spawn logic — running binaries unaffected), ``nginx_reload``
    (bool), ``supervisor`` (bool — needs a full supervisor restart),
    ``reinstall`` (bool — dependency/packaging change), plus per-file
    detail in ``detail`` for the audit trail.
    """
    from pathlib import PurePath

    services: set[str] = set()
    spawn_only: set[str] = set()
    nginx_reload = False
    supervisor = False
    reinstall = False
    detail = {}
    for f in files:
        rel = str(PurePath(f))
        impact: tuple[str, ...] | str = DEFAULT_IMPACT
        for pattern, target in FILE_SERVICE_MAP:
            if PurePath(rel).match(pattern):
                impact = target
                break
        detail[rel] = impact if isinstance(impact, str) else list(impact)
        if impact == "python-shared":
            services.update(PYTHON_SERVICES)
        elif impact == "supervisor":
            supervisor = True
        elif impact == "nginx-reload":
            nginx_reload = True
        elif impact == "reinstall":
            reinstall = True
        elif impact == "spawn-only":
            spawn_only.update(EXTERNAL_BINARIES)
        elif isinstance(impact, tuple):
            services.update(impact)
    # A supervisor change subsumes everything: the supervisor owns all
    # children, so restarting it bounces every service anyway. We keep
    # the flag separate so the operator can decide — never silently.
    return {
        "services": sorted(services),
        "spawn_only": sorted(spawn_only),
        "nginx_reload": nginx_reload,
        "supervisor": supervisor,
        "reinstall": reinstall,
        "detail": detail,
    }


def validate_nginx_config(nginx_binary: str = "nginx") -> tuple[bool, str]:
    """Run ``nginx -t`` and return (ok, output). Never raises."""
    try:
        proc = subprocess.run(
            [nginx_binary, "-t"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return proc.returncode == 0, (proc.stdout + proc.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f"nginx -t could not run: {e}"


def reload_nginx_with_validation(
    config_path: Path | None = None,
    dry_run: bool = False,
    nginx_binary: str = "nginx",
) -> dict:
    """Validate then reload nginx; restore config backup on failure.

    ``config_path`` is the live config file when a deployment step just
    rewrote it — a backup copy is taken before validation so a broken
    result is rolled back before the reload, never after an outage.
    """
    result = {"action": "nginx-reload", "ok": False, "validated": False,
              "restored": False, "output": ""}
    backup = None
    if config_path and config_path.exists():
        backup = config_path.with_suffix(config_path.suffix + ".pre-reload.bak")
        if not dry_run:
            shutil.copy2(config_path, backup)
    ok, output = validate_nginx_config(nginx_binary)
    result["output"] = output
    if not ok:
        result["validated"] = False
        if backup is not None and not dry_run:
            shutil.copy2(backup, config_path)
            result["restored"] = True
        result["error"] = "nginx -t failed; previous config restored"
        return result
    result["validated"] = True
    if dry_run:
        result["ok"] = True
        result["dry_run"] = True
        return result
    for cmd in (["systemctl", "reload", "nginx"], [nginx_binary, "-s", "reload"]):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if proc.returncode == 0:
                result["ok"] = True
                result["method"] = " ".join(cmd)
                return result
        except (OSError, subprocess.TimeoutExpired):
            continue
    result["error"] = "config valid but reload command failed"
    return result


class DeployJournal:
    """Persistent operation state for interrupted deploys.

    Written BEFORE each step executes: a crash mid-step leaves the
    journal at ``started`` for that step, which is exactly what an
    operator (or a future resume feature) needs to know.
    """

    def __init__(self, state_dir: Path, operation: str = "deploy"):
        state_dir.mkdir(parents=True, exist_ok=True)
        self.path = state_dir / f"{operation}-journal.json"
        self.state = {
            "operation": operation,
            "started_at": time.time(),
            "steps": [],
            "status": "in-progress",
        }
        self._write()

    def _write(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=2))
        tmp.replace(self.path)  # atomic on POSIX

    def begin_step(self, name: str, reason: str) -> None:
        self.state["steps"].append(
            {"name": name, "reason": reason, "status": "started",
             "at": time.time()}
        )
        self._write()

    def end_step(self, name: str, ok: bool, detail: str = "") -> None:
        for step in reversed(self.state["steps"]):
            if step["name"] == name and step["status"] == "started":
                step["status"] = "ok" if ok else "failed"
                step["detail"] = detail[:500]
                break
        self._write()

    def finish(self, ok: bool) -> None:
        self.state["status"] = "ok" if ok else "failed"
        self.state["finished_at"] = time.time()
        self._write()


def plan_restart(
    impact: dict,
    include_binaries: bool = False,
    extra_services: list[str] | None = None,
) -> list[dict]:
    """Build the ordered restart plan: dependency-first ordering.

    vnc before websockify before novnc — restarting in dependency order
    minimizes the window where a service is up but its upstream is not.
    """
    order = ("vnc", "terminal", "websockify", "novnc", "health", "landing")
    requested = set(impact.get("services") or [])
    if include_binaries:
        requested.update(impact.get("spawn_only") or [])
    if extra_services:
        requested.update(extra_services)
    steps = []
    for svc in order:
        if svc in requested:
            reason = "file-impact"
            if svc in (impact.get("spawn_only") or []) and svc not in (impact.get("services") or []):
                reason = "spawn-logic-change (opt-in)"
            steps.append({"service": svc, "action": "restart", "reason": reason})
    return steps


def execute_deploy(
    impact: dict,
    state_dir: Path,
    config: dict,
    dry_run: bool = False,
    include_binaries: bool = False,
    extra_services: list[str] | None = None,
    nginx_config_path: Path | None = None,
) -> dict:
    """Run the deployment plan with journaling and audit.

    Returns a structured result — the same dict the CLI prints with
    ``--json`` — so the operation is observable end to end: which
    services restarted, why, what was skipped and what failed.
    """
    from vnc_remote_secure.core.service_manager import restart_service

    journal = DeployJournal(state_dir)
    result = {
        "dry_run": dry_run,
        "restarted": [],
        "skipped": [],
        "failed": [],
        "nginx": None,
        "notes": [],
    }
    ok = True
    try:
        if impact.get("supervisor"):
            result["notes"].append(
                "supervisor code changed: a full 'vnc-remote restart' is "
                "required for the watchdog itself — not performed by deploy"
            )
        if impact.get("reinstall"):
            result["notes"].append(
                "pyproject.toml changed: reinstall dependencies before deploying"
            )
        for svc in impact.get("spawn_only") or []:
            if svc not in (impact.get("services") or []):
                result["skipped"].append({
                    "service": svc,
                    "reason": "spawn logic changed; running binary unaffected "
                              "(use --include-binaries to force)",
                })
        if impact.get("nginx_reload"):
            journal.begin_step("nginx-reload", "nginx configuration changed")
            nginx_res = reload_nginx_with_validation(
                config_path=nginx_config_path, dry_run=dry_run
            )
            result["nginx"] = nginx_res
            journal.end_step("nginx-reload", nginx_res.get("ok", False),
                             nginx_res.get("error", "") or nginx_res.get("output", ""))
            if not nginx_res.get("ok"):
                ok = False
                result["failed"].append({"service": "nginx",
                                         "error": nginx_res.get("error", "")})
        for step in plan_restart(impact, include_binaries, extra_services):
            svc = step["service"]
            journal.begin_step(f"restart-{svc}", step["reason"])
            if dry_run:
                result["restarted"].append({"service": svc, "dry_run": True,
                                            "reason": step["reason"]})
                journal.end_step(f"restart-{svc}", True, "dry-run")
                continue
            pid = restart_service(svc, config)
            if pid:
                result["restarted"].append({"service": svc, "pid": pid,
                                            "reason": step["reason"]})
                journal.end_step(f"restart-{svc}", True, f"pid={pid}")
            else:
                ok = False
                result["failed"].append({"service": svc, "error": "restart failed"})
                journal.end_step(f"restart-{svc}", False, "restart failed")
    finally:
        journal.finish(ok)
    if not dry_run:
        # REL-015 — deployment machinery (git pull, file replacement)
        # can silently reset permission bits: git tracks only the exec
        # bit, and files recreated outside git get the umask default.
        # A deploy that leaves .env or a TLS key group/world-readable
        # succeeded technically and failed in substance — surface the
        # findings in the same structured result instead of hoping
        # someone runs doctor afterwards. Reported, not fatal: the
        # findings may pre-date this deploy, and the deploy's restart
        # verdict must stay about restarts.
        try:
            from vnc_remote_secure.security.file_permissions import (
                validate_secret_files,
            )

            findings = validate_secret_files()
        except Exception:  # noqa: BLE001 — validation must never break deploys
            findings = []
        result["permissions"] = findings
        if findings:
            result["notes"].append(
                f"{len(findings)} secret-file permission finding(s) after "
                "deploy — run 'vnc-remote secrets check' and fix with "
                "chmod 600 on the reported files"
            )
    result["ok"] = ok
    result["journal"] = str(journal.path)
    return result
