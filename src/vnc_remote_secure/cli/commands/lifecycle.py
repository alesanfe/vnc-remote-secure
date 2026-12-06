"""Lifecycle commands: install, start, stop, restart, status, service.

uninstall.
"""

import json
import os
import sys
import time
from contextlib import suppress

from vnc_remote_secure.cli._common import (
    _audit_cli,
    _find_project_root,
    _is_windows,
)


def _apply_no_ssl(args) -> bool:
    """Apply ``--no-ssl`` to the environment before ``startup()``.

    Must run BEFORE ``startup()``/``apply_profile``: the hardened-profile
    lock re-asserts ``TLS_ENABLED=true``, so writing the env vars
    afterwards would silently defeat the lock.

    Returns ``False`` (with an error printed) when the flag conflicts
    with a profile that mandates TLS.
    """
    if not getattr(args, "no_ssl", False):
        return True
    from vnc_remote_secure.security.profiles import (
        _PROFILE_ALIASES,
        get_profile,
    )

    # Resolve legacy aliases (home-lan → trusted-lan, ...) — get_profile()
    # returns the raw env value, so an aliased hardened profile would
    # otherwise slip past this check and --no-ssl would be silently
    # defeated by the profile lock further down.
    profile = _PROFILE_ALIASES.get(get_profile(), get_profile())
    if profile in ("public-hardened", "private-overlay", "trusted-lan"):
        print(
            "Error: --no-ssl is incompatible with security profile "
            f"'{profile}' (TLS is mandatory).",
            file=sys.stderr,
        )
        return False
    os.environ["TLS_ENABLED"] = "false"
    os.environ["DISABLE_SSL"] = "true"
    return True


def _summary_url(config) -> str:
    """Effective entry-point URL for the post-install summary."""
    tls = bool(config.get("tls_enabled"))
    domain = os.environ.get("DUCK_DOMAIN", "").strip() or "127.0.0.1"
    if config.get("nginx_enabled"):
        port = int(
            os.environ.get("NGINX_HTTPS_PORT" if tls else "NGINX_HTTP_PORT", "443" if tls else "80")
        )
    else:
        port = int(config.get("landing_port") or 8080)
    default_port = 443 if tls else 80
    suffix = "" if port == default_port else f":{port}"
    return f"{'https' if tls else 'http'}://{domain}{suffix}"


def _print_cert_line():
    """Print the cert-expiry summary line (best-effort)."""
    try:
        from vnc_remote_secure.security.tls_validation import cert_days_remaining

        days = cert_days_remaining()
        if days is not None:
            warn = " — EXPIRES SOON" if days < 30 else ""
            print(f"  Cert:       {days} days remaining{warn}")
    except Exception:  # noqa: BLE001
        pass


def _print_config_findings():
    """Print the config-validation finding counts (best-effort)."""
    try:
        from vnc_remote_secure.core.config_inspector import validate_config

        findings = validate_config()
        crit = sum(1 for f in findings if f.get("severity") == "critical")
        warn = len(findings) - crit
        if crit or warn:
            print(f"  Warnings:   {crit} critical, {warn} warnings " "(vnc-remote config validate)")
    except Exception:  # noqa: BLE001
        pass


def _print_install_summary(project_root):
    """Print the post-install summary (URL, profile, paths, next steps).

    An install that ends silently leaves the operator guessing where
    the entry point is — surface the effective URL, active profile,
    cert state and the immediate follow-up commands.
    """
    try:
        from vnc_remote_secure.core.config import get_config

        config = get_config()
    except Exception:  # noqa: BLE001
        return
    print("\n=== Post-install summary ===")
    print(f"  URL:        {_summary_url(config)}")
    print(f"  Profile:    {config.get('security_profile') or 'default'}")
    print(f"  TLS:        {'enabled' if config.get('tls_enabled') else 'DISABLED'}")
    _print_cert_line()
    try:
        from vnc_remote_secure.core.paths import get_config_dir, get_data_dir

        print(f"  Config:     {get_config_dir()}")
        print(f"  Data:       {get_data_dir()}")
    except Exception:  # noqa: BLE001
        print(f"  Config:     {os.path.join(project_root, '.env')}")
    _print_config_findings()
    print("\n  Next steps:")
    print("    vnc-remote doctor          # verify the deployment")
    print("    vnc-remote start           # start all services")
    print("    vnc-remote session create  # share a timed link")


def cmd_install(args):
    """Install and configure the system via the platform adapter.

    The Python platform installer (``platform/{linux,windows}/installer.py``)
    is the canonical installation path. It creates directories, copies
    configuration, registers services, configures the firewall, and
    generates SSL certificates — no Bash or PowerShell delegation.
    """
    if args.dry_run:
        print("[DRY RUN] Would perform installation:")
        print("  1. Check prerequisites")
        print("  2. Install dependencies")
        print("  3. Configure VNC server")
        print("  4. Generate SSL certificates")
        print("  5. Configure firewall")
        print("  6. Start all services")
        return 0

    project_root = _find_project_root()
    # Apply the security profile before the installer reads config —
    # profile defaults (NGINX_ENABLED, TLS_ENABLED, PUBLIC_BIND_HOST)
    # must be visible or a hardened-profile install would skip the
    # nginx/firewall setup that `start` (which applies the profile in
    # startup()) will then require.
    from vnc_remote_secure.core.config import load_env_file
    from vnc_remote_secure.security.profiles import apply_profile

    load_env_file()
    apply_profile()
    try:
        if _is_windows():
            from vnc_remote_secure.platform.windows.installer import install
        else:
            from vnc_remote_secure.platform.linux.installer import install
        install(project_root=project_root)
        print("Installation completed successfully.")
        _print_install_summary(project_root)
        return 0
    except PermissionError as e:
        print(f"Error: {e}", file=sys.stderr)
        if not _is_windows():
            print("Hint: Linux install requires root. Run with sudo.", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Installation failed: {e}", file=sys.stderr)
        return 1


def cmd_start(args):
    """Start all services via the unified service manager.

    The Python service manager is the canonical orchestrator on every
    platform. It acquires a cross-process lock, applies the security
    profile, checks for blocking findings, and starts exactly the
    services enabled by configuration — tracking PIDs so ``stop`` can
    kill the exact processes (no ``pkill -f``).
    """
    if args.dry_run:
        print("[DRY RUN] Would start all services via the service manager")
        return 0

    from vnc_remote_secure.core.lifecycle import startup
    from vnc_remote_secure.core.service_manager import start_all
    from vnc_remote_secure.security.profiles import get_blocking_findings

    if not _apply_no_ssl(args):
        return 1

    # Apply profile and load config before starting anything.
    startup()

    # In hardened profiles, refuse to start if blocking findings exist.
    blockers = get_blocking_findings()
    if blockers:
        print("Refusing to start: blocking security findings detected:", file=sys.stderr)
        for b in blockers:
            print(f"  [{b.get('code', 'BLOCK')}] {b.get('message', '')}", file=sys.stderr)
        return 1

    results = start_all()
    started = [name for name, pid in results.items() if pid]
    failed = [name for name, pid in results.items() if not pid]
    if started:
        print(f"Started: {', '.join(started)}")
    if failed:
        print(f"Failed to start: {', '.join(failed)}", file=sys.stderr)

    # When running as a Windows Service (or any foreground supervisor),
    # block until interrupted so the service manager stays alive.
    if getattr(args, "foreground", False):
        return _run_foreground_supervisor()

    return 0 if not failed else 1


def _run_foreground_supervisor() -> int:
    """Watchdog loop: periodic liveness checks + auto-restart/alert,
    blocking until SIGINT/SIGTERM."""
    import signal as _sig

    print("Running in foreground mode; press Ctrl+C to stop.")
    from vnc_remote_secure.core.config import get_config as _get_cfg
    from vnc_remote_secure.core.service_manager import watchdog_tick

    config = _get_cfg()
    interval = int(config.get("healthcheck_interval", 30) or 30)
    last_check = time.monotonic()

    # REL-001 — sd_notify integration. READY tells systemd startup is
    # complete (services are started before this loop is entered);
    # watchdog pings run on systemd's own cadence (half of WatchdogSec,
    # exported as WATCHDOG_USEC) INDEPENDENTLY of the healthcheck ticks —
    # a stalled tick means a stalled loop, and stalling the pings is
    # exactly how systemd detects the hang. All of this is a no-op when
    # not running under systemd (no NOTIFY_SOCKET).
    from vnc_remote_secure.core import systemd_notify as _sd

    _sd.ready("supervisor running")
    sd_ping_interval = _sd.watchdog_interval()  # half WatchdogSec, or None
    last_sd_ping = 0.0

    def _term(_signum, _frame):
        # SIGTERM (systemd stop / docker stop / SCM) — the default
        # handler kills the supervisor mid-loop, orphaning the
        # children it owns. Translate to KeyboardInterrupt so the
        # same cleanup path runs.
        raise KeyboardInterrupt

    for _name in ("SIGTERM", "SIGINT"):
        with suppress(AttributeError, ValueError, OSError):
            # e.g. no SIGTERM on Windows console main thread
            _sig.signal(getattr(_sig, _name), _term)
    try:
        while True:
            time.sleep(1)
            now = time.monotonic()
            if sd_ping_interval and now - last_sd_ping >= sd_ping_interval:
                last_sd_ping = now
                _sd.watchdog_ping()
            if now - last_check >= interval:
                last_check = now
                result = watchdog_tick(config) or {}
                # Surface degraded state in `systemctl status` — terse,
                # best-effort, never diagnostic-complete (logs carry
                # the detail). The dead set comes from the tick's own
                # bookkeeping: the return value is restart results only
                # and is empty whenever auto_restart is disabled, which
                # says nothing about health.
                try:
                    from vnc_remote_secure.core.service_manager import (
                        last_watchdog_dead,
                    )

                    dead = last_watchdog_dead()
                    failed = [s for s, pid in result.items() if not pid]
                    recovered = [s for s, pid in result.items() if pid]
                    if dead or failed:
                        _sd.set_status(
                            f"degraded: {len(dead)} down, {len(failed)} restart(s) failed"
                        )
                    elif recovered:
                        _sd.set_status(f"recovered: restarted {len(recovered)}")
                    else:
                        _sd.set_status("services healthy")
                except Exception:  # noqa: BLE001 - status is best-effort
                    pass
    except KeyboardInterrupt:
        pass
    # The foreground supervisor owns its children — exiting the
    # watchdog must stop them or they stay orphaned after Ctrl+C
    # (the PID files would point at dead parents and `stop` would
    # still clean up, but the operator asked to stop). systemd and
    # the Windows SCM run their own ExecStop/`stop` on top; a
    # second stop_all is idempotent.
    try:
        from vnc_remote_secure.core.service_manager import stop_all

        print("Stopping services...")
        stop_all()
    except Exception as e:  # noqa: BLE001 - shutdown best-effort
        print(f"Warning: could not stop all services: {e}", file=sys.stderr)
    return 0


def cmd_stop(args):
    """Stop all services via the unified service manager (by PID)."""
    if args.dry_run:
        print("[DRY RUN] Would stop all services via the service manager")
        return 0

    from vnc_remote_secure.core.service_manager import stop_all

    results = stop_all(force=getattr(args, "force", False))
    if "error" in results:
        print(f"Error: {results['error']}", file=sys.stderr)
        return 1
    stopped = [name for name, ok in results.items() if ok]
    not_stopped = [name for name, ok in results.items() if not ok]
    if stopped:
        print(f"Stopped: {', '.join(stopped)}")
    if not_stopped:
        print(f"Could not stop: {', '.join(not_stopped)}", file=sys.stderr)
    return 0 if not not_stopped else 1


def cmd_restart(args):
    """Restart all services via the unified service manager."""
    if args.dry_run:
        print("[DRY RUN] Would restart all services via the service manager")
        return 0

    # Re-apply the security profile and blockers — ``restart`` runs in
    # a fresh process that has not called startup(), so a hardened
    # profile's locked vars (TLS_ENABLED, DISABLE_SSL, MFA_REQUIRED)
    # and blocking findings would otherwise be skipped.
    from vnc_remote_secure.core.lifecycle import startup
    from vnc_remote_secure.core.service_manager import restart_all
    from vnc_remote_secure.security.profiles import get_blocking_findings

    if not _apply_no_ssl(args):
        return 1
    startup()
    blockers = get_blocking_findings()
    if blockers:
        print("Refusing to restart: blocking security findings detected:", file=sys.stderr)
        for b in blockers:
            print(f"  [{b.get('code', 'BLOCK')}] {b.get('message', '')}", file=sys.stderr)
        return 1

    results = restart_all()
    started = [name for name, pid in results.items() if pid]
    failed = [name for name, pid in results.items() if not pid]
    if started:
        print(f"Restarted: {', '.join(started)}")
    if failed:
        print(f"Failed to restart: {', '.join(failed)}", file=sys.stderr)
    return 0 if not failed else 1


def _aggregate_state(states: list) -> str:
    """Aggregate per-service states into one system-level state.

    REL-008 vocabulary: healthy (every enabled service healthy),
    degraded (some down/failed/degraded, some healthy), failed (none
    healthy), unknown (no data at all).
    """
    if not states:
        return "unknown"
    healthy = sum(1 for st in states if st == "healthy")
    if healthy == len(states):
        return "healthy"
    if healthy == 0:
        return "failed"
    return "degraded"


def _operational_state() -> dict:
    """Backup/certificate/migration posture for the status envelope.

    REL-008 — never raises: operational metadata must not break the
    status command itself. Each facet degrades to {"state": "unknown"}.
    """
    import time as _time

    state = {}
    # --- last backup ---
    try:
        from vnc_remote_secure.core.backup import list_backups

        backups = list_backups()
        if backups:
            age_h = (_time.time() - os.path.getmtime(backups[0])) / 3600
            state["last_backup"] = {
                "age_hours": round(age_h, 1),
                "count": len(backups),
                # stale = older than a week: the drill cadence expects
                # fresher restore points than that
                "state": "ok" if age_h < 168 else "stale",
            }
        else:
            state["last_backup"] = {"state": "missing"}
    except Exception:  # noqa: BLE001
        state["last_backup"] = {"state": "unknown"}
    # --- certificate expiry ---
    try:
        from vnc_remote_secure.security.certificates import _resolve_cert_key_paths

        cert, _key = _resolve_cert_key_paths(None, None)
        if cert and os.path.isfile(cert):
            from cryptography import x509

            with open(cert, "rb") as fh:
                cert_obj = x509.load_pem_x509_certificate(fh.read())
            try:
                not_after = cert_obj.not_valid_after_utc
            except AttributeError:
                not_after = cert_obj.not_valid_after
            import datetime as _dt

            now = _dt.datetime.now(_dt.timezone.utc)
            if not_after.tzinfo is None:
                not_after = not_after.replace(tzinfo=_dt.timezone.utc)
            days = (not_after - now).days
            state["certificates"] = {
                "expiry_days": days,
                "state": "expired" if days < 0 else "expiring" if days < 14 else "ok",
            }
        elif cert:
            state["certificates"] = {"state": "missing"}
        else:
            state["certificates"] = {"state": "not-configured"}
    except Exception:  # noqa: BLE001
        state["certificates"] = {"state": "unknown"}
    # --- config migrations ---
    try:
        from vnc_remote_secure.core.config_migration import migrate_env

        changes = migrate_env(dry_run=True)
        pending = len(changes.get("changes", [])) if isinstance(changes, dict) else 0
        state["migrations"] = {
            "pending": pending,
            "state": "pending" if pending else "current",
        }
    except Exception:  # noqa: BLE001
        state["migrations"] = {"state": "unknown"}
    return state


def cmd_status(args):
    """Check system status from real PIDs and health checks.

    Exit codes (REL-008, stable contract):
      0 — every enabled service healthy
      1 — degraded: some services healthy, some down/failed/unknown
      2 — failed: no enabled service healthy
    """
    from vnc_remote_secure.core.service_manager import status_all

    results = status_all()
    # Augment with port-listening health from the monitoring module.
    try:
        from vnc_remote_secure.monitoring.health import get_service_health

        port_health = get_service_health()
    except (ImportError, RuntimeError):
        port_health = {}
    if args.json:
        # REL-008 — stable machine-readable envelope: evaluation
        # timestamp, deployed version, aggregate state. Consumers must
        # key on "state" (stopped/failed/degraded/healthy/disabled/
        # unknown), never on "running" alone.
        from datetime import datetime, timezone

        states = [v.get("state", "unknown") for v in results.values()
                  if v.get("enabled") is not False]
        try:
            from vnc_remote_secure import __version__ as _ver
        except Exception:  # noqa: BLE001
            _ver = "unknown"
        # REL-008 — degraded dependency chains: when a service is down
        # its dependents are impacted even when their own process looks
        # healthy (novnc serving without websockify is a dead end).
        try:
            from vnc_remote_secure.core.service_manager import _RECOVERY_MATRIX

            down = {n for n, v in results.items()
                    if v.get("state") in ("failed", "stopped", "degraded")}
            dep_impact = {}
            for svc, meta in _RECOVERY_MATRIX.items():
                blockers = [d for d in meta.get("depends_on", ()) if d in down]
                if blockers and svc not in down:
                    dep_impact[svc] = blockers
        except Exception:  # noqa: BLE001 - impact map is best-effort
            dep_impact = {}
        print(json.dumps({
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
            "version": _ver,
            "aggregate": _aggregate_state(states),
            "services": results,
            "port_health": port_health,
            "dependency_impact": dep_impact,
            "operational": _operational_state(),
        }, indent=2))
    else:
        print(f"{'Service':<12} {'PID':<8} {'Running':<8} {'Port'}")
        print(f"{'-' * 12} {'-' * 8} {'-' * 8} {'-' * 4}")
        for name, info in results.items():
            pid = info.get("pid") or "-"
            if info.get("enabled") is False:
                running = "disabled"
                port = "-"
            else:
                running = "yes" if info.get("running") else "no"
                if name in port_health:
                    port = "up" if port_health.get(name) else "down"
                elif info.get("port"):
                    # Some system-managed edge services (notably nginx)
                    # are intentionally outside the internal health
                    # service map. Absence from that map is not a down
                    # signal; probe their configured listener instead.
                    from vnc_remote_secure.core.service_ports import _port_accepting

                    port = "up" if _port_accepting(info["port"]) else "down"
                else:
                    port = "-"
            print(f"{name:<12} {pid!s:<8} {running:<8} {port}")
    states = [v.get("state", "unknown") for v in results.values()
              if v.get("enabled") is not False]
    aggregate = _aggregate_state(states)
    if not args.json:
        print(f"Aggregate: {aggregate}")
    return {"healthy": 0, "degraded": 1}.get(aggregate, 2) if states else 2


def cmd_service(args):
    """Run in service mode (foreground, for systemd/Windows Services)."""
    _find_project_root()
    if args.dry_run:
        print("[DRY RUN] Would run in service mode (foreground)")
        return 0

    if not getattr(args, "run", False):
        print("Error: --run flag required for service mode", file=sys.stderr)
        return 1

    # `service --run` is an alias for `start --foreground`: delegate so
    # the watchdog loop exists in exactly one place (cmd_start).
    print("[SERVICE] Starting VNC Remote Secure in service mode...")
    args.foreground = True
    rc = cmd_start(args)
    if rc != 0:
        print(f"[SERVICE] Failed to start services (exit code {rc})", file=sys.stderr)
    return rc


def cmd_uninstall(args):
    """Remove all project changes via the canonical Python uninstaller."""
    if args.dry_run:
        print("[DRY RUN] Would uninstall (stop services, remove firewall rules, configs)")
        return 0

    from vnc_remote_secure.core.uninstall import uninstall

    keep_data = getattr(args, "keep_data", False)
    results = uninstall(keep_data=keep_data, force=True)
    ok_steps = [k for k, v in results.items() if v]
    fail_steps = [k for k, v in results.items() if not v]
    if ok_steps:
        print(f"Completed: {', '.join(ok_steps)}")
    if fail_steps:
        print(f"Failed: {', '.join(fail_steps)}", file=sys.stderr)
    _audit_cli("uninstall", "failure" if fail_steps else "success", f"keep_data={keep_data}")
    return 0 if not fail_steps else 1


def cmd_maintenance(args):
    """Toggle or report maintenance mode (drains new non-admin sessions)."""
    action = getattr(args, "maintenance_action", "status")
    if action == "on":
        return _maintenance_on(args)
    if action == "off":
        return _maintenance_off(args)
    _maintenance_status()
    return 0


def _maintenance_on(args) -> int:
    """Enable maintenance mode (optionally draining live sessions)."""
    from vnc_remote_secure.security.maintenance import set_maintenance

    if args.dry_run:
        print("[DRY RUN] Would enable maintenance mode")
        return 0
    drain_timeout = getattr(args, "drain_timeout", 0) or 0
    drain_at = time.time() + drain_timeout if drain_timeout > 0 else None
    set_maintenance(True, by="cli", reason=getattr(args, "reason", "") or "", drain_at=drain_at)
    _audit_cli("maintenance_changed", "success", "active=1 via CLI")
    print("Maintenance mode ENABLED - new non-admin sessions refused.")
    if drain_at is not None:
        print(
            f"Drain scheduled: existing share sessions denied "
            f"after {drain_timeout}s grace period."
        )
    if getattr(args, "drain", False):
        from vnc_remote_secure.security.maintenance import drain_sessions

        n = drain_sessions()
        _audit_cli("maintenance_changed", "success", f"active=1 drained={n} via CLI")
        print(f"Drained {n} active share session(s).")
    return 0


def _maintenance_off(args) -> int:
    """Disable maintenance mode."""
    from vnc_remote_secure.security.maintenance import set_maintenance

    if args.dry_run:
        print("[DRY RUN] Would disable maintenance mode")
        return 0
    set_maintenance(False, by="cli")
    _audit_cli("maintenance_changed", "success", "active=0 via CLI")
    print("Maintenance mode DISABLED.")
    return 0


def _maintenance_status() -> None:
    """Print the current maintenance-mode state."""
    from vnc_remote_secure.security.maintenance import (
        maintenance_active,
        maintenance_info,
    )

    if maintenance_active():
        info = maintenance_info() or {}
        print(f"Maintenance mode: ACTIVE ({info.get('source', '?')})")
        if info.get("since"):
            print(f"  Since:  {info['since']}")
        if info.get("by"):
            print(f"  By:     {info['by']}")
        if info.get("reason"):
            print(f"  Reason: {info['reason']}")
    else:
        print("Maintenance mode: inactive")
