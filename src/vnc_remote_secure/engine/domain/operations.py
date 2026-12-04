"""Canonical operation catalog — the single declaration of every
manageable action the product exposes.

The rule: CLI and UI offer equivalent capability because both invoke
the same use case — not because they re-implement it. This catalog is
what makes that rule *checkable*:

* every `supports_api` operation MUST have a ``_ROUTES`` entry whose
  ``perm``/``step_up``/``audit`` fields match the spec here;
* every `supports_cli` operation MUST have a ``vnc-remote`` command;
* every ``risk in (high, critical)`` operation MUST declare
  ``confirmation_type != 'none'`` and a bound step-up policy;
* every ``execution_mode in (job, deferred)`` operation MUST emit a
  job-ledger record.

Transports (``services/api_v1.py``, ``cli/commands/*``) and the React
wizards consult this metadata — they never hardcode their own policy.

Only ``engine/domain``-level data lives here; no imports outside
stdlib so the catalog is importable from every layer.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class OperationSpec:
    """Declared behavior of one manageable operation.

    Fields
    ------
    operation_id
        Stable machine name (``backup.restore``) — the audit detail,
        step-up grant binding and job ``kind`` key off it.
    title
        Short operator-facing label.
    risk
        ``low`` | ``moderate`` | ``high`` | ``critical``.
    required_capability
        Operator capability gate ('' = any authenticated identity,
        'operator' = operator account, 'admin_*'/'admin:*').
    authentication_policy
        ``''`` session only | ``stepup`` recent-auth window |
        ``stepup-bound`` single-use grant tied to
        operation(+resource)+session.
    supports_cli / supports_api / supports_ui
        Transports allowed to expose the operation. ``False`` means
        "by design", not "missing".
    execution_mode
        ``sync`` — result in the response | ``job`` — queued on the
        persistent job ledger, claimed by an executor |
        ``deferred`` — detached child process (lifecycle actions
        that kill the portal serving the request).
    confirmation_type
        ``none`` | ``simple`` | ``typed`` — what the UI must collect
        before submitting (CLI uses ``--yes``/interactive prompts).
    job_type
        Job-ledger kind; '' = no job record.
    audit_event
        Audit event name the use case emits on completion.
    reversible
        ``yes`` | ``partially`` | ``no``.
    cli_command
        The canonical ``vnc-remote`` invocation (informational +
        parity-matrix generation).
    api_route
        ``METHOD /api/v1/<path>`` when ``supports_api``.
    """

    operation_id: str
    title: str
    risk: str
    required_capability: str
    authentication_policy: str = ""
    supports_cli: bool = True
    supports_api: bool = True
    supports_ui: bool = True
    execution_mode: str = "sync"
    confirmation_type: str = "none"
    job_type: str = ""
    audit_event: str = ""
    reversible: str = "no"
    cli_command: str = ""
    api_route: str = ""


def _op(operation_id, title, risk, capability, **kw) -> OperationSpec:
    return OperationSpec(
        operation_id=operation_id, title=title, risk=risk, required_capability=capability, **kw
    )


# The registry — order matches the CLI command tree.
OPERATIONS: dict[str, OperationSpec] = {
    o.operation_id: o
    for o in [
        # --- Version / status ------------------------------------------
        _op(
            "system.version",
            "Ver versión",
            "low",
            "session",
            execution_mode="sync",
            cli_command="version",
            api_route="GET /version",
            reversible="yes",
        ),
        _op(
            "system.status",
            "Estado de servicios",
            "low",
            "operator",
            cli_command="status",
            api_route="GET /lifecycle",
            reversible="yes",
        ),
        _op(
            "system.doctor",
            "Diagnóstico",
            "low",
            "operator",
            cli_command="doctor",
            api_route="GET /doctor",
            reversible="yes",
        ),
        # --- Lifecycle ---------------------------------------------------
        _op(
            "lifecycle.action",
            "Arrancar/parar/reiniciar servicios",
            "critical",
            "admin:*",
            authentication_policy="stepup-bound",
            execution_mode="deferred",
            confirmation_type="typed",
            job_type="lifecycle",
            audit_event="lifecycle_action",
            cli_command="start|stop|restart",
            api_route="POST /lifecycle",
            reversible="partially",
        ),
        # --- Backups ------------------------------------------------------
        _op(
            "backup.list",
            "Listar backups",
            "low",
            "operator",
            cli_command="backup --list",
            api_route="GET /backups",
            reversible="yes",
        ),
        _op(
            "backup.create",
            "Crear backup",
            "moderate",
            "admin:*",
            authentication_policy="stepup-bound",
            job_type="backup",
            audit_event="backup_create",
            confirmation_type="simple",
            cli_command="backup",
            api_route="POST /backups",
            reversible="yes",
        ),
        _op(
            "backup.verify",
            "Verificar backup",
            "low",
            "admin:*",
            audit_event="backup_verify",
            cli_command="verify backup",
            api_route="POST /backups/verify",
            reversible="yes",
        ),
        _op(
            "backup.restore",
            "Restaurar backup",
            "critical",
            "admin:*",
            authentication_policy="stepup-bound",
            execution_mode="job",
            confirmation_type="typed",
            job_type="restore",
            audit_event="backup_restore",
            cli_command="restore",
            api_route="POST /backups/restore",
            reversible="partially",
        ),
        # --- Secrets ------------------------------------------------------
        _op(
            "secrets.status",
            "Estado de secretos",
            "low",
            "admin:*",
            cli_command="secrets status",
            api_route="GET /secrets",
            reversible="yes",
        ),
        _op(
            "secrets.redact",
            "Ver secreto redactado",
            "low",
            "admin:*",
            cli_command="secrets redact",
            api_route="GET /secrets/{name}",
            reversible="yes",
        ),
        _op(
            "secrets.rotate",
            "Rotar credencial",
            "critical",
            "admin:*",
            authentication_policy="stepup-bound",
            confirmation_type="typed",
            job_type="secret_rotate",
            audit_event="secret_rotate",
            cli_command="secrets rotate",
            api_route="POST /secrets/{name}/rotate",
            reversible="no",
        ),
        _op(
            "secrets.rotate_signing",
            "Rotar clave de firma",
            "critical",
            "admin:*",
            authentication_policy="stepup-bound",
            confirmation_type="simple",
            audit_event="signing_key_rotate",
            cli_command="secrets rotate-signing",
            api_route="POST /secrets/rotate-signing",
            reversible="yes",
        ),
        _op(
            "secrets.check",
            "Comprobar TLS/permisos",
            "low",
            "admin:*",
            audit_event="secrets_check",
            cli_command="secrets check",
            api_route="POST /secrets/check",
            reversible="yes",
        ),
        _op(
            "secrets.recovery_codes",
            "Códigos de recuperación MFA",
            "critical",
            "admin:*",
            authentication_policy="stepup-bound",
            confirmation_type="simple",
            audit_event="recovery_codes_generate",
            cli_command="secrets recovery-codes",
            api_route="POST /secrets/recovery-codes",
            reversible="yes",
        ),
        # --- Config --------------------------------------------------------
        _op(
            "config.effective",
            "Config efectiva",
            "low",
            "admin_config",
            cli_command="config show-effective",
            api_route="GET /config",
            reversible="yes",
        ),
        _op(
            "config.explain",
            "Explicar variable",
            "low",
            "admin_config",
            cli_command="config explain",
            api_route="GET /config/explain/{name}",
            reversible="yes",
        ),
        _op(
            "config.validate",
            "Validar configuración",
            "low",
            "admin_config",
            cli_command="config validate",
            api_route="GET /config/validate",
            reversible="yes",
        ),
        _op(
            "config.diff",
            "Diff de perfiles",
            "low",
            "admin_config",
            cli_command="config diff",
            api_route="GET /config/diff",
            reversible="yes",
        ),
        _op(
            "config.profiles",
            "Listar perfiles de seguridad",
            "low",
            "admin_config",
            cli_command="config profiles",
            api_route="GET /config/profiles",
            reversible="yes",
        ),
        _op(
            "config.migrate",
            "Migrar .env",
            "high",
            "admin_config",
            authentication_policy="stepup-bound",
            confirmation_type="simple",
            audit_event="config_migrate",
            cli_command="config migrate",
            api_route="POST /config/migrate",
            reversible="yes",
        ),
        _op(
            "config.history",
            "Historial de config",
            "low",
            "admin_config",
            cli_command="config history",
            api_route="GET /config/history",
            reversible="yes",
        ),
        _op(
            "config.rollback",
            "Restaurar snapshot de config",
            "high",
            "admin_config",
            authentication_policy="stepup-bound",
            confirmation_type="simple",
            audit_event="config_rollback",
            cli_command="config rollback",
            api_route="POST /config/rollback",
            reversible="yes",
        ),
        # --- Sessions / share links ---------------------------------------
        _op(
            "session.create",
            "Crear acceso temporal",
            "high",
            "admin_sessions",
            confirmation_type="simple",
            audit_event="ephemeral_session_create",
            cli_command="session create",
            api_route="POST /sessions",
        ),
        _op(
            "session.revoke",
            "Revocar sesión",
            "moderate",
            "admin_sessions",
            confirmation_type="simple",
            audit_event="portal_session_revoke",
            cli_command="session revoke",
            api_route="POST /sessions/revoke",
        ),
        _op(
            "session.revoke_all",
            "Revocar todas",
            "high",
            "admin_sessions",
            authentication_policy="stepup",
            confirmation_type="typed",
            audit_event="portal_session_revoke_all",
            cli_command="session revoke --all",
            api_route="POST /sessions/revoke-all",
        ),
        # Inventory metadata only — the label never influences
        # authorization, so the edit stays a plain moderate op.
        _op(
            "session.update",
            "Editar etiqueta de sesión",
            "low",
            "admin_sessions",
            audit_event="session_label",
            cli_command="session label",
            api_route="PATCH /sessions/{token_id}",
            reversible="yes",
        ),
        # Guest self-service — ends the caller's own ephemeral session.
        # No CLI counterpart and no step-up: the guest already holds the
        # session credential being revoked.
        _op(
            "session.logout",
            "Cerrar sesión de invitado",
            "low",
            "session",
            supports_cli=False,
            audit_event="guest_session_end",
            api_route="POST /session/logout",
        ),
        # --- Operators ------------------------------------------------------
        _op(
            "operator.create",
            "Crear operador",
            "high",
            "admin_users",
            authentication_policy="stepup",
            confirmation_type="simple",
            audit_event="operator_created",
            cli_command="operator add",
            api_route="POST /operators",
        ),
        _op(
            "operator.update",
            "Editar operador",
            "moderate",
            "admin_users",
            confirmation_type="simple",
            audit_event="operator_updated",
            cli_command="operator passwd|role|disable|enable",
            api_route="PATCH /operators/{username}",
        ),
        _op(
            "operator.delete",
            "Eliminar operador",
            "high",
            "admin_users",
            authentication_policy="stepup",
            confirmation_type="typed",
            audit_event="operator_deleted",
            reversible="partially",
            cli_command="operator remove",
            api_route="DELETE /operators/{username}",
        ),
        _op(
            "operator.restore",
            "Restaurar operador",
            "high",
            "admin_users",
            authentication_policy="stepup",
            confirmation_type="simple",
            audit_event="operator_restored",
            reversible="yes",
            cli_command="operator restore",
            api_route="POST /operators/{username}/restore",
        ),
        _op(
            "operator.sessions_revoke_all",
            "Revocar sesiones de operador",
            "moderate",
            "admin_users",
            authentication_policy="stepup",
            confirmation_type="simple",
            audit_event="operator_sessions_revoked",
            cli_command="operator revoke-sessions",
            api_route="POST /operators/{username}/sessions/revoke-all",
        ),
        # --- System users (OS-level, step-up gated) -------------------------
        _op(
            "system_user.create",
            "Crear usuario de sistema",
            "high",
            "admin_users",
            authentication_policy="stepup",
            confirmation_type="simple",
            audit_event="user_create",
            cli_command="system-user create",
            api_route="POST /system-users",
        ),
        _op(
            "system_user.delete",
            "Eliminar usuario de sistema",
            "high",
            "admin_users",
            authentication_policy="stepup",
            confirmation_type="typed",
            audit_event="user_delete",
            cli_command="system-user delete",
            api_route="DELETE /system-users/{username}",
        ),
        # --- Passkeys -------------------------------------------------------
        _op(
            "passkey.register_begin",
            "Iniciar registro passkey",
            "high",
            "operator",
            authentication_policy="stepup",
            confirmation_type="simple",
            supports_cli=False,
            audit_event="passkey_register_begin",
            api_route="POST /operators/{username}/passkeys/register/begin",
            reversible="yes",
        ),
        _op(
            "passkey.register_complete",
            "Completar registro passkey",
            "high",
            "operator",
            authentication_policy="stepup",
            confirmation_type="simple",
            supports_cli=False,
            audit_event="passkey_registered",
            api_route="POST /operators/{username}/passkeys/register/complete",
            reversible="yes",
        ),
        _op(
            "passkey.rename",
            "Renombrar passkey",
            "low",
            "operator",
            supports_cli=False,
            audit_event="passkey_renamed",
            api_route="PATCH /operators/{username}/passkeys/{credential_ref}",
            reversible="yes",
        ),
        _op(
            "passkey.revoke",
            "Revocar passkey",
            "high",
            "operator",
            authentication_policy="stepup",
            confirmation_type="simple",
            supports_cli=False,
            audit_event="passkey_revoked",
            api_route="DELETE /operators/{username}/passkeys/{credential_ref}",
            reversible="yes",
        ),
        # --- Maintenance ----------------------------------------------------
        _op(
            "maintenance.toggle",
            "Modo mantenimiento",
            "high",
            "admin:*",
            authentication_policy="stepup",
            confirmation_type="simple",
            audit_event="maintenance_changed",
            cli_command="maintenance on|off|status",
            api_route="POST /maintenance",
            reversible="yes",
        ),
        # --- Upgrade ----------------------------------------------------------
        _op(
            "upgrade.check",
            "Comprobar actualización",
            "low",
            "operator",
            cli_command="upgrade --check",
            api_route="GET /upgrade",
            reversible="yes",
        ),
        _op(
            "upgrade.run",
            "Actualizar paquete",
            "critical",
            "admin:*",
            authentication_policy="stepup-bound",
            execution_mode="job",
            confirmation_type="typed",
            job_type="upgrade",
            audit_event="upgrade_run",
            cli_command="upgrade",
            api_route="POST /upgrade",
            reversible="partially",
        ),
        _op(
            "upgrade.rollback",
            "Rollback de upgrade",
            "critical",
            "admin:*",
            authentication_policy="stepup-bound",
            execution_mode="job",
            confirmation_type="typed",
            job_type="upgrade_rollback",
            audit_event="upgrade_rollback",
            cli_command="upgrade --rollback",
            api_route="POST /upgrade/rollback",
            reversible="yes",
        ),
        # --- Host power — MeshCentral/RustDesk parity -------------------------
        # Halting the whole host kills the portal too — same destructive
        # class as lifecycle.action, hence a bound step-up grant; the
        # action itself runs on a grace-delay thread so the response is
        # delivered first (not the deferred job runner).
        _op(
            "power.action",
            "Apagar/reiniciar/suspender el equipo",
            "critical",
            "admin:*",
            authentication_policy="stepup-bound",
            confirmation_type="typed",
            audit_event="power_action",
            cli_command="power action",
            api_route="POST /power",
            reversible="no",
        ),
        # WoL can only wake — a spoofed packet is harmless — so it stays
        # admin:* without step-up; the broadcast target is restricted
        # server-side.
        _op(
            "power.wol",
            "Despertar equipo (Wake-on-LAN)",
            "low",
            "admin:*",
            audit_event="power_wol",
            cli_command="power wol",
            api_route="POST /power/wol",
            reversible="no",
        ),
        # --- Desktop capture — MeshCentral screenshot/recording parity ------
        # The RFB capture client opens its own shared session against the
        # loopback VNC server, so a capture never disturbs connected
        # viewers. Recordings are forensic material (full screen content)
        # — deletion is a bound step-up grant.
        _op(
            "desktop.screenshot",
            "Captura de pantalla del equipo",
            "moderate",
            "admin:*",
            cli_command="desktop screenshot",
            api_route="GET /desktop/screenshot",
            audit_event="desktop_screenshot",
            reversible="no",
        ),
        _op(
            "recording.list",
            "Listar grabaciones",
            "low",
            "admin:*",
            cli_command="recording list",
            api_route="GET /recordings",
            reversible="yes",
        ),
        _op(
            "recording.get",
            "Descargar grabación",
            "moderate",
            "admin:*",
            cli_command="recording download",
            api_route="GET /recordings/{id}",
            audit_event="recording_download",
            reversible="yes",
        ),
        _op(
            "recording.start",
            "Grabar escritorio",
            "high",
            "admin:*",
            cli_command="recording start",
            api_route="POST /recordings",
            audit_event="recording_start",
            reversible="no",
        ),
        _op(
            "recording.stop",
            "Detener grabación",
            "moderate",
            "admin:*",
            cli_command="recording stop",
            api_route="POST /recordings/{id}/stop",
            audit_event="recording_stop",
            reversible="yes",
        ),
        _op(
            "recording.delete",
            "Borrar grabación",
            "high",
            "admin:*",
            authentication_policy="stepup-bound",
            confirmation_type="simple",
            cli_command="recording delete",
            api_route="DELETE /recordings/{id}",
            audit_event="recording_delete",
            reversible="no",
        ),
        # --- Gamepad service control — API/UI only ---------------------
        # Pause/resume the forwarding service from the console; the
        # guest socket itself keeps its own session-scoped auth.
        _op(
            "gamepad.stop",
            "Pausar reenvío de gamepad",
            "moderate",
            "admin_sessions",
            supports_cli=False,
            api_route="POST /gamepad/stop",
            audit_event="portal_gamepad_stop",
            reversible="yes",
        ),
        _op(
            "gamepad.resume",
            "Reanudar reenvío de gamepad",
            "moderate",
            "admin_sessions",
            supports_cli=False,
            api_route="POST /gamepad/resume",
            audit_event="portal_gamepad_resume",
            reversible="yes",
        ),
        # --- Host bootstrap — CLI-only BY DESIGN ----------------------------
        _op(
            "host.install",
            "Instalar y configurar",
            "critical",
            "",
            supports_api=False,
            supports_ui=False,
            cli_command="install",
            reversible="partially",
            confirmation_type="typed",
        ),
        _op(
            "host.uninstall",
            "Desinstalar",
            "critical",
            "",
            supports_api=False,
            supports_ui=False,
            cli_command="uninstall",
            reversible="partially",
            confirmation_type="typed",
        ),
        _op(
            "host.service",
            "Modo servicio (systemd/SCM)",
            "moderate",
            "",
            supports_api=False,
            supports_ui=False,
            cli_command="service --run",
            reversible="yes",
        ),
        # --- UI-internal (no CLI counterpart — browser ceremonies) --------
        _op(
            "ui.step_up",
            "Step-up grant",
            "low",
            "operator",
            supports_cli=False,
            audit_event="step_up_granted",
            api_route="POST /step-up",
            reversible="yes",
        ),
        # Operator shell — WS upgrade, not a JSON route. Catalogued as
        # stepup-bound so the grant minted by /step-up is bound to THIS
        # operation and consumed once at WS open (AAL2: a cookie-renewed
        # session alone can never open a shell).
        _op(
            "open_terminal",
            "Abrir terminal web",
            "high",
            "operator",
            authentication_policy="stepup-bound",
            supports_cli=False,
            supports_api=False,
            audit_event="terminal_open",
        ),
    ]
}


def get_operation(operation_id: str) -> OperationSpec | None:
    return OPERATIONS.get(operation_id)


def api_operations() -> dict[str, OperationSpec]:
    return {k: v for k, v in OPERATIONS.items() if v.supports_api}


def cli_operations() -> dict[str, OperationSpec]:
    return {k: v for k, v in OPERATIONS.items() if v.supports_cli}


def step_up_bound_operations() -> dict[str, OperationSpec]:
    return {k: v for k, v in OPERATIONS.items() if v.authentication_policy == "stepup-bound"}


def parity_matrix() -> list[dict]:
    """Every operation × its declared transports — feeds the generated
    parity document and the contract test."""
    return [
        {
            "operation": o.operation_id,
            "title": o.title,
            "risk": o.risk,
            "cli": o.cli_command or "-",
            "api": o.api_route or "-",
            "ui": o.supports_ui,
            "perm": o.required_capability,
            "step_up": o.authentication_policy or "session",
            "execution": o.execution_mode,
            "audit": o.audit_event or "-",
            "reversible": o.reversible,
        }
        for o in OPERATIONS.values()
    ]
