# Current Capabilities Inventory — GOV-001 baseline

Generated: 2026-12-06 · `vnc-remote 0.2.0` · commit `f14bd46`+ working tree

Auto-generated from live sources (CLI help, `_ROUTES` registry, frontend
tree, `.env.example`). Regenerate with the same script before each release
baseline review. This is the *as-is* inventory — discrepancies with
ROADMAP.md are exactly what GOV-002 must reconcile.

## 1. CLI commands (`vnc-remote`) — 24 top-level

- `backup`
- `config`
- `desktop`
- `doctor`
- `help`
- `install`
- `maintenance`
- `operator`
- `power`
- `recording`
- `restart`
- `restore`
- `secrets`
- `security`
- `service`
- `session`
- `start`
- `status`
- `stop`
- `system-user`
- `uninstall`
- `upgrade`
- `verify`
- `version`

Nested subcommands exist under `session`, `operator`, `secrets`, `config`,
`security`, `backup`, `recording`, `power`, `system-user`, `verify`,
`maintenance`, `desktop`, `upgrade`, `service` — enumerate with
`vnc-remote <cmd> --help` when freezing the CLI contract (FREEZE-001).

## 2. HTTP/API routes — 89 registered in `services/api_v1._ROUTES`

- `('DELETE', 'operators/{username}')`
- `('DELETE', 'operators/{username}/passkeys/{credential_ref}')`
- `('DELETE', 'recordings/{id}')`
- `('DELETE', 'system-users/{username}')`
- `('GET', 'audit')`
- `('GET', 'audit/verify')`
- `('GET', 'auth/methods')`
- `('GET', 'backups')`
- `('GET', 'chat')`
- `('GET', 'config')`
- `('GET', 'config/diff')`
- `('GET', 'config/effective')`
- `('GET', 'config/explain/{name}')`
- `('GET', 'config/history')`
- `('GET', 'config/profiles')`
- `('GET', 'config/validate')`
- `('GET', 'desktop/screenshot')`
- `('GET', 'doctor')`
- `('GET', 'files')`
- `('GET', 'files/download')`
- `('GET', 'health')`
- `('GET', 'jobs')`
- `('GET', 'jobs/{jid}')`
- `('GET', 'lifecycle')`
- `('GET', 'maintenance')`
- `('GET', 'me')`
- `('GET', 'operators')`
- `('GET', 'operators/deleted')`
- `('GET', 'operators/{username}')`
- `('GET', 'operators/{username}/passkeys')`
- `('GET', 'portal')`
- `('GET', 'recordings')`
- `('GET', 'recordings/{id}')`
- `('GET', 'secrets')`
- `('GET', 'secrets/{name}')`
- `('GET', 'security/overview')`
- `('GET', 'security/posture')`
- `('GET', 'services')`
- `('GET', 'session-context')`
- `('GET', 'sessions')`
- `('GET', 'sessions/{token_id}')`
- `('GET', 'status')`
- `('GET', 'system-users')`
- `('GET', 'upgrade')`
- `('GET', 'version')`
- `('PATCH', 'operators/{username}')`
- `('PATCH', 'operators/{username}/passkeys/{credential_ref}')`
- `('PATCH', 'sessions/{token_id}')`
- `('POST', 'auth/login')`
- `('POST', 'auth/passkey/begin')`
- `('POST', 'auth/passkey/complete')`
- `('POST', 'backups')`
- `('POST', 'backups/restore')`
- `('POST', 'backups/verify')`
- `('POST', 'chat')`
- `('POST', 'config/migrate')`
- `('POST', 'config/rollback')`
- `('POST', 'files/delete')`
- `('POST', 'files/mkdir')`
- `('POST', 'files/rename')`
- `('POST', 'files/upload')`
- `('POST', 'gamepad/resume')`
- `('POST', 'gamepad/stop')`
- `('POST', 'lifecycle')`
- `('POST', 'logout')`
- `('POST', 'maintenance')`
- `('POST', 'operators')`
- `('POST', 'operators/{username}/passkeys/register/begin')`
- `('POST', 'operators/{username}/passkeys/register/complete')`
- `('POST', 'operators/{username}/restore')`
- `('POST', 'operators/{username}/sessions/revoke-all')`
- `('POST', 'power')`
- `('POST', 'power/wol')`
- `('POST', 'recordings')`
- `('POST', 'recordings/{id}/stop')`
- `('POST', 'secrets/check')`
- `('POST', 'secrets/recovery-codes')`
- `('POST', 'secrets/rotate-signing')`
- `('POST', 'secrets/{name}/rotate')`
- `('POST', 'session/activate')`
- `('POST', 'session/logout')`
- `('POST', 'session/preview')`
- `('POST', 'sessions')`
- `('POST', 'sessions/revoke')`
- `('POST', 'sessions/revoke-all')`
- `('POST', 'step-up')`
- `('POST', 'system-users')`
- `('POST', 'upgrade')`
- `('POST', 'upgrade/rollback')`

WebSocket surfaces (outside `_ROUTES`): `/terminal/ws` (terminal),
`/websockify` (noVNC RFB relay), audio/gamepad sockets when enabled.
Plus unversioned portal/static routes on the landing service and
health endpoints (`/health`, `/health/live`, `/health/ready`, `/metrics`).

## 3. Frontend React pages — 26

- `Activity`
- `AudioPage`
- `Audit`
- `Backups`
- `Config`
- `ConnectPage`
- `Doctor`
- `FilesPage`
- `GamepadPage`
- `GuestPage`
- `Help`
- `JobDetail`
- `Jobs`
- `LoginPage`
- `Overview`
- `PortalPage`
- `Recordings`
- `RecoveryPage`
- `RemoteConsole`
- `Security`
- `SessionDetail`
- `Sessions`
- `SharePage`
- `TerminalPage`
- `UserDetail`
- `Users`

## 4. systemd surface (host)

- Unit: `/etc/systemd/system/vnc-remote.service` (system.slice,
  User=alesanfe, ExecStart=`vnc-remote service --run`, Restart=always,
  CPUWeight=200, MemoryMin=192M) — repo template at
  `src/vnc_remote_secure/native/linux/systemd/vnc-remote.service`
- Managed child services: vnc, terminal, novnc, websockify, landing,
  health (+ optional user_ui, audio, gamepad); nginx adopted system-wide
- No systemd timers/sockets/paths installed by the project (cron
  self-heal line commented as documented fallback)

## 5. Environment variables — 148 documented in `.env.example`

`ALERTS_ENABLED`; `ALERT_EMAIL_FROM`; `ALERT_EMAIL_TO`; `ALERT_SMTP_PASS`; `ALERT_SMTP_SERVER`; `ALERT_SMTP_TLS`; `ALERT_SMTP_USER`; `ALERT_WEBHOOK_ALLOW_HTTP`; `ALERT_WEBHOOK_ALLOW_PRIVATE`; `ALERT_WEBHOOK_SECRET`; `ALERT_WEBHOOK_URL`; `ALLOWED_LAN_IPS`; `ALLOWED_ORIGINS`; `AUDIO_BACKEND_PROTOCOL`; `AUDIO_BITRATE`; `AUDIO_DEVICE`; `AUDIO_STREAM_ENABLED`; `AUDIO_STREAM_HOST`; `AUDIO_STREAM_PORT`; `AUDIT_AUTH_TOKEN`; `AUDIT_EXPORT_WEBHOOK`; `AUDIT_LOG_FILE`; `AUDIT_LOG_MAX_BYTES`; `AUDIT_MIRROR_FILE`; `AUDIT_STRICT`; `AUDIT_SYSLOG_FACILITY`; `AUDIT_SYSLOG_HOST`; `AUDIT_SYSLOG_PORT`; `AUDIT_SYSLOG_PROTO`; `AUTH_LOCKOUT_ESCALATION`; `AUTH_LOCKOUT_MAX_SECONDS`; `AUTH_LOCKOUT_SECONDS`; `AUTH_MAX_ATTEMPTS`; `AUTH_SECRET`; `AUTH_WINDOW_SECONDS`; `AUTO_RESTART`; `BACKEND_BIND_HOST`; `BACKUP_ALLOW_PLAINTEXT`; `BACKUP_PASSWORD`; `BIND_HOST`; `CSP_POLICY`; `DISABLE_SSL`; `DISCORD_ENABLED`; `DISCORD_WEBHOOK_URL`; `DUCKDNS_TOKEN`; `DUCKDNS_UPDATE_INTERVAL`; `DUCK_DOMAIN`; `EMAIL`; `EPHEMERAL_REQUIRE_RESOURCE`; `FAIL2BAN_BANTIME`; `FAIL2BAN_ENABLED`; `FAIL2BAN_FINDTIME`; `FAIL2BAN_MAX_RETRY`; `FILE_SHARE_ROOT`; `FLASK_SECRET_KEY`; `GAMEPAD_BACKEND_PROTOCOL`; `GAMEPAD_ENABLED`; `GAMEPAD_HOST`; `GAMEPAD_PORT`; `HEALTHCHECK_ENABLED`; `HEALTHCHECK_INTERVAL`; `HEALTH_AUTH_TOKEN`; `HEALTH_BACKEND_PROTOCOL`; `HEALTH_WEB_ENABLED`; `HEALTH_WEB_HOST`; `HEALTH_WEB_PORT`; `HSTS_HEADER`; `KEEP_TEMP_USER`; `LANDING_BACKEND_PROTOCOL`; `LANDING_HOST`; `LANDING_PASSWORD`; `LANDING_PORT`; `LOG_DIR`; `LOG_LEVEL`; `MAINTENANCE_MODE`; `METRICS_AUTH_TOKEN`; `MFA_REQUIRED`; `NGINX_ENABLED`; `NGINX_HTTPS_PORT`; `NGINX_HTTP_PORT`; `NOVNC_BACKEND_PROTOCOL`; `NOVNC_DIR`; `NOVNC_HOST`; `NOVNC_PORT`; `NOVNC_WS_PORT`; `OP_SESSION_IP_BIND`; `PUBLIC_BIND_HOST`; `PYTHON`; `RECOVERY_CODES_HASHES`; `RESTORE_KEEP_SESSIONS`; `RFB_MAX_CLIPBOARD`; `SECURITY_PROFILE`; `SERVE_NOVNC_HOST`; `SESSION_COOKIE_NAME`; `SESSION_COOKIE_SECURE`; `SESSION_IDLE_TIMEOUT`; `SESSION_MAX_LIFETIME`; `SESSION_SAMESITE`; `SHARED_STATE_BACKEND`; `SHARED_STATE_DB_PATH`; `SHARED_STATE_STRICT`; `SSL_CERT`; `SSL_CIPHERS`; `SSL_KEY`; `TEMP_USER`; `TEMP_USER_PASS`; `TERMINAL_BASIC_AUTH`; `TERMINAL_COMMAND_ALLOWLIST`; `TERMINAL_IDLE_TIMEOUT`; `TERMINAL_MSG_RATE`; `TERMINAL_WINDOWS_SANDBOX`; `TERMINAL_WINDOWS_SANDBOX_DIRS`; `TLS_ENABLED`; `TOTP_SECRET`; `TRUSTED_PROXY`; `TRUSTED_PROXY_IPS`; `TTYD_BACKEND_PROTOCOL`; `TTYD_HOST`; `TTYD_PASSWD`; `TTYD_PORT`; `TTYD_USERNAME`; `ULTRAVNC_PATH`; `ULTRAVNC_URL`; `USER_UI_ENABLED`; `USER_UI_HOST`; `USER_UI_PASSWORD`; `USER_UI_PORT`; `USER_UI_USERNAME`; `VERBOSE`; `VNC_DEPTH`; `VNC_DISPLAY`; `VNC_GEOMETRY`; `VNC_HTTP_PORT`; `VNC_PASSWORD`; `VNC_PORT`; `VNC_REMOTE_PROFILE`; `VNC_WINDOWS_SANDBOX`; `VRS_RUN_DIR`; `WEBAUTHN_ENABLED`; `WEBAUTHN_ORIGIN`; `WEBAUTHN_RP_ID`; `WEBAUTHN_RP_NAME`; `WEBAUTHN_USER_VERIFICATION`; `WEBTERM_SHELL`; `WEBTERM_USER`; `WEB_MAX_CONTENT_LENGTH`; `WS_MAX_CONNECTIONS`; `WS_MAX_CONNECTIONS_PER_IP`

## 6. Persistent formats & runtime state

| Format | Location | Versioned? |
|---|---|---|
| backups (encrypted archive + manifest) | `run/backups/` or configured | manifest has version field — verify |
| shared state (sqlite) | `run/shared_state.db` | schema unversioned — FREEZE-002 gap |
| audit chain (append-only, hash-chained) | `run/audit*.log` | chain verifiable via `verify audit` |
| `.vrsrec` recordings | recordings dir | spec in `docs/RECORDING_FORMAT.md` |
| PID files + `.meta` sidecars | `run/pids/` | runtime-only, not a compat contract |
| `.env` / generated credentials | repo root / `generated_credentials.env` | user config, migration policy needed |
| operator/session/step-up state | shared_state | same as above |
| config history snapshots | per `config history` feature | verify retention |

## 7. Install/upgrade/uninstall surface

- `vnc-remote install|uninstall|upgrade [--check|--rollback]`
- `vnc-remote backup|restore|verify` (+ deferred job runner
  `core/deferred_lifecycle.py`)
- Packaging: `packaging/windows/`, `packaging/docker/` (CI only);
  **no .deb / tarball yet** — v0.5 milestone

## 8. Authentication surfaces

- Local operator accounts (RBAC), MFA/TOTP, step-up single-use grants
- `vnc_session` signed service cookie (sliding idle + absolute cap)
- `vnc_op` operator cookie; ephemeral share-link sessions
  (`vnc_ephemeral`, fragment-only URLs)
- forward-auth/Authelia pattern in production (external IdP);
  embedded OIDC deferred post-1.0 (TD-07)

## 9. Platforms actually tested

- Production: Raspberry Pi OS aarch64 (this host, canary)
- CI matrix: Ubuntu 22.04/24.04, Windows (Python 3.11–3.13), Debian 12 container
- Windows server-side: local/LAN scope per README — validation level TBD in matrix

## 10. Operational documentation inventory — 93 markdown files

- `docs/ARCHITECTURE.md`
- `docs/DATA_MODEL.md`
- `docs/DEPENDENCIES.md`
- `docs/DEPRECATION.md`
- `docs/FEATURE_FLAGS.md`
- `docs/GOVERNANCE.md`
- `docs/MATURITY.md`
- `docs/OPERATIONS.md`
- `docs/PRIVACY.md`
- `docs/QUALITY.md`
- `docs/README.md`
- `docs/RECORDING_FORMAT.md`
- `docs/REQUIREMENTS.md`
- `docs/TECH_DEBT.md`
- `docs/THREAT_MODEL.md`
- `docs/api/parity-matrix.md`
- `docs/architecture/adapter-contracts.md`
- `docs/architecture/catalog.md`
- `docs/architecture/compatibility-matrix.md`
- `docs/architecture/components.md`
- `docs/architecture/configuration.md`
- `docs/architecture/failure-modes.md`
- `docs/architecture/overview.md`
- `docs/architecture/security-model.md`
- `docs/architecture/threat-model.md`
- `docs/architecture/trust-boundaries.md`
- `docs/architecture/windows-session-model.md`
- `docs/decisions/ADR-001-use-nginx-as-reverse-proxy.md`
- `docs/decisions/ADR-002-bind-internal-services-to-localhost.md`
- `docs/decisions/ADR-003-use-systemd-for-service-management.md`
- `docs/decisions/ADR-004-separate-secrets-from-configuration.md`
- `docs/decisions/ADR-005-modular-bash-architecture.md`
- `docs/decisions/ADR-006-python-for-web-components.md`
- `docs/decisions/ADR-007-cross-platform-windows-support.md`
- `docs/decisions/ADR-008-duckdns-for-dynamic-dns.md`
- `docs/decisions/ADR-009-bash-python-coexistence.md`
- `docs/decisions/ADR-010-unified-token-signing.md`
- `docs/decisions/ADR-011-shared-state-abstraction.md`
- `docs/decisions/ADR-012-delegated-sso-and-operator-session-ip-binding.md`
- `docs/decisions/ADR-013-single-use-step-up-grants.md`
- `docs/decisions/ADR-014-dedicated-restricted-users.md`
- `docs/decisions/ADR-015-novnc-autologin-webutil-injection.md`
- `docs/decisions/README.md`
- `docs/developer/adding-platform-support.md`
- `docs/developer/code-review-checklist.md`
- `docs/developer/development-setup.md`
- `docs/developer/release-checklist.md`
- `docs/developer/releasing.md`
- `docs/developer/testing.md`
- `docs/developer/ui-ux.md`
- `docs/installation/docker.md`
- `docs/installation/linux.md`
- `docs/installation/uninstall.md`
- `docs/installation/upgrade.md`
- `docs/installation/windows.md`
- `docs/migration/README.md`
- `docs/operations/README.md`
- `docs/policies/README.md`
- `docs/reports/benchmark-2026-12-04.md`
- `docs/reports/consistency-audit-2026-09-11-fifth-pass.md`
- `docs/reports/consistency-audit-2026-09-11-fourth-pass.md`
- `docs/reports/consistency-audit-2026-09-11-second-pass.md`
- `docs/reports/consistency-audit-2026-09-11-third-pass.md`
- `docs/reports/consistency-audit-2026-09-11.md`
- `docs/reports/drill-2026-11-27.md`
- `docs/reports/posture-assessment-2026-11-27.md`
- `docs/reports/security-review-2026-12-04.md`
- `docs/runbook/drills.md`
- `docs/runbook/incident-response.md`
- `docs/runbook/monitoring.md`
- `docs/runbook/postmortem-template.md`
- `docs/runbook/recovery.md`
- `docs/runbook/slo.md`
- `docs/security/asvs-l2-checklist.md`
- `docs/security/audit-events.md`
- `docs/security/external-audit-scope.md`
- `docs/security/external-review-scope.md`
- `docs/security/mutation-baseline.md`
- `docs/security/ossf-baseline.md`
- `docs/security/pre-audit-verification.md`
- `docs/security/risk-register.md`
- `docs/user-guide/audio.md`
- `docs/user-guide/desktop.md`
- `docs/user-guide/gamepad.md`
- `docs/user-guide/getting-started.md`
- `docs/user-guide/health.md`
- `docs/user-guide/privacy-retention.md`
- `docs/user-guide/production-hardening.md`
- `docs/user-guide/reverse-proxy.md`
- `docs/user-guide/session-semantics.md`
- `docs/user-guide/sessions.md`
- `docs/user-guide/terminal.md`
- `docs/user-guide/troubleshooting.md`

## Known gaps vs 1.0 program (auto-evident from inventory)

- No `.deb`/tarball/Ansible — packaging milestone v0.5
- shared_state schema versioning unverified — FREEZE-002
- CLI subcommand tree not yet frozen/enumerated — FREEZE-001
- Roadmap drift: React admin console exists but ROADMAP v0.4 marks
  'Admin dashboard' as planned
