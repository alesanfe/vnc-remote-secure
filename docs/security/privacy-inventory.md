# Privacy & data minimization (HARD-004)

Inventory of personal data the system processes, its retention, and
its elimination paths. Verified against the code 2026-12-07.

## Data inventory

| Data | Where | Retention | Elimination |
|---|---|---|---|
| Operator credentials (password hashes) | shared state / config | until operator deleted | operator deletion API/CLI |
| Session tokens + operator identity | shared state (sqlite) | session TTL, ephemeral | expiry + revocation |
| Audit chain (security events, actor IPs) | audit log files | rotation-bound (see below) | log rotation |
| Session recordings (.vrsrec) — **the desktop screen itself** | recordings dir | operator-managed | deletion API/CLI with audit event |
| Backups — contain config + credentials (encrypted at rest when BACKUP_PASSWORD set) | backups dir | BACKUP_KEEP_COUNT/DAYS | prune_backups + manual deletion |
| Client IPs in access/security logs | service logs + audit chain | log rotation | rotation |

## Minimization rules verified in code

1. **No external telemetry exists**. No analytics, beacons or
   phone-home anywhere in `src/` — verified by inspection; the only
   outbound calls are operator-configured ones (DNS provider updates,
   optional alert webhooks, ACME/certbot on the host).
2. **Secrets never enter logs** — the `_SecretScrubFilter` redacts
   credential values; REL-029 audit found only paths/names logged.
3. **Health-check pings** (e.g. healthchecks.io for the external DNS
   updater) are operator-configured, never default.
4. **Screen content is the most sensitive artifact**: recordings are
   opt-in per session, stored locally, deletable, and their deletion
   is audited. Access requires the recordings permission.

## Retention gaps (honest)

- Audit chain retention is rotation-based, not time-policy-based —
  a documented retention policy (days) is post-1.0 hardening.
- Logs include client IPs by design (security audit value); a
  deployment that must minimize further can raise log granularity,
  documented as a trade-off against incident response.

## Backup content disclosure

A backup contains: full configuration (including secrets when the
backup is encrypted — plaintext backups exclude nothing, so
`BACKUP_PASSWORD` is strongly recommended), shared state, and audit
history. It does NOT contain recordings. This is documented for
operators in docs/runbook/backup.md.
