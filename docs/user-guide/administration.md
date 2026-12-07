# Administration guide (DOC-003)

Day-to-day operations for an installed system. Every procedure here
is CLI-first; each UI console action maps to the same use case
(parity matrix: docs/api/parity-matrix.md).

## Operators, roles and permissions

```bash
vnc-remote operator list                          # inventory + state
vnc-remote operator add <name> --role <role>   # least privilege
vnc-remote operator disable <name>                # reversible — prefer over delete
```
Roles and the permission each grants are defined in the operation
catalog (`engine/domain/operations.py`); the matrix shows which
operations need step-up elevation. Rules: disable rather than delete
(history survives); step-up elevation lasts 120s and is bound to one
operation+resource, never a general unlock.

## Sessions

```bash
vnc-remote session list            # active sessions incl. ephemeral share links
vnc-remote session revoke <id>     # live WebSocket revocation included
```
Share links are single-use, time-boxed and view-only by default —
session semantics: docs/user-guide/session-semantics.md.

## Recordings

Recordings hold the desktop screen — the most sensitive artifact in
the system (privacy inventory: docs/security/privacy-inventory.md).
Query/delete with audit trail; deletion is itself audited.

## Backups

```bash
vnc-remote backup                     # create (atomic publish, encrypted when BACKUP_PASSWORD set)
vnc-remote backup verify <file>       # integrity BEFORE trusting it
vnc-remote verify backup --deep <file>  # per-member checksums
```
Content contract: docs/runbook/backup.md. Retention is automatic
(`BACKUP_KEEP_COUNT`/`BACKUP_KEEP_DAYS`) with the invariant that the
last remaining backup is never pruned. Storage sizing: a backup
holds config + secrets, not recordings.

## Restore

Order of operations — never deviate:
1. `vnc-remote verify backup <file>` (or verify-deep)
2. restore preview to inspect the overwrite set
3. `vnc-remote restore <file>` — step-up required from the UI

A failed restore never leaves a half-written config: overwritten files
are snapshotted first (tested in test_backup_integrity).

## Update and rollback

```bash
vnc-remote upgrade            # backup-first, verify, atomic-ish apply
vnc-remote upgrade --rollback # exact return to previous version (drill-verified)
vnc-remote doctor             # detects interrupted upgrades + recovery hint
```

## Certificates and DNS

Certificate lifecycle: docs/runbook/certificates.md. DNS providers
(duckdns/cloudflare/manual/selfsigned): docs/installation/dns-providers.md
— the updater runs as an optional plugin service when credentials
exist; `dns_updater_enabled=false` opts out.

## Logs and metrics

```bash
journalctl -u vnc-remote --since today    # supervisor lifecycle
tail /var/log/vnc-remote-secure/audit.jsonl   # security audit chain
curl -s localhost:8080/metrics              # prometheus export
```
Logs never contain secret values (scrub filter, REL-029). Audit chain
integrity is verified on startup — tampering is loud.

## Retention

- Backups: automatic per above.
- Recordings: operator-managed, deletion audited.
- Logs: rotation-bound; audit chain rotates with anchor entries.
- Sessions: TTL-expired automatically.

## Emergency access

When the UI is unreachable or credentials are lost, host shell access
is the designed recovery path (docs/runbook/recovery.md):
`vnc-remote operator passwd <name>` requires no existing
session. This is intentional: possession of host root IS the root of
trust — protect host access accordingly.
