# Backup, verify and restore — operational contract (REL-009)

## Consistency and quiesce

Most backup content is static configuration, but these components
mutate while services run:

| Component | Quiesce needed? | Mechanism |
|---|---|---|
| `shared_state.db` (sqlite) | yes, logically | backup takes a sqlite online-backup **snapshot** (`_snapshot_sqlite`) — consistent without stopping services |
| `.env` / config files | no | rewritten atomically by config commands; a mid-backup write can at worst mismatch the checksum, which verify detects |
| session/ephemeral state | no | lives in shared_state (snapshotted) |
| TLS certs | no | static files (renewal replaces them atomically) |
| recordings | excluded | large, re-creatable, not part of the archive |

TOCTOU note: checksums are computed before archiving; a file mutated
mid-backup can mismatch — verify catches it, so **always verify a
backup before trusting it as a restore point**.

## What is NOT in the backup

- `*.log` service output (excluded by design — noise, not state)
- session recordings (`.vrsrec`) — large, re-creatable
- live pid files / run state — meaningless across a restore
- the audit log mirror (second sink) — restore would fork the chain

## Secrets handling

- With `BACKUP_PASSWORD` set the archive is encrypted (PBKDF2-HMAC-SHA256,
  600k iterations) and chmod 600.
- Without it the plaintext archive contains `.env`, TLS private keys and
  the signing secret — hardened profiles REFUSE to write it unless
  `BACKUP_ALLOW_PLAINTEXT=true` is set explicitly. Plaintext archives
  are still chmod 600.
- The decryption key is never stored alongside the archive.

## Verify levels

1. `verify` — archive integrity: codec, tar structure, member safety,
   manifest readability.
2. `verify --deep` — content level: `.env` parseable, PEM material
   loads, JSON parses, **per-file sha256 checksums** (format v2+):
   missing members, corrupted content, unexpected extras.

## Restore safety

1. Everything extracts to a temp dir and validates BEFORE any live
   file is touched; the temp tree is always wiped afterwards (it
   holds plaintext secrets).
2. `.env` history snapshots the live env (recoverable via
   `config rollback`).
3. **Pre-restore snapshot**: every live file the restore would
   overwrite is copied to `backups/pre-restore-<timestamp>/` (0o700)
   first — recovery from a wrong or interrupted restore:
   copy the needed files back manually from that directory.
4. Restored secrets get restrictive permissions re-applied
   (Windows tar modes are meaningless).

## Drill cadence

Quarterly: create → verify --deep → restore into a scratch host or
container → confirm services start. See drills.md D2.
