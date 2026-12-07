# v0.3.0 release notes (DRAFT — REL-030)

> Status: draft. Final notes are produced at release time per
> `docs/runbook/release.md`. This draft consolidates what the release
> will contain so the gate review does not depend on memory.

## Highlights

Reliability consolidation release. No new user-facing features; the
entire release hardens what exists: service lifecycle, backup/restore
integrity, upgrade/rollback safety and diagnostics.

### Reliability & lifecycle

- **systemd watchdog integration**: native sd_notify pings, health
  semantics documented (`docs/runbook/health-semantics.md`),
  WatchdogSec/StartLimit in the unit template. Operators MUST read
  the ordering constraint before enabling on old installs.
- **Watchdog dependency matrix + backoff**: websockify/novnc no longer
  restart uselessly while VNC is down; exponential backoff prevents
  restart loops, with alerting at the cap.
- **Selective deployment**: `vnc-remote deploy` restarts only the
  services affected by the files changed — a terminal deploy no
  longer bounces your desktop session.
- **Canonical service states** everywhere (CLI/API/JSON), startup
  grace window eliminating boot-time false negatives, dependency
  impact chains in `status --json`.

### Backup, restore, upgrade

- **P0 fix — backup format contract**: explicit-output backups were
  silently unrestorable when encryption did not match the filename
  extension. Found by the upgrade drill harness; fixed and
  regression-tested.
- **Per-file checksums** in backup manifests (format v2) with deep
  verification of missing/corrupted/unexpected members.
- **Pre-restore snapshots**: exactly the files a restore would
  overwrite are preserved first — surgical recovery from a wrong
  or interrupted restore.
- **Retention policy**: BACKUP_KEEP_COUNT/BACKUP_KEEP_DAYS with the
  hard invariant that the newest valid backup is never pruned.
- **Interrupted-upgrade detection**: a started-but-unfinished upgrade
  is surfaced by doctor with the exact recovery command.

### Diagnostics

- doctor: remediation hints on every failure, disk/inode headroom,
  DNS resolution, systemd unit state, frontend bundle, API registry,
  interrupted upgrades. Two crash-on-broken-config bugs fixed.
- status: operational block (backup freshness, certificates,
  migrations), dependency-impact chains.

## Breaking changes

See `docs/migration/0.2-to-0.3.md` — three breaking changes (legacy
query-token share links removed, vnc_session cookie rename, legacy
inline-script pages removed), each with mitigation.

## Upgrade instructions

`vnc-remote backup` → `backup verify` → `vnc-remote upgrade` →
`doctor` → `status --json`. Rollback: `vnc-remote upgrade --rollback`.
Full detail in `docs/migration/0.2-to-0.3.md`.

## Known limitations

- The e2e ephemeral-RFB flake is fixed in the test harness; under
  extreme artificial CPU starvation (6 burners / 4 cores) the test
  environment — not the product — remains timing-sensitive.
- TLS certificate state shows not-configured when TLS terminates at
  the edge (nginx/Authelia) — honest, not a defect.
- Host-reboot drill (REL-009) requires a maintenance window and is
  scheduled, not yet executed.

## Evidence

- Suite: 168/168 suites green (multiple consecutive runs).
- Upgrade drill: `scripts/maintenance/upgrade_drill.sh --full`
  12/12 PASS — baseline 0.2.0 venv, upgrade, version check, rollback
  returns exactly to 0.2.0.
- Drill evidence register: `docs/project/drill-evidence/README.md`.
