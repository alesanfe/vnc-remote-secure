# Recovery & Resilience Drills

"Tener backup" ≠ "saber recuperarse". This page defines the drill
battery and the log each exercise must produce. Recommended cadence:
**one drill per release**; a full restore from scratch at least
**once a year**.

## Drill battery

| # | Exercise | Command / method | Pass criterion |
|---|----------|------------------|----------------|
| D1 | Full restore on a clean host | install → `vnc-remote restore <backup>` | all services healthy in < 30 min |
| D2 | Restore single config | `backup` → break `.env` → `restore` | config bytes identical |
| D3 | Upgrade then roll back | `vnc-remote upgrade` → inject failure | auto-rollback leaves old version healthy |
| D4 | Revoke mid-session | open share link → `session revoke` | live sockets close < 5 s |
| D5 | Rotate secrets live | `secrets rotate` | sessions invalid, re-issue works, audit clean |
| D6 | Corrupt audit entry | edit a byte in audit log | `/audit/verify` → `intact:false` |
| D7 | Process kill | kill `vnc`/`novnc`/`terminal` pid | supervisor restarts; `/health` shows transient degraded |
| D8 | Disk full in `run/` | fill run dir | services degrade, never corrupt shared_state |
| D9 | Bad release artifact | wrong checksum download | installer refuses (verified checksum) |
| D10 | Cold rebuild | new VM, only backup + repo | full service in < 4 h (RTO bound) |

## Drill log (fill per exercise)

```
date:        drill:        operator:
real_time:   data_loss:    verdict: pass/fail/partial
problems:
undocumented_steps:
human_dependencies:
followups:   (each with owner + date)
```

Log completed drills under `docs/reports/drill-YYYY-MM-DD.md` —
including **failed** ones: a failed drill is a result, not an omission.

## Drill calendar

| Drill | Frequency | Mandatory re-run triggers | Owner | Success criterion |
|---|---|---|---|---|
| D1 full restore clean host | once/year minimum | backup format change, installer rework, OS platform added | operator | services healthy < 30 min |
| D2 single-config restore | per release | backup/restore code touched | operator | config bytes identical |
| D3 upgrade + rollback | per release | upgrade path, migrations, systemd unit changed | operator | old version healthy after rollback |
| D4 revoke mid-session | per release | session/auth/websocket code touched | operator | sockets close < 5 s |
| D5 rotate secrets live | per release | secret storage, rotation, env schema changed | operator | re-issue works, audit clean |
| D6 audit corruption | per release | audit chain format/signing changed | operator | verify reports `intact:false` |
| D7 process kill | per release | supervisor, watchdog, service_manager changed | operator | auto-restart, transient degraded only |
| D8 disk full | yearly | retention/sweeper/storage paths changed | operator | degrade, never corrupt state |
| D9 bad release artifact | per release | checksum/signature pipeline changed | operator | installer refuses |
| D10 cold rebuild | once/year minimum | packaging, distro support matrix changed | operator | service full < 4 h |

"Owner" is whoever runs the drill — on a single-maintainer project
that is the maintainer; the entry is filled in the drill log, not here.

Any change listed under *mandatory re-run triggers* invalidates the
previous drill result for that scenario — the drill must be repeated
before the change ships, not "when convenient".

## Failed-drill protocol

1. A drill that fails or ends `partial` becomes a tracked issue
   immediately, with the drill log attached as evidence (date, commit,
   verbatim commands, output excerpts).
2. The issue is fixed before the next release ships — a failed drill
   is a release blocker for the surface it covers.
3. After the fix, the **same scenario is re-run from scratch** — not
   resumed, not simulated. Both logs (failed + passed) are kept under
   `docs/reports/`; the fix commit references both.
4. Two consecutive failures of the same drill escalate: the feature
   is declared unready and removed from the release notes.

## Chaos budget

Gradual fault injection, cheapest first: latency on loopback sockets
→ killed processes (D7) → corrupt shared_state → full disk (D8).
No production-destroying chaos tooling: the failure modes matrix
(`architecture/failure-modes.md`) is the system map; the soak suite
(`tests/soak/`) already exercises sustained load.
