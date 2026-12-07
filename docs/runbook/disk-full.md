# Runbook: disk full (OPS-005)

## Symptoms

Service failures with ENOSPC in logs; sqlite errors in shared state;
backup creation failing; doctor reporting disk-headroom failures.

## Diagnosis

```bash
df -h / /tmp
df -i /          # inode exhaustion is NOT visible in df -h
du -xh --max-depth=2 / 2>/dev/null | sort -rh | head -15
```

## Likely consumers in this product

| Consumer | Location | Safe cleanup |
|---|---|---|
| Session recordings (.vrsrec) | data/recordings | delete oldest via console or CLI — they are artifacts, not state |
| Backups beyond retention | backups/ | `BACKUP_KEEP_COUNT/DAYS` prunes on next backup; manual: keep the newest valid one (invariant) |
| Audit logs / rotated journals | journald | `journalctl --vacuum-time=7d` |
| sqlite WAL spikes | run/ | bounded by design (TD-19); if unbounded, report a bug |
| Old upgrade wheels/venvs | /tmp drill dirs | safe to remove |

## Immediate triage when 100% full

1. Free something small first (journald vacuum) — sqlite writes need
   working room or shared state corrupts.
2. Never delete the newest backup — it is your recovery path exactly
   when the system is degraded.
3. If sqlite shared state was open during ENOSPC, run doctor — the
   corruption path is covered by DR-005 recovery.

## Prevention

doctor already checks disk/inode headroom — wire its failure to the
alerting channel (OBS-003) rather than discovering it via outage.
