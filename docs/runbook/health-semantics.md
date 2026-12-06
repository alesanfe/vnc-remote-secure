# Health semantics — REL-001 canonical definitions

This is the normative vocabulary for every health surface: `services/health.py`
aggregation, `vnc-remote status`, the internal watchdog, systemd integration
and the monitoring endpoints. When a surface uses a synonym it is mapped here.

## States

| State | Meaning | Process | Function |
|-------|---------|---------|----------|
| **healthy** | Every enabled service is functionally available | alive | port/listener answering (passive probe for blacklisting-sensitive services like TigerVNC) |
| **degraded** | Some enabled services are down or hung, others healthy — the system is partially usable | mixed | mixed |
| **down** (= *failed*) | No enabled service is available, or the probed service itself is dead/hung | dead or alive-but-hung | listener gone or not accepting |
| **unknown** | No data available (nothing enabled, probe indeterminate) | — | cannot determine |

Mapping notes:

- The aggregate endpoint vocabulary is `healthy|degraded|down|unknown`
  (`services/health.py`); **"failed" in operational docs means `down`**.
- Process availability and functional availability are deliberately
  separate checks: a deadlocked process with a live PID is **down**,
  never healthy (see `_find_dead_services` — alive PID + dead listener
  counts as dead).
- `unknown` never marks a service down: a probe that cannot determine
  state (permissions, missing socket table) is not evidence of failure.
  This is what keeps unprivileged checks (e.g. root-owned nginx adoption)
  from producing false negatives.

## systemd integration (REL-001)

The foreground supervisor (`vnc-remote service --run`) integrates with
systemd through `core/systemd_notify.py`:

- **READY=1** — sent when the supervisor loop starts (services are
  started before the loop). No-op under `Type=simple`; required if the
  unit ever moves to `Type=notify`.
- **WatchdogSec=120** in the unit template — the supervisor pings
  `WATCHDOG=1` at half the interval systemd exports (`WATCHDOG_USEC`),
  independently of healthcheck ticks. A hung supervisor (blocked probe,
  deadlock, disk stall) stops pinging and systemd applies the Restart
  policy — the init system watches the watcher.
- **StartLimitIntervalSec=600 / StartLimitBurst=5** (`[Unit]`) — caps
  systemd-level restart loops of the supervisor itself, aligned with the
  internal per-service throttle.
- **STATUS=** — updated after every tick: `services healthy`,
  `recovered: restarted N`, or `degraded: X down, Y restart(s) failed`.
  Visible in `systemctl status`; detail stays in logs, never secrets.

All of this is a no-op outside systemd (no `NOTIFY_SOCKET`): manual runs,
Windows, tests.

### Deployment-order constraint (important)

`WatchdogSec` must only be enabled on a unit whose running supervisor
already contains the sd_notify client. Enabling it on an older running
process makes systemd kill the service after the first watchdog interval
(no pings arrive). On hosts with a custom unit (e.g. this repo's Pi
deployment), add `WatchdogSec` only after the service has been restarted
once with ≥ this change.

## `vnc-remote status` contract (REL-008)

Per-service states (machine consumers must key on `state`, never on
`running` alone):

| State | Meaning |
|---|---|
| `healthy` | process alive AND functional probe passes |
| `degraded` | process alive but functional probe fails (hung) |
| `failed` | pid file exists but process dead (crashed, not yet cleaned) |
| `stopped` | no pid file — never started, stopped, or crash already cleaned |
| `disabled` | service intentionally not enabled |
| `unknown` | probe indeterminate (permissions, missing socket table) |
| `starting` | pid alive, probe not yet passing, pid file younger than 45s — boot in progress, never a degraded-page |

Exit codes (stable contract): **0** every enabled service healthy,
**1** degraded (some healthy, some not), **2** failed (none healthy —
including "nothing running at all"). Disabled services never affect the
aggregate. JSON consumers read `aggregate`, `evaluated_at` and `version`
from the top-level envelope.

## `vnc-remote doctor` blocking semantics (REL-007)

Classification: **ok/warn/fail/skip** per check. Blocking contract:

- **fail** blocks: exit code 1, `healthy: false` in JSON — the system
  must not be considered ready. Examples: weak/default password, public
  RFB with nginx fronting, missing frontend bundle.
- **warn** does NOT block but must be triaged: degraded security posture
  or missing optional hardening (backup encryption, systemd not enabled).
- **skip** is neutral: the check does not apply to this host/install
  (no systemd, no public hostname, optional feature off). A skip is
  never a silent pass — the output shows it explicitly.
- **ok** passes.

Fails and warns should carry a `hint` with the concrete remediation;
a bare diagnosis without its fix is a doctor bug. Hints must never
embed secret values.

## Timeouts, retries, jitter

- Healthcheck tick: `HEALTHCHECK_INTERVAL` (default 30 s).
- Internal restart throttle: max 5 restarts per service per 600 s
  (`_RESTART_MAX`/`_RESTART_WINDOW_S`); beyond that the service is kept
  down and an alert fired — fix the cause, don't flap.
- Probe timeouts are per-service implementation details of
  `core/service_ports.py`; the RFB port is always probed passively
  (connect+close counts as a failed auth attempt in TigerVNC's
  blacklist — active probes self-DoS).
- Jitter for tick alignment is REL-002 scope (fleet-wide sync is not a
  single-host concern, but probe spreading within a tick is).

## Degraded-operation documentation

When degraded, the system keeps serving what is healthy:

| Down service | User-visible effect | Still works |
|---|---|---|
| vnc | no desktop at all | terminal (independent process), portal, admin |
| terminal | web terminal fails | desktop, portal, admin |
| novnc | desktop unreachable via browser | native VNC client, terminal, portal |
| websockify | same as novnc (its upstream) | native VNC client |
| landing | portal/admin unreachable | desktop + terminal direct backends |
| health | no monitoring endpoints | everything functional |
| nginx | nothing reachable through the edge | direct loopback backends (operator on host) |
