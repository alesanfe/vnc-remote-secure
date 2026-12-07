# Performance baseline (RC-004) — Raspberry Pi 5 8GB

Measured read-only on production 2026-12-07. The backlog rule:
limits are set AFTER measuring, never invented. This is the initial
baseline; the full profiling protocol runs as a drill.

## Initial measurements

| Metric | Value | Method |
|---|---|---|
| Host boot total | 43.8s (3.3 kernel + 40.4 userspace) | systemd-analyze |
| Service reachability after start | same-second (ActiveEnter == ExecMainStart) | systemctl show |
| API loopback latency `/api/v1/status` | ~3ms median | curl time_total ×5 |
| Health endpoint `:8080/healthz` | ~3-4ms median, one 33ms outlier | curl time_total ×5 |
| Python fleet RAM | ~110MB across 6 processes | /proc VmRSS |
| Service cgroup total | 262MB / 249 tasks | MemoryCurrent/TasksCurrent |
| Manager open FDs | 6-64 per process | /proc/fd count |

## Full profiling protocol (drill — maintenance window)

For each of: startup time, time-to-healthy, login latency, API
P50/P95/P99 per endpoint class, idle RAM/CPU, concurrent sessions,
concurrent WebSockets, terminal throughput, backup duration, restore
duration, recording impact, memory-pressure behavior, thermal
throttling behavior:

1. Measure on quiesced system, 30+ samples for latency distributions.
2. Backup/restore duration: time the daily-cron backup (logs) and a
   sandboxed restore of the largest backup.
3. Concurrency ceiling: incremental ephemeral sessions until P95
   degrades 2x over baseline — record the knee, do not push past it
   on production.
4. Thermal: repeat API latency series while `vcgencmd measure_temp`
   crosses throttling thresholds — Pi throttles at 80-85°C.

## Capacity notes already known

- WAL autocheckpoint tuned at 256 pages after observing p95 ~1s API
  reads from checkpoint stalls (TD-19) — evidence that measurement
  drives tuning here.
- MemoryMax/TasksMax/NOFILE limits sized 3x over this baseline
  (systemd-hardening.md).
