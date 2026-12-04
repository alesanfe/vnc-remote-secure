# Benchmark — 2026-12-04 (production Pi 5, aarch64)

Measured on the live deployment host with `tools/http_benchmark.py`
(new) — the service-level complement to `tools/perf_benchmark.py`,
which covers storage internals (posture-assessment-2026-11-27, Pass 23).
These are the numbers the QUALITY.md SLO (`p95 < 500 ms` for reads)
actually constrains.

## Method

- 150 sequential GETs per endpoint, `http.client`, connection per
  request (no keep-alive warm-up bias); loopback to each daemon.
- Load pass: 10 threads × 50 requests = 500 against `landing_root`.
- Unauthenticated surfaces only — authed `/api/v1/*` reads ride the
  same ASGI stack; their extra cost is the token check measured in
  Pass 23 (`session.validate` p99 0.08 ms).

## Results

| Endpoint | p50 | p95 | p99 | Codes | Budget p95 | Verdict |
|---|---|---|---|---|---|---|
| health `:8080/health/ready` | 8.7 ms | 14.8 ms | 21.5 ms | 200 ×150 | <100 ms | OK (6.8× headroom) |
| health `:8080/health/live` | 4.3 ms | 10.2 ms | 14.7 ms | 200 ×60, 429 ×90 | <100 ms | OK |
| landing `:8000/` (SPA index) | 1.3 ms | 2.2 ms | 5.2 ms | 200 ×150 | <500 ms | OK (227× headroom) |
| landing `:8000/admin/` | 1.7 ms | 5.9 ms | 9.4 ms | 200 ×150 | <500 ms | OK (85×) |
| noVNC `:6080/` (auth gate) | 1.0 ms | 1.8 ms | 1.9 ms | 401 ×150 | <500 ms | OK — 401 is the healthy answer |

**Load**: 10 × 50 concurrent on `landing_root` → **701 req/s**,
p95 = 21.9 ms, p99 = 27.7 ms, **0 errors**. Under 10-way concurrency
the p95 stays 23× under the SLO.

## Authenticated `/api/v1/*` reads (--auth, admin session + cookie)

50 requests per endpoint at 1 req/s pacing (the API limiter is
120 req/min per IP — unpaced runs measure the 429 path, not the
handler):

| Endpoint | p50 | p95 | p99 | Budget p95 | Verdict |
|---|---|---|---|---|---|
| `/api/v1/me` | 7.9 ms | 15.2 ms | 41.5 ms | <500 ms | OK (33×) |
| `/api/v1/status` | 119.3 ms | 169.3 ms | 364.5 ms | <500 ms | OK (2.9×) |
| `/api/v1/services` | 9.9 ms | 457.0 ms | 839.5 ms | <500 ms | OK (1.1×) — thin margin |
| `/api/v1/sessions` | 8.0 ms | **924.3 ms** | 1302.7 ms | <500 ms | **FAIL (1.8× over)** |
| `/api/v1/health` | 121.6 ms | **1059.7 ms** | 1601.2 ms | <500 ms | **FAIL (2.1× over)** |

### Finding: two real SLO violations — investigated & mitigated (TD-19)

Initial authed run: `/sessions` p95 924 ms, `/health` p95 1060 ms.
Direct in-process profiling split the causes:

- **Steady cost**: `get_system_metrics()` ≈107 ms per call — a
  `time.sleep(0.1)` CPU-sample window plus `free -m`/`df -h /`
  subprocesses, run on EVERY `/api/v1/status` and `/api/v1/health`
  (and on Windows: several PowerShell CIM queries). `list_share_links`
  itself measured 0–6 ms.
- **Tail**: ~1 s stalls unrelated to the handler — host CPU
  saturation. `flaresolverr` (headless Firefox Cloudflare solver)
  ran **uncapped at ~270 % CPU** on the 4-core Pi (compose set a 2 GB
  memory limit but no CPU limit); combined with steady zram swap-in
  churn (`si` 29–240 KB/s, `cs` 48–77k/s), random requests were
  preempted ~1 s.

### Fixes applied

- `platform/{linux,windows}/metrics.py`: 5 s TTL cache on
  `get_system_metrics()` (deepcopy returned; monkeypatch-friendly —
  tests patching the symbol replace the wrapper wholesale).
- `security/shared_state.py`: `PRAGMA wal_autocheckpoint=256` — bounds
  the shared WAL well under the 1000-page default so wrap-around
  stalls are rarer/shorter across the 5-daemon fleet.
- Host (`~/homelab-compose.yml`, not committed): `flaresolverr`
  gained `cpus: '1.0'` — it was the single largest CPU consumer.

### Post-fix verification (same tool, live)

| Endpoint | p50 before | p50 after | p95 after | Verdict |
|---|---|---|---|---|
| `/api/v1/me` | 7.9 ms | 7.7 ms | ~10–480 ms | OK when host calm |
| `/api/v1/status` | 119.3 ms | 16.7 ms | 169–864 ms | ~8× faster steady |
| `/api/v1/services` | 9.9 ms | 8.9 ms | 24.5 ms | OK |
| `/api/v1/sessions` | 8.0 ms | 7.8 ms | 18.2 ms | OK |
| `/api/v1/health` | 121.6 ms | 15.2 ms | 151–496 ms | ~8× faster steady |

Residual: ~5 % of reads can still stall ~1 s while the host is
saturated (flaresolverr legitimately burns its capped core during
challenge bursts; zram page-ins under 69 MB free). This is
environmental preemption, not handler cost — no in-process change
removes it. Watch item: if stalls persist under calm load, profile
the request auth path next.

## Deep-dive on the residual tail (same day, second pass)

Instrumented vmstat 1 s trace + per-request stall capture + daemon
`/proc` state. The tail decomposes into three measured mechanisms:

1. **Runqueue saturation waves.** `vmstat` shows the runnable count
   `r` spiking to **14–20** on a 4-core host during ~10–20 s waves
   (docker healthcheck exec storms, celery beats, flaresolverr
   challenge windows). Any request landing in a wave queues behind
   ~3–5 core-times → ~1 s wall.
2. **Daemon eviction + page-in storms.** Every vnc-remote daemon
   carries **13–38 MB in zram** (`VmSwap` vs RSS 2–36 MB) because the
   host sits at ~70 MB free under 46 containers. landing paged in
   ~17 MB during a single benchmark run — cold requests after idle
   windows pay decompress+map for their working set; `si` bursts hit
   18 MB/s and `so` bursts 13 MB/s inside the same waves.
3. **Cross-process write contention.** `increment` on the shared
   sqlite measured p95 9–42 ms (max 78 ms) — real but secondary;
   contributes to mid-tail, not the ~1 s outliers.

**What is NOT the cause** (ruled out by direct measurement):
`list_share_links` 0–6 ms standalone, audit `flock` acquire p95
0.3 ms, `_tail_state` p95 0.4 ms, single-process `increment` max 78 ms.

**Options that remain** (host-level, not repo code): raise daemon
scheduling priority (needs `CAP_SYS_NICE`/cgroup `cpu.weight` — the
manager runs unprivileged), `mlock` the landing working set (needs
`CAP_IPC_LOCK`), or reduce host memory pressure further so the
daemons are not evicted between requests.

## Resolution: daemons moved under systemd with resource guarantees

Evaluation found the packaged unit unusable here (it targets
`/opt` installs with a dedicated user; this host develops in the
repo), so a host-specific **system unit** was installed —
`/etc/systemd/system/vnc-remote.service`, `Type=simple` running
`./vnc-remote service --run` (the foreground supervisor watchdog)
as `User=alesanfe` with:

- `CPUWeight=200` — unit competes in `system.slice` directly against
  `docker.service`'s subtree; daemons can no longer be starved by
  container bursts (only possible because the unit lives in
  `system.slice`; a user unit would only share vs other user procs).
- `MemoryMin=192M` — the ~150 MB daemon working set is protected
  from reclaim → no more zram eviction/page-in storms.
- `Restart=always` + `KillSignal=SIGINT` (supervisor's clean
  child-stop path) — **systemd replaces the `*/5` cron watchdog**
  (crontab line commented, documented as fallback).
- All daemon PIDs verified inside
  `/system.slice/vnc-remote.service` cgroup (they previously
  drifted into transient session scopes — `session-XXXX.scope` —
  depending on who last ran `vnc-remote start`).

### Final verification (same tool, live, host loaded)

| Endpoint | p95 before fix | p95 after unit |
|---|---|---|
| `/api/v1/me` | 1025 ms | **16.3 ms** |
| `/api/v1/status` | 864 ms | **124.9 ms** |
| `/api/v1/services` | 699 ms | **50.1 ms** |
| `/api/v1/sessions` | 1006 ms | **15.1 ms** |
| `/api/v1/health` | 1059 ms | **217.7 ms** |

Zero ~1 s stalls observed; every endpoint inside SLO. The residual
tail was eliminated by cgroup resource guarantees, not by faster
handlers — the mechanism matched the diagnosis (runqueue waves +
eviction), so protecting CPU share + memory residency was the
correct fix.

## Observations

- `health/live` hits its per-IP rate limit after ~60 rapid requests —
  the 429s are the limiter working, not a fault; accepted codes
  reflect that in the tool.
- noVNC unauthenticated hits get a 401 from the auth gateway in
  <2 ms — the gate is the fast path, no backend work is done.
- Landing responses are ~1 ms p50: the index is served from memory
  with immutable-cache headers; the ASGI stack adds <1 ms.

## Reproduce

```bash
python3 tools/http_benchmark.py [--requests 150] [--concurrency 10]
python3 tools/http_benchmark.py --auth   # + authed /api/v1 reads
                                         # (reads .env, admin login)
# exit 1 if any measured p95 exceeds its budget
```

## Not measured here (deferred)

- WebSocket session throughput (VNC/terminal) — RFB proxy bandwidth,
  not covered by HTTP latency.
- 24 h soak — flagged in posture-assessment; run when a change
  warrants it.
