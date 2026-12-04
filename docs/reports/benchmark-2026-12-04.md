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

### Finding: two real SLO violations

`/sessions` and `/health` exceed the 500 ms SLO on the production Pi.
Both show the same pattern: a fast p50 (8–120 ms) with a p95~1 s —
periodic slow paths, not steady cost. Suspects:

- `read_models.health()` aggregates probes over every daemon —
  the tail is likely per-service subprocess/socket checks.
- `list_share_links` scans shared_state; concurrent writers from the
  other daemons can block on the SQLite lock (busy_timeout 10 s).
- `VRS_API_RATE_LIMIT_DISABLED` is NOT the cause — all authed
  requests returned 200 (limiter had headroom at 1 req/s pacing).

**Action**: profile `read_models.health()` and the sessions read
path; a bounded cache (e.g. 5 s TTL on the health rollup) or async
probe fan-out would recover the SLO. Tracked as the next perf item —
the benchmark now reproduces it on demand.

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
