# Coverage policy (QA-001)

## The position

Global coverage targets invite theater — tests written to inflate a
number instead of to catch defects. This project enforces coverage
**only where untested code is a defect by definition**: authorization,
backup/restore, migrations/upgrade, shared state, secret rotation.
Everywhere else coverage is a discovery indicator.

## Baseline measured (2026-12-07)

Targeted-suite measurement (security+backup+upgrader tests; full-suite
numbers are equal or higher):

| Module | Coverage | Floor set |
|---|---|---|
| shared_state | 90% | 85% |
| secret_rotation | 83% | 80% |
| auth_gateway | 79% | 75% |
| upgrader | 77% | 70% |
| backup | 69% | 65% |

Floors sit ~4-5 points below baseline: tight enough to catch real
erosion, loose enough that adding a well-tested feature doesn't trip
the gate spuriously (adding covered code can dilute percentages).

## Rules

1. **Ratchet direction**: floors may be raised as coverage improves —
   lowering one requires written justification in this file.
2. **No descent without justification**: a PR dropping a critical
   module below floor fails the gate (`tools/coverage_gate.py`); the
   options are tests or a documented exception, never silence.
3. **Mutation testing** (selective, on authorization/validators) is
   aspirational-post-1.0 — noted here so the decision is recorded,
   not forgotten. Reason: mutation runs are expensive on the Pi;
   value density is higher in the drills right now.
4. **Trend publication**: the gate output lands in CI artifacts;
   monthly review alongside DORA metrics.

## Running the gate

```bash
python -m pytest tests/unit tests/integration tests/e2e tests/security \
  --cov=vnc_remote_secure --cov-branch --cov-report=xml:coverage.xml -q
python tools/coverage_floors.py coverage.xml
```

CI already runs exactly this on every push (`.github/workflows/ci.yml`
per-risk floors step + global `--cov-fail-under` + diff-cover 95% on PRs).
