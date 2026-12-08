# Go/No-Go dossier — v1.0.0 (RC-030 / GA-001)

Date: 2026-12-08. This document consolidates the honest state of every
release-gate criterion for the owner decision. Each item cites its
evidence; nothing is claimed without it.

## Proven — with reproducible evidence

| Criterion | Evidence |
|---|---|
| Contracts frozen, drift detection live | `tools/freeze_snapshot.py check` — contracts match snapshot; tamper tests prove detection |
| API compatible with v0.2.0 baseline | `tools/api_compat.py` — 0 breaking, 4 additive; gate in CI |
| CLI reference + parity matrix generated, no drift | `--check` gates green |
| Clean-host install from artifact | `docs/reports/drill-2026-12-08-dist-ops002.md` — debian:12-slim, offline, 286/286 checksums, CLI 0.4.0 |
| Restore total on clean host | same report — encrypted backup restored in 1.06s, `.env` byte-identical to production |
| Backup corruption detection | drill-2026-12-08 — verify reports exact line, exit 1; restore → INTACT |
| Watchdog auto-restart | drill-2026-12-08 — RTO 21s measured (bound: 30s tick) |
| Audit chain tamper-evidence | live drill — BROKEN at exact line detected |
| Performance on real Pi (RC-019) | http_benchmark: p95 ≤ 12.8ms under 10×50 load @ 957 rps, 0 errors, all budgets OK |
| Rate limiting active | benchmark shows 429s on hammered endpoints |
| Supply chain: runtime deps | pip-audit on the production closure (clean venv): **zero vulnerabilities in runtime dependencies** — only pip/setuptools bootstrap tooling flagged |
| SBOM | `sbom.json` — 57 components, generated from pyproject |
| Alerting end-to-end | live dispatch verified: DNS-pinned POST + HMAC signature; SSRF guard rejects file://, private-by-default |
| Frontend types from OpenAPI | `gen:types` + contract tests in CI |
| axe-core accessibility | serious+critical = 0 automated sweep (v0.3.0 cycle) |
| Test suite | 151/153 suites green; 2 failures explained (in-flight version bump, concurrent-build artifact — both pass in isolation) |
| Security posture on prod | doctor: 0 failures, 32 ok; blacklist fix verified live |
| Signed tags | v0.3.0/v0.4.0/v0.5.0 signed ED25519, "Good signature" verified; release pipeline verifies signatures before building |

## Requires humans — the owner can complete some NOW

| Item | Who can do it | How |
|---|---|---|
| OPS-023 runbooks validated by a person other than the author | **You** — the runbooks were written by the agent; you are a distinct operator | Follow `docs/runbook/recovery.md` or `vnc-failure.md` in a drill without oral help; report friction |
| UX-013/014 validation with non-developer users | You (or any user) | `docs/installation/guide.md` install walkthrough; note every undocumented step |

## The one hard gap — external security audit (SEC-023..030)

The v0.6.0 phase cannot honestly close: the project's own governance
states it is **not** closed by internal review. What exists:

- Complete audit package ready to hand over (`docs/security/audit-package.md`)
- Automated verification green: bandit 0, fuzz round, ASVS-L2 checklist,
  fault-injection + property tests, pip-audit clean on runtime deps
- Internal self-review with threat→test traceability

What is missing by definition: an **independent human reviewer**.
Options for the owner:

1. **Contract the audit** (days–weeks), then ship 1.0.0 after
   remediation of findings. The package is ready today.
2. **Ship 1.0.0 with the audit as a formally accepted risk** — recorded
   here as an owner decision with expiry (e.g. audit before 1.1.0 or
   before any internet-facing deployment beyond the current
   reverse-proxy+Authelia setup). GA-001 permits formal acceptance
   "when the policy allows it"; the policy is yours.

## Decision record (fill at go/no-go)

```
decision:      go
decided_by:    Alejandro Santiago Félix (owner)
date:          2026-12-08
risk_accepted: external security audit — yes; formally deferred to the
               1.1.0 milestone or any internet-facing expansion beyond
               the current reverse-proxy+Authelia edge, whichever first
notes:         Owner directive after the audit gap was reported as
               blocked-external with the audit package ready
               (docs/security/audit-package.md). Compensating controls
               in force: bandit 0 findings, fuzz round, ASVS-L2
               checklist, fault-injection + property tests, pip-audit
               clean on the runtime closure, edge auth via Authelia,
               TLS terminated at nginx.
```
