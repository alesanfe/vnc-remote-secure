# Audit preparation package (SEC-002)

Everything an independent reviewer needs, indexed in one place. The
goal: the auditor spends time auditing, not discovering. Scope,
artifacts and logistics for the TD-17 independent review.

## Exact scope

**In scope**: the Python package `src/vnc_remote_secure/` (all
services, security/, engine/, backend/, platform adapters), the React
SPA `frontend/src/`, the versioned API `/api/v1/*`, WebSocket handlers,
the CLI `vnc-remote`, backup/restore/upgrade machinery, session
recording, and the systemd/nginx integration units.

**Out of scope**: third-party dependencies themselves (Trivy/Snyk
cover CVE scanning — supply chain is verified, not audited bespoke),
the external IdP (Authelia is additive — see
`docs/installation/forward-auth.md`), and the noVNC/websockify/ttyd
upstream projects.

## Artifacts (all in-repo)

| Required item | Artifact |
|---|---|
| Architecture diagram | `docs/architecture/` + AGENTS.md overview diagram |
| Auth flow diagrams | `docs/THREAT_MODEL.md` §abuse cases + `docs/installation/forward-auth.md` flow diagram |
| Reproducible environment | `pip install -e .` + `bash tests/run_tests.sh`; drill harness `scripts/maintenance/upgrade_drill.sh` |
| Test data | `tests/fixtures/`; isolated sandbox pattern in the drill |
| Accounts per role | operator roles defined in `engine/application/operators.py`; test operators creatable via `vnc-remote operator` |
| Endpoint inventory | `docs/api/openapi.v1.yaml` (machine-readable, contract-tested) |
| WebSocket inventory | handlers under `services/` (terminal, audio, gamepad, ephemeral rfb) — registered in `services/api_v1.py` dispatch table |
| Permission model | `engine/domain/operations.py` canonical catalog — per-op permission, step-up policy, execution mode, audit event, reversibility; rendered in `docs/api/parity-matrix.md` |
| Secret inventory | `security/secret_rotation.py` + `config/schema/config.schema.json` SECRET_VARS |
| Threat model | `docs/THREAT_MODEL.md` (STRIDE + risk matrix with test traceability) |
| Internal findings history | `docs/project/drill-evidence/README.md` + CHANGELOG security entries + `docs/project/adm-002-console-audit.md` |
| Report procedure + contact | `SECURITY.md` |
| ASVS self-assessment | `docs/security/asvs-l2-checklist.md` |
| Audit events reference | `docs/security/audit-events.md` |

## Logistics for the review

- **Frozen commit**: to be agreed with the reviewer; the drill
  harness can reproduce that exact tree in a worktree.
- **Environment**: a scratch venv install (`upgrade_drill.sh --full`
  demonstrates the exact mechanics) or the production-like Pi
  topology described in `docs/installation/forward-auth.md`.
- **Retest window**: findings classified critical/high get fixes
  before the v0.6.0 gate; retest window to be scheduled with the
  reviewer, target ≤ 2 weeks after the initial report.
- **Non-sensitive summary publication**: after retest, per
  `docs/runbook/release.md` recall/disclosure section.

## What the reviewer should know upfront

1. The application **never trusts edge identity** — authorization is
   always re-derived by the app's own gateway. Attack surface worth
   probing: the gateway itself, not edge-bypass scenarios.
2. VNC's DES is a protocol ceiling, documented and accepted — findings
   restating it without a new attack vector will be classified
   informational.
3. The destructive-ops pipeline (step-up-bound grants, persisted job
   queue, op-class locks) is the highest-value review target: it is
   the newest and most intricate security machinery.
