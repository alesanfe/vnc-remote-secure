# Developer documentation (DOC-006)

Entry point for contributors. AGENTS.md is the operational contract —
read it first; this guide is the map.

## Architecture

Three-layer Python-canonical design: engine (transport-free domain +
use cases) → backend (JSON API transport) → cli/services/platform
adapters. The import boundary is test-enforced — engine never imports
security/services/web/platform except through infrastructure/stores.py.
Diagram and module layout: AGENTS.md §project-overview.

## Setup

```bash
python3 -m venv .venv-test && .venv-test/bin/pip install -e ".[dev]"
bash tests/run_tests.sh    # the pyramid gate — must be green
```
The harness resolves the venv automatically; a Python suite that
cannot execute fails the gate (no silent skips since the false-green
fix — see docs/evidence/v0.3.0/test-summary.md).

## Tests

Pyramid: static → unit → integration → e2e → security. Rules that
matter here: no real-clock dependence, dynamic ports, cleanup, no
internet in the main suite. Fuzz critical parsers with hypothesis
(tests/security/test_parser_fuzz.py is the pattern — it has already
found two real corruption-contract bugs).

## Conventions

Conventional Commits (AGENTS.md); library-first dependency policy;
pydantic strict at API boundaries; the operation catalog
(engine/domain/operations.py) is the single source for permission/
stepup/execution-mode/audit of every transport-visible operation.

## OpenAPI

docs/api/openapi.v1.yaml is the contract; regenerate frontend types
with `npm run gen:types` whenever it changes; contract tests fail on
drift. Policy: docs/policies/api-versioning.md.

## Frontend

React+TS+Vite SPA in frontend/ — renders every user surface; Python
remains the sole security authority. `npm run test:e2e` runs
Playwright including the axe-core accessibility sweep.

## Systemd

Unit hardening evaluation: docs/architecture/systemd-hardening.md —
read finding H-1 before touching NoNewPrivileges or the desktop
isolation path.

## Packaging

build_deb.sh / build_tarball.sh — reproducibility is proven
(SOURCE_DATE_EPOCH + setuptools>=68 + gzip -n); the install e2e
harness validates offline install from bundled wheels.

## Migrations

- Config renames: core/config_migration.py (exact-key safety pinned)
- Shared state schema: PRAGMA user_version framework — add migrators
  to _MIGRATIONS, idempotent, one generation at a time
- Backup format: format_version in manifest, forward-compat rejection

## Adding things

| What | How |
|---|---|
| DNS provider | implement the interface in core/dns/base.py — docs/installation/dns-providers.md |
| CLI command | cli/commands/ + parser wiring + JSON output + exit-code contract (docs/policies/cli-exit-codes.md) |
| API endpoint | operations catalog entry FIRST, then handler — the parity contract test enforces |
| permission | catalog + role matrix + contract test update |
| runbook | symptom-first structure: docs/user-guide/troubleshooting-by-symptom.md is the template |

## Release process

docs/runbook/release.md — gate, signing, artifacts, recall.

## Contribution policy

CONTRIBUTING.md — commit conventions, review expectations, security
rules (never commit secrets; gitleaks runs in CI).
