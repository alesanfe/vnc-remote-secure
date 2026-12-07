# Evidence — v0.3.0 test summary

- Commit: see git log (this file updated at 0.3.0-dev cycle close)
- Date: 2026-12-07
- Platform: Raspberry Pi 5 (8GB), Debian 12, arm64
- Suite: `bash tests/run_tests.sh` — pyramid harness

## Critical harness correction this cycle

The pyramid harness falsely reported green while skipping every
Python suite ("pytest not installed" counted as PASS). Fixed: runner
resolution prefers repo venvs, NOTRUN is counted and fails the gate.
First honest full run: 169/170 — the one failure was a real plugin-
registry drift (dns_updater missing from the attack-surface pin)
introduced in ADM-005 and hidden by the false green. Fixed same day.

## Real defect inventory found this cycle

| Defect | Found by | Severity |
|---|---|---|
| verify_backup crashes on corrupt zstd (ZstdError escape) | fuzzing (directed structure-aware) | high — corruption must be data, not crash |
| _parse_header returns non-dict JSON scalar | fuzzing (hypothesis counterexample) | medium — downstream AttributeError |
| concurrent backups: same-second name collision + non-atomic publish interleaving | RC-003 analysis | high — silent corruption window |
| config_migration 0% coverage — no direct tests | QA-001 baseline measurement | medium — shared CLI/API migration untested |
| plugin registry drift hidden by harness false-green | first honest suite run | process — validates the harness fix |
| NoNewPrivileges vs sudo desktop isolation incompatibility | HARD-002 evaluation | architectural — documented as H-1 |

## Drill evidence

- upgrade drill: 6/6 PASS post atomic-publish refactor (backup
  create → deep-verify round trip)
- earlier drill evidence: docs/project/drill-evidence/ (upgrade
  0.2.0→0.3.0 + rollback exact-return 12/12)
