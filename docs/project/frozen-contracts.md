# Frozen contracts inventory (FREEZE-001)

The contracts frozen at v1.0.0 — once frozen, changes follow
docs/policies/api-versioning.md and cli-compatibility.md: additions
allowed, breaking changes require a new version or a deprecation
cycle. Status legend: **versioned** (has explicit version/validator),
**stable-implicit** (stable shape, no version marker), **gap**
(missing versioning required by FREEZE-002).

## Transport contracts

| Contract | Surface | Status | Enforcement |
|---|---|---|---|
| `/api/v1/*` routes | services/api_v1.py `_ROUTES` registry | versioned (v1 in path) | parity matrix contract test fails on drift |
| OpenAPI schema | docs/api/openapi.v1.yaml | versioned | CI validation + generated TS types + contract tests |
| Error envelope | `{data,error,request_id}` with stable UseCaseError codes | stable-implicit | backend/handlers/common.py shared implementation |
| WebSocket auth flow | ephemeral cookie + registry revocation | stable-implicit | e2e ephemeral tests |

## CLI contracts

| Contract | Surface | Status | Enforcement |
|---|---|---|---|
| Public commands | cli/commands/*.py — 14 command modules | stable-implicit | e2e CLI tests |
| Flags | argparse definitions in cli/_parser.py | stable-implicit | e2e CLI tests |
| `--json` output shape | per-command structured output | stable-implicit | JSON parseable in e2e; per-key contract not yet frozen per-command |
| Exit codes | 0 success / 1 error / 130 SIGINT — **ad-hoc, no documented table** | **gap** | none — FREEZE-002 work |
| Non-TTY behavior | prompts abort with `--yes` hint | versioned by policy | test_power_cmd TTY tests |

## Configuration contracts

| Contract | Surface | Status | Enforcement |
|---|---|---|---|
| Public env variables | config/schema/config.schema.json (JSON Schema) | versioned (schema doc) | validate_config + doctor |
| `.env` file format | KEY=value lines | stable-implicit | config migration tests |
| Config migration renames | core/config_migration.py MIGRATIONS table | stable-implicit | test_config_migration (13 tests) |

## Persistence contracts

| Contract | Surface | Status | Enforcement |
|---|---|---|---|
| Backup format | manifest `format_version: 1` + zstd/tar + optional Fernet encryption | **versioned** | forward-compat rejection (fmt > current → clear error); restore drill |
| `.vrsrec` recording | magic `VRSREC01` header | **versioned** (version in magic) | rfb_capture tests |
| Shared state (sqlite) | single `state` table, **no PRAGMA user_version, no migration framework** | **gap** | none — FREEZE-002 work |
| Audit chain | JSONL + SHA-256 chain hash + genesis anchor + rotation anchors | stable-implicit | verify_chain_on_startup; format version implicit |
| Config history snapshots | config_history module | stable-implicit | snapshot/rollback tests |

## Operational contracts

| Contract | Surface | Status | Enforcement |
|---|---|---|---|
| systemd service name | `vnc-remote.service` | frozen by packaging | install/uninstall tests |
| Persistent paths | /etc/vnc-remote-secure, /var/lib, /var/log, /run (packaged); XDG or repo-local (dev) | stable-implicit | install e2e harness |
| Public metrics | monitoring/prometheus.py export names | stable-implicit | test_prometheus |
| doctor JSON | `doctor --json` machine-readable | stable-implicit | install harness parses it |
| Upgrade state markers | run/upgrade_state.json started/finished keys | stable-implicit | upgrader tests |

## Rules after freeze

1. Any change to a **versioned** contract bumps its version and ships
   a migrator/compat path per FREEZE-002.
2. Any change to a **stable-implicit** contract requires the
   deprecation policy cycle.
3. The two **gap** rows are FREEZE-002 implementation work tracked
   in the canonical ledger — they must close before RC.
