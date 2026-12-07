# CLI compatibility policy (ADM-008)

## Public commands

The commands documented in `vnc-remote help` — names are frozen as of
the RC: `start stop restart status doctor install uninstall backup
restore session operator secrets config security upgrade maintenance
verify service version recording desktop power system-user deploy`.
Renaming a frozen name is a breaking change requiring the deprecation
cycle; aliases may be added freely (they are additive).

## Exit codes — the automatable contract

| Code | Meaning |
|---|---|
| 0 | success — including idempotent no-ops (stop when stopped) |
| 1 | operation failed or doctor/status found failures |
| 2 | usage error (bad arguments) — argparse default |

Scripts may rely on these. Everything more granular belongs in the
JSON output, not in exit-code arithmetic.

## Output contract

- `--json`: stable envelope — scripts consume this, and only this.
  Keys are additive-evolving (new keys compatible; removals breaking).
- Human output is explicitly **outside** the strict contract: it may
  be reworded, translated, reordered. Anything a script needs must be
  requested via `--json` — grep-against-human-output is unsupported
  and will break.

## Non-interactive operation

No command prompts when stdin is not a TTY — unattended use is the
design center (PKG-006). Where confirmation protects against
destructive mistakes, `--yes` bypasses it explicitly; `--dry-run`
previews; both exist wherever destruction is possible.

## Aliases and deprecations

Deprecated commands keep working for the deprecation window
(`docs/policies/deprecation.md`) and print the replacement on stderr
— stderr so `--json` consumers never parse prose.
