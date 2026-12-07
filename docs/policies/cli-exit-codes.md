# CLI exit codes — frozen contract (FREEZE-002)

De-facto contract verified in code 2026-12-07, frozen at v1.0.0.
Scripts and automation may rely on these semantics.

| Code | Meaning | When |
|---|---|---|
| 0 | success | command completed; for status-ish commands the requested state holds |
| 1 | operational failure | the command was understood but failed: service won't start, backup invalid, doctor found failures, upgrade aborted |
| 2 | usage error | missing required arguments, invalid input values, unknown action — the command never attempted the operation. Mirrors the argparse/Unix convention |
| 130 | interrupted | SIGINT (128+SIGINT) — standard shell convention |

## Rules

1. **Never** reuse a code for a different class of failure — a new
   failure class gets a currently-unused code, documented here first.
2. `--json` output is the machine contract for detail; exit codes only
   classify the outcome. Scripts must not parse human output.
3. Diagnostic nonzero exits are part of the contract: `doctor`
   exiting 1 means "unhealthy findings", not "doctor broke" —
   consumers must parse the JSON, not treat nonzero as corruption
   (a lesson from the install-harness defect).
4. Windows PowerShell wrappers propagate the Python code unchanged.
