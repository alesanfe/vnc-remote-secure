# Deprecation policy (BASE-018)

How options, commands, endpoints and formats are announced, maintained
and removed. Linked to the API compatibility policy and migrations.

## Principles

1. **Never surprise a script.** Anything automatable (CLI commands,
   flags, exit codes, API endpoints, env vars, file formats) follows
   this policy. Internal implementations may change freely.
2. **Deprecation is a contract, not a comment.** Every deprecation
   carries: the version it was announced in, the replacement, the
   earliest removal version, and a migration path.
3. **Removals only at minor boundaries in 0.x, never in patch.**
   Per SemVer-0.x policy (`docs/policies/versioning` — to be aligned
   with IAM-005/006), minor versions may break; patch versions may not.

## Lifecycle

| Phase | Behavior |
|---|---|
| **Announced** | old form keeps working exactly; docs and `--help` mark it deprecated; runtime warns once per invocation where technically possible |
| **Maintained** | deprecated form still tested in CI — a deprecation that silently breaks before its removal version is a bug, not a cleanup |
| **Removed** | only in the documented removal version; the changelog entry links the migration guide; error messages name the replacement when the old form is still attempted |

## Concrete windows

- **CLI commands/flags**: minimum one minor release of overlap
  (e.g. deprecated in 0.3.0 → removal no earlier than 0.4.0).
- **API endpoints**: same window; removal also requires an OpenAPI
  `deprecated: true` marking period first.
- **Env vars**: removed vars must be *detected* and produce a
  migration error — never silently ignored (a silent ignore turns a
  security configuration into a no-op).
- **Persistent formats** (backup, audit chain, shared state,
  `.vrsrec`): readers support the previous format version at minimum;
  writers never emit deprecated formats in new artifacts.

## Registry of active deprecations

| Item | Announced | Replacement | Earliest removal | Status |
|---|---|---|---|---|
| Query-token share links `/?session=<token>` | 0.2.x compat window | fragment links `/share#t=<token>` | 0.3.0 | **removed in 0.3.0** — documented in `docs/migration/0.2-to-0.3.md` |
| `vnc_session` Flask cookie name | 0.3.0 | `vnc_flask_session` for Flask; `vnc_session` carries the signed token | n/a — completed rename | done |

## Process

1. Propose in the changelog under `### Deprecated` with replacement.
2. Mark in code/docs; add or keep the compatibility test.
3. On removal: migration-guide entry + detection-with-error where
   silent ignoring would be dangerous.
