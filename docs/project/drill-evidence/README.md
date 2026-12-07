# Drill evidence register (REL-025)

Every backup/restore/upgrade/rollback rehearsal must be recorded here
with: version, platform, size, timings, checksums, result and defects
found. A drill that leaves no record did not happen, as far as the
release gate is concerned.

## Entries

| Date | Drill | Scope | Result | Defects found | Evidence |
|---|---|---|---|---|---|
| 2026-12-07 | upgrade_drill.sh (state level) | baseline v0.2.0-safeguard worktree, seed state, backup round-trip, rollback receipt | 6/6 PASS (after fix) | **P0 — canonical-extension contract bug**: explicit-output backups unrestorable, fixed in `6972ed1` | `/tmp/vrs-drill-full.log` pattern, commit `6972ed1` |
| 2026-12-07 | backup deep-verify + checksums | manifest v2 per-file sha256, corrupt/missing/extra detection | PASS | none — implemented because audit found the gap | `54c320e`, tests `test_backup_integrity.py` |
| 2026-12-07 | hot-backup consistency | sqlite online snapshot under concurrent writer thread, integrity_check per snapshot | PASS | none — design validated | `TestHotBackupConsistency` |
| 2026-12-07 | isolated full restore | real restore overwrites clobbered `.env` with exact backup bytes, permissions re-restricted; dry-run touches nothing | PASS | none | `TestIsolatedFullRestore` |
| 2026-12-07 | full pip upgrade+rollback drill | wheel 0.2.0 baseline en scratch venv → upgrade install → versión avanza → force-reinstall baseline → versión vuelve a 0.2.0 exacta | 12/12 PASS | drill necesitó bump de versión a 0.3.0 (ambos árboles decían 0.2.0 — imposible testear upgrade) | `upgrade_drill.sh --full` |
| 2026-12-07 | load-flake hunt (suite gate) | test_sqlite_stats_accumulate falló solo bajo carga paralela (1/168); 3/3 en aislamiento | root cause: igualdad exacta sobre contador global de proceso con hilos background activos; invariante correcto = acumulación monótona | tests/unit/security/test_shared_state.py |

## Pending drills required by the gate

- [x] full pip upgrade drill (`upgrade_drill.sh --full`) — **12/12 PASS** (2026-12-07): baseline 0.2.0 wheel en venv aislado, upgrade a 0.3.0, version check, rollback reinstala baseline y la versión vuelve exactamente a 0.2.0. Log: `/tmp/vrs-drill-full3.log`
- [ ] restore onto a CLEAN host/VM (no prior install) — needs host drill window
- [ ] host reboot drill (REL-009) — needs maintenance window, touches production
- [ ] rollback drill end-to-end with real downgrade
