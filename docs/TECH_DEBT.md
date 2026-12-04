# Technical Debt Register

Every entry carries origin, consequence, cost, owner and a review
trigger. Debt is not a graveyard of TODOs — an entry is either being
paid down, being accepted with a rationale, or scheduled.

| ID | Area | Debt | Origin | Cost / risk | Plan | Review |
|----|------|------|--------|-------------|------|--------|
| TD-01 | security | VNC uses legacy DES auth (fixed key, 8-char cap) | protocol constraint | transport must be wrapped (TLS/VPN/SSH); documented everywhere | **Accepted** — R-01; not fixable in-product | n/a |
| TD-02 | code | `services/terminal.py` still large after the spawn/completion split | historic | readability; CC now ≤ 18 | keep split boundary clean; no further action unless growth resumes | quarterly audit |
| ~~TD-03~~ | data | `.vrsrec` custom recording format | product | no external player | **RESOLVED** — spec published in `docs/RECORDING_FORMAT.md` (parseable without the code); MP4 export deferred (FFmpeg dep) | done |
| ~~TD-04~~ | ops | No lockfile for pip deps | design choice | builds rely on ranges + dependabot + pip-audit — the cost was realized when import-linter 2.x resolved over the 1.x contract config | **RESOLVED** — `uv.lock` committed (170 pkgs, hashes, multi-platform); `uv lock --check` gates divergence in CI | done |
| ~~TD-05~~ | api | Legacy `GET /?session=<token>` share URLs | compat shim | widened token surface | **RESOLVED** — shim removed; fragment links only | done |
| ~~TD-06~~ | code | File transfer was JSON+base64 (32 MiB cap, no streaming) | transport constraint | large transfers impractical | **RESOLVED** — ranged downloads (`?offset=&length=` → 206+Content-Range, resumable ≤32 MiB slices) + chunked uploads (`offset`/`finalize` → `.part` staging, sequential, ≤512 MiB aggregate); per-request cap kept for memory bounds | done |
| TD-07 | security | No embedded SSO/OIDC | ADR-0012 | none today (delegated to reverse proxy) | **MITIGATED** — forward-auth pattern documented in `docs/user-guide/reverse-proxy.md` (Authelia `auth_request` + header stripping + both-gates guidance); embedded OIDC still deferred | on demand |
| TD-08 | team | Single maintainer | reality | bus factor R-14 | **MITIGATED** — `docs/GOVERNANCE.md` gains a concrete continuity/handover checklist (repo, release keys, host unit, secrets, acceptance gates); risk stays accepted | yearly |
| ~~TD-09~~ | arch | `ephemeral_sessions.py` is the top hotspot AND the top co-change hub (churn 46/6m, paired with terminal, service_manager, landing, novnc, cli) | it is the session authority — expected, but signals that every new surface drags it along | **RESOLVED** — narrow public interface: `__all__` declares the contract; narrow accessors added (`count_active_sessions`, `note_session_connection`, `session_expired`, `lookup_session`, `revoke_all_active_sessions`); consumers rewired off `get_session_store()`/`_load_if_changed()` internals; `capabilities.py` reads the model directly; `tests/unit/architecture/test_ephemeral_surface.py` gates the contract (raw store reachable only from the engine seam + session admin CLI) | done |
| ~~TD-10~~ | code | vulture ≥80 findings | compat shims | noise in the audit | **RESOLVED** — `tools/vulture_whitelist.py` + `_`-renames; dead-code section now reports only *new* findings | done |
| ~~TD-11~~ | arch | `load_env_file()` at module import in `services/{terminal,terminal_common,vnc}` + `_ENV_LOADED` never latching (`env_path` reassigned before the default-merge check) | compat era | `os.environ` mutated on import — real `.env` creds leaked into test runs on deployed hosts; .env re-parsed on every request | **RESOLVED** — loads moved to composition roots (`cli/_app`, `novnc.main`, `deferred_lifecycle.main`); flag latches via `explicit_path`; `tests/unit/architecture/test_no_import_side_effects.py` gates regressions | done |
| ~~TD-12~~ | release | Frontend build artifacts committed to git (`web/static/admin/assets/`) | convenience for source-install | bundle churn pollutes diffs; built output can silently drift from source | **RESOLVED** — bundle untracked + gitignored; built in CI (new frontend job), release.yml and browser-e2e build it before consuming; `make frontend-build` for source checkouts | done |
| TD-13 | qa | Coverage floor 56% with no ramp | measured baseline | critical paths can regress below target unnoticed | **RATCHET in place** — floor 56→62→69 (measured 71%, 2026-12), `tools/coverage_floors.py` enforces per-module floors (76-96%) on auth-critical paths, diff-cover 95% on PRs. `core/service_manager.py` floor restored 0.56→0.83 (measured 85%) — orchestration paths (VNC adoption, nginx systemctl/binary fallback, locked start/restart, port-holder discovery) now covered by mocked-process tests in `test_service_manager_orchestration.py`. `core/processes.py` back to 100% after `freeze_gc`/socket-table edge tests. Ramp to 85% remains: bump floors per release | monthly |
| ~~TD-14~~ | tests | shared_state sqlite resolved via XDG run dir — tests could touch `/run/user/1000` real deployment state | env-dependent default path | cross-test/cross-run state leaks on deployed hosts | **RESOLVED** — `SHARED_STATE_DB_PATH` pinned to tmp_path per test in conftest (TST-001) | done |
| ~~TD-15~~ | supply-chain | Commits and tags unsigned | tooling not configured | no author-integrity on release history | **RESOLVED** — SSH signing configured repo-local (gpg.format=ssh, signingkey=id_ed25519.pub, commit/tag.gpgsign, allowedSignersFile) and verified end-to-end (`git tag -s` + `git tag -v` → Good signature); release.yml still rejects unsigned tags | done |
| ~~TD-16~~ | ops | Drills defined in `runbook/drills.md` but never executed | plan ahead of practice | RTO/RPO unmeasured; runbooks unproven | **RESOLVED (first drill)** — D2 restore-single-config executed on prod 2026-11-27, pass, evidence `docs/reports/drill-2026-11-27.md`; D1/D10 need a scratch host | done |
| TD-17 | security | No independent security review | single maintainer | blind spots in auth/crypto-adjacent code | **BLOCKED-external** — interim structured self-review filed at `docs/reports/security-review-2026-12-04.md` (verified controls + 4 observations incl. `.part`-file sweeper recommendation); still needs the human reviewer per `docs/security/external-review-scope.md` | before A+ claim |
| ~~TD-18~~ | process | DORA metrics absent | not instrumented | process decay invisible | **RESOLVED** — `tools/dora_metrics.py` computes deploy-freq/lead-time/CFR/MTTR from git history (`--json` for automation); run quarterly per release cadence | done |
| TD-19 | perf | `GET /api/v1/sessions` + `/api/v1/health` exceeded p95<500ms SLO on Pi (measured 924/1060ms) | latency never measured e2e before | operator SPA sluggish under load; SLO violated in production | **RESOLVED** — `get_system_metrics()` ~110ms/call → 5s TTL cache (p50 120→15ms); `wal_autocheckpoint=256` bounds WAL; ~1s tail root-caused to runqueue waves + daemon zram eviction → daemons moved under `/etc/systemd/system/vnc-remote.service` with `CPUWeight=200`+`MemoryMin=192M` (system.slice sibling of docker.service); final p95: me 16ms, status 125ms, services 50ms, sessions 15ms, health 218ms — all inside SLO (`benchmark-2026-12-04.md`) | done |

## Detection — `make debt-audit`

`tools/debt_audit.py` automates the measurable parts of the
methodology: debt markers, largest files, **hotspots (git churn ×
radon CC)**, co-change pairs (hidden coupling), disabled tests,
vulture dead code, and schema↔`.env.example` drift. Run per release;
the triage (what is *debt* vs *signal*) stays human.

Last run findings worth noting: 4 `TEMP` markers (the `TEMP_USER`
contract, intentional); 6 `skip` markers (platform-conditional);
9 env knobs undocumented → **fixed** (AUDIT/METRICS auth tokens,
WS caps, RFB clipboard cap, terminal allowlist/sandbox dirs,
WebAuthn UV, RESTORE_KEEP_SESSIONS).

## Rules

- Monthly-or-release review: drop irrelevant rows, re-score impact,
  link any incident to the debt that enabled it.
- A PR that *reduces* a row updates this file in the same change.
- An accepted risk belongs to `security/risk-register.md`; an accepted
  *implementation* gap belongs here. Don't double-count.
