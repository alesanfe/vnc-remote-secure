# Governance

## Model

**Benevolent maintainer.** VNC Remote Secure is maintained by a single
owner ([@alesanfe](https://github.com/alesanfe)) who makes final
decisions on scope, design and releases. This is documented per the
OpenSSF silver criterion — a small project does not need a committee,
it needs a clear answer to "who decides".

## How decisions get made

1. **Proposals** — GitHub issue or PR describing the change and its
   motivation. Security-sensitive changes (`security/`, `services/
   rfb_filter.py`, auth surfaces) require the reasoning in writing,
   not just code.
2. **Review** — the maintainer reviews; CI must be green
   (lint/format/mypy/import-linter/tests/security scans). Merging
   someone else's PR implies the maintainer accepts maintenance of
   that change.
3. **Disputes** — unresolved disagreements are decided by the
   maintainer. Forking is always legitimate (MIT).
4. **Releases** — cut by the maintainer per
   `docs/developer/releasing.md`; tags follow SemVer.

## Roles

| Role | Who | Responsibility |
|------|-----|----------------|
| Maintainer | @alesanfe | Everything final: merges, releases, security triage, risk register sign-off |
| Security contact | @alesanfe | Vulnerability intake (`SECURITY.md`, `/.well-known/security.txt`), incident response owner |
| Contributors | anyone | PRs under `CONTRIBUTING.md` + Conventional Commits |

## Bus-factor note

Single-maintainer risk is an *accepted* entry in
`docs/security/risk-register.md` (R-14): the mitigation is
documentation (ADRs, REQUIREMENTS, runbooks) and a test suite that
acts as executable spec, so a successor could pick the project up
without oral history.

## Continuity — what a successor needs (TD-08)

Concrete handover checklist. Everything listed exists; none of it is
in anyone's head.

- **Code**: this repo (github.com/alesanfe/vnc-remote-secure). The
  ADR tree (`docs/decisions/`), REQUIREMENTS.md and the risk register
  are the "why"; `tests/` is the executable spec of the "what".
- **Release**: `docs/developer/releasing.md`. Tags must be SSH-signed
  and the signing key enrolled in `.github/allowed_signers` — the
  release workflow verifies it (TD-15). Successor must generate
  their own `gpg.format=ssh` key, replace the principal in
  `allowed_signers`, and tag with `git tag -s`.
- **Host**: production runs as `vnc-remote.service` (systemd, system
  slice) on the deployment host; daemons + pid bookkeeping under the
  runtime dir. `vnc-remote doctor` validates a fresh install.
- **Secrets**: operator credentials/secrets live in `.env` +
  `secrets/` on the host (gitignored, backup-covered by
  `vnc-remote backup`). Recovery codes exist for MFA lockout —
  `vnc-remote secrets recovery-codes`.
- **Verification**: `bash tests/run_tests.sh` + `vnc-remote doctor`
  on the host are the two acceptance gates for any successor.
- **Domains/certs**: TLS is managed per `docs/` install guides;
  DuckDNS or the configured provider owns the hostname.
- **Where to start reading**: `AGENTS.md` (operational guide written
  for agents and contributors) → `docs/ARCHITECTURE.md` →
  `docs/TECH_DEBT.md` (what is knowingly owed).
