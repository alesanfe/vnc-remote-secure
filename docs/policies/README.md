# Policies

The project's explicit policies — one page, one section each, so a
reader can answer "what is the rule for X?" without archaeology.

## Versioning (SemVer)

- Package version lives **only** in `pyproject.toml`; every consumer
  reads it dynamically (`AGENTS.md` — version management). Format-required
  static copies (`VncRemote.psd1`, Pester assertions) are bumped at release
  time and drift is gated by `tests/unit/core/test_version_consistency.py`.
- SemVer: breaking API/CLI/config changes → major; features → minor;
  fixes/patches → patch. `/api/v1/*` is the contract — a path change
  that breaks consumers is major.
- **SemVer during 0.x** (GOV-004, decided 2026-12-06): per SemVer §4 the
  public API is unstable before 1.0, but this project still applies
  discipline — breaking changes go in **minor** releases (never patch),
  are marked `**BREAKING**` in `CHANGELOG.md`, and carry a migration
  note. Patch releases during 0.x contain fixes only.
- **Next release: v0.3.0** — the accumulated `Unreleased` set contains
  two breaking changes (legacy `?session=` share-link removal, Flask
  `vnc_session` cookie rename) plus features, so it cannot be 0.2.1.
  See `docs/project/backlog-1.0.md` for the milestone gates.
- Deprecation (§41 of the maturity model): announce in
  `CHANGELOG.md` + one release with a warning → remove next minor.
  Completed example: legacy `GET /?session=<token>` links (announced,
  then removed).

## Compatibility & support matrix

| Surface | Supported |
|---|---|
| Server OS | Linux (systemd), Windows 10/11 |
| Runtime | Python versions in the CI matrix |
| Client | any modern browser (ES2020+) |
| RFB | TigerVNC (Linux), UltraVNC (Windows) |
| API | `/api/v1/*` only — legacy `openapi-legacy.yaml` is archived |
| Config | `config.schema.json` + `vnc-remote config migrate` |

End of support for a platform/Python version is announced one minor
release ahead in `CHANGELOG.md`.

## Support policy (GOV-007, 2026-12-06)

- **0.x support**: only the latest minor release receives fixes; the
  previous minor gets security fixes for 90 days after supersession.
- **1.0.x support** (commitment once 1.0 ships): the latest minor line
  receives bugfixes; security patches are backported to the previous
  minor for 6 months. No feature backports — patch releases are fixes
  only (`v1.0.1` rule in RELEASE-006).
- **Python**: versions in the CI matrix (3.11–3.13); older interpreters
  are unsupported even if the code happens to run.
- **Distributions**: Debian 12, Ubuntu 22.04/24.04, Raspberry Pi OS
  64-bit. Others are best-effort. Architectures: amd64 + arm64; armhf is
  explicitly **not** supported.
- **Browsers**: Firefox ESR + stable, Chromium/Chrome stable. Edge only
  once validated in the compatibility matrix (PKG-009).
- **Windows**: server-side scope is local/LAN per README — experimental,
  not contractual; it is not part of the 1.0 support commitment unless
  PKG-009 validates the full install/upgrade suite.
- **Modified installations**: deployments with hand-edited source or
  nonstandard service layouts are supported on a best-effort basis;
  support may require reproducing on a stock install first.
- **External components** (Authelia, LLDAP, nginx, TigerVNC, UltraVNC):
  the project owns correct *integration* and documents the reference
  deployment (ADM-006); upstream bugs, their configuration beyond the
  documented reference, and their hardening remain the operator's
  responsibility.

## Dependencies

- Declared only in `pyproject.toml` / `frontend/package.json`.
- New deps: ≥7 days old, pinned or bounded, license-checked
  (`third_party/licenses/`).
- Security updates: Dependabot (weekly, grouped); pip-audit gate in
  CI; Trivy weekly.
- Actions in workflows are SHA-pinned.

## Secrets

- Never in git (gitleaks + detect-secrets CI; `.gitignore` covers
  `*.pem/*.key/.env/data/ssl/`).
- Rotation: `vnc-remote secrets rotate` (signing + stored secrets);
  procedure in `runbook/recovery.md`.
- Exposure procedure: `runbook/incident-response.md` §2.
- No shared credentials; operator store holds individuals.

## Backups & retention

- `vnc-remote backup` before every upgrade; scheduled backups per
  `recovery.md`; retention of recordings/audit in
  `user-guide/privacy-retention.md`.
- RPO ≤ 24 h / RTO ≤ 4 h / rollback ≤ 15 min (`runbook/slo.md`).

## Incidents & disclosure

- Severities S1–S4 and procedure: `runbook/incident-response.md`.
- Vulnerability intake: `SECURITY.md` + `/.well-known/security.txt`;
  ack ≤ 72 h, public fix ≤ 60 days.
- Postmortem: `runbook/postmortem-template.md`.

## Contributions & review

- `CONTRIBUTING.md` + Conventional Commits + PR template.
- Reviewer checklist: `developer/code-review-checklist.md`.
- Comment classes: blocker / important / suggestion / question / nit.

## Exceptions

A control can be waived only with: the reason in writing, an expiry
or review date, and an entry in `security/risk-register.md`.
Examples today: VNC DES (protocol-bound, R-01), audit tampering by a
root attacker (R-07), single-maintainer bus factor (R-14).

## Data & privacy

- Minimal telemetry: none leaves the host by default; alerts go only
  to operator-configured channels.
- Privacy & retention: `user-guide/privacy-retention.md`.
