# Roadmap

This document describes the planned direction for VNC Remote Secure.
Dates are indicative and may change based on priorities and feedback.

**Last reviewed: 2026-12-06** (GOV-002). The executable 1.0 program —
epics, tasks, priorities, gates and evidence requirements — lives in
`docs/project/backlog-1.0.md`; the as-is capability baseline in
`docs/project/current-capabilities.md`. This file stays the high-level
public summary; the backlog is the operational source of truth.

## Status Legend

- ✅ Done
- 🔄 In progress
- 📋 Planned
- 💡 Under consideration
- ❌ Intentionally omitted

---

## v0.1.0 — Foundation

- ✅ Modular Bash architecture (`src/lib/` with 6 categories)
- ✅ noVNC desktop access via browser
- ✅ Web terminal (Tornado + xterm.js on both platforms; ttyd remains
  an optional alternative binary)
- ✅ SSL/TLS with self-signed or Let's Encrypt certificates
- ✅ Duck DNS dynamic DNS integration (cross-platform)
- ✅ Health monitoring dashboard
- ✅ Landing page portal
- ✅ Temporary user isolation (Linux and Windows)
- ✅ Rate limiting and Fail2ban support
- ✅ Session recording — mini RFB client (`core/rfb_capture.py`)
  captures screenshots and records sessions to `.vrsrec`; managed via
  `/api/v1/recordings*` and the admin SPA `Recordings` page
  (`RECORDING_ENABLED` env flag was dropped — recording is
  an on-demand operation, not an always-on service)
- ✅ Backup and restore scripts
- ✅ Docker packaging (`packaging/docker/Dockerfile` +
  `compose.integration.yml` for CI)
- ✅ Test pyramid (Python unit/integration/e2e/security + Pester +
  Playwright; the legacy Bats suites were removed with the Bash stack)
- ✅ CI/CD pipeline (lint, test, build, multi-arch)
- ✅ Pre-commit hooks (shellcheck, shfmt, ruff, black, yamllint)
- ✅ Professional documentation (README, CONTRIBUTING, SECURITY, CHANGELOG)
- ✅ Windows local/LAN support (UltraVNC + Python stack)
- ✅ Audio streaming over WebSocket (server → client, ffmpeg capture)
- ✅ Gamepad forwarding over WebSocket (client → server, HTML5 Gamepad API)
- ✅ Systemd service units with hardening
- ✅ Full uninstaller (reversible installation)
- ✅ CLI tool (`vnc-remote` command)
- ✅ Architecture Decision Records (ADRs)

## v0.2.0 — Security Hardening (current)

- ✅ Threat model documentation in SECURITY.md
- ✅ Gitleaks secret scanning in CI
- ✅ Trivy container image scanning in CI
- ✅ OpenSSF Scorecard integration
- ✅ Central authentication gateway with MFA/TOTP
- ✅ Per-action WebSocket authorization
- ✅ Ephemeral sessions with revocation
- ✅ Security profiles (Zero Trust naming)
- ✅ Blocking posture controls (not just scoring)
- ✅ Adversarial security tests (14 tests)
- ✅ Backend bind enforcement (127.0.0.1 only)
- ✅ Windows restricted runtime user — account + ACLs provisioned, and
  VNC/terminal processes run inside dedicated AppContainers
  (`VncRemoteSecure.VncServer` / `VncRemoteSecure.Terminal`,
  `VNC_WINDOWS_SANDBOX` / `TERMINAL_WINDOWS_SANDBOX`; ADR-0007)
- ✅ TLS cipher validation tests
- ✅ HTTP security headers (HSTS, CSP, X-Frame-Options, etc.)
- ✅ Structured audit logging (JSON, tamper-evident chain)
- ✅ Secret file permissions validation
- ✅ Prometheus metrics export
- ✅ API documentation (OpenAPI 3.0)
- ✅ Monitoring runbook

## v0.3.0 — Reliability

- ✅ Idempotency tests (run setup twice, verify no duplication)
- ✅ ~~Bats testing framework for Bash unit tests~~ — superseded: the
  Bash stack was removed; tests are now pytest + Pester
- ✅ CI matrix: Ubuntu 22.04/24.04 + Windows (Python 3.11–3.13),
  Debian 12 via `debian:12` container job. Raspberry Pi OS arm64 has
  no hosted runner — the production Pi deployment is the arm64
  canary (adding a self-hosted runner is an infra decision, not a
  workflow change)
- ✅ Automated backup verification (`verify backup` decrypt + CRC +
  per-file sha256 manifest checksums v2, weekly cron); retention
  policy `BACKUP_KEEP_COUNT`/`BACKUP_KEEP_DAYS` that never deletes
  the last valid restore point
- ✅ Automated restore testing (`verify backup --deep` / `POST
  /backups/verify {deep}` — extracts through the validated restore
  path and checks manifest version, `.env` syntax, PEM certs/keys
  and JSON members; failing members reported by name only)
- ✅ Centralized error handling with structured output
- ✅ Service health check integration with systemd — native sd_notify
  watchdog pings, canonical health semantics, WatchdogSec/StartLimit
  in the unit template (`2381363`); watchdog dependency matrix with
  exponential backoff (`c76adf8`); selective deploy (`d4c3e33`);
  canonical status states + operational block (`5c27da1`, `9cccf05`)
- ✅ Per-service watchdog with auto-restart + alerting
  (`service_manager.watchdog_tick`, `HEALTHCHECK_INTERVAL`,
  `AUTO_RESTART`)

## v0.4.0 — Features

- ✅ Installation profiles (`SECURITY_PROFILE=development|trusted-lan|private-overlay|public-hardened`)
- ✅ Session management with TTL (`session create --expires 2h`, `session revoke`)
- ✅ Admin dashboard — React SPA console (`frontend/`, served by the
  landing service) covering overview, operators, sessions, backups,
  recordings, config, security, audit. **Residual**: parity/completeness
  audit against CLI/API matrix is v0.4 scope (ADM-001/ADM-002)
- ✅ Prometheus metrics export
- ✅ Alert integration (`monitoring/alerts.py`: Discord webhook,
  generic JSON webhook, SMTP email — on start failure / watchdog events)
- 📋 DNS provider abstraction (DuckDNS, Cloudflare, manual, self-signed)
- ❌ `make demo` target — intentionally omitted: `docker-*`/`demo`
  make targets are out of scope (`Makefile`); container packaging
  remains under `packaging/docker/` for CI integration only
- ✅ API documentation (OpenAPI) for health endpoints

## v0.5.0 — Distribution

- 💡 .deb package for Debian/Ubuntu
- 💡 Ansible playbook for automated deployment
- 💡 GitHub Releases with checksums and artifacts
- 💡 Compatibility matrix (tested platforms/versions)
- ✅ Migration guide between versions

## Path to v1.0.0 — milestone plan (2026-12 revision)

The detailed executable backlog (epics GOV/REL/ADM/PKG/SEC/DR/OPS/OBS/QA/
DOC/UX/A11Y/FREEZE/RC/RELEASE, priorities P0–P3, per-milestone gates) is
`docs/project/backlog-1.0.md`. Summary:

- **v0.3.0 — Reliability**: systemd health integration, watchdog hardening,
  selective service deployment, VNC/terminal/nginx regression closure,
  doctor/status stabilization, backup-verify-restore evidence,
  upgrade+rollback 0.2→0.3. *Gate: zero P0/P1 regressions, signed tag.*
- **v0.4.0 — Administration**: CLI/API/UI parity matrix, React console audit,
  OpenAPI as enforced contract, shared error model, DNS provider abstraction,
  Authelia forward-auth reference deployment, API/CLI compatibility policies.
- **v0.5.0 — Distribution**: .deb (amd64+arm64), reproducible tarball,
  Ansible role, unattended install/upgrade, frontend reproducible build,
  compatibility matrix, clean-host install E2E.
- **v0.6.0 — Security**: formal threat model refresh, external audit
  (TD-17 closure), findings remediation + retest, supply-chain verification.
  *Gate: zero critical/high open.*
- **v0.7.0 — Operations**: SLO/RTO/RPO measured, disaster drills on clean
  hosts, runbooks validated, structured logging, metrics + alerts end-to-end,
  coverage ramp toward 85%.
- **v0.8.0 — Documentation/UX**: versioned docs site, installation/admin/
  security/troubleshooting guides, first-access and long-operation UX,
  WCAG 2.1 AA basics.
- **v0.9.0/RC — Freeze**: contract inventory frozen (API, CLI, env, backup,
  shared-state, audit, .vrsrec formats), upgrade matrix from two minors,
  soak ≥24h, chaos/fault injection, bug bar zero P0/P1.
- **v1.0.0 — Production Ready**: Go/No-Go review, clean-host validation of
  the shipped artifact, signed tag, post-release vigilance window.

### v1.0.0 hard requirements (already met ✓ / pending 💡)

- 💡 Full security audit (external) — **the critical-path blocker (TD-17)**
- ✅ Performance benchmarks — storage internals (`tools/perf_benchmark.py`,
  posture-assessment-2026-11-27 Pass 23) + service-level HTTP latency
  vs SLO (`tools/http_benchmark.py`, `docs/reports/benchmark-2026-12-04.md`)
- ✅ Load testing — 10×50 concurrent pass on the live landing service:
  701 req/s, p95 21.9 ms, 0 errors (`benchmark-2026-12-04.md`)
- 💡 Documentation site (MkDocs or Docusaurus)
- ✅ API documentation for health endpoint
- ✅ Monitoring runbook
- 💡 Disaster recovery procedures — drills defined + first drill passed
  (D2, 2026-11-27); clean-host restore drill still owed

## Beyond 1.0 — Under consideration

Gaps identified against comparable self-hosted remote-access tools
(RustDesk, MeshCentral, Apache Guacamole, DWService, Sunshine,
Kasm). Each needs its own design discussion before being scheduled:

- 💡 NAT traversal / relay mode — today the host needs port-forwarding,
  VPN, or SSH tunnel (documented pattern). **Every** comparable tool
  ships an answer here: RustDesk/MeshCentral run rendezvous+relay
  servers, DWService agents dial *out* to relay nodes (zero firewall
  changes). This is the largest functional gap — a self-hosted relay
  (WebSocket tunnel out to a small VPS) fits the architecture better
  than P2P/STUN and preserves the current trust model.
- 💡 SSO integration (OIDC / LDAP / SAML) — operator accounts are local
  only; enterprise IdP support is absent.
- 💡 Multi-host management — single-host by design; a fleet dashboard is
  a different product shape (agents + central console).
- 💡 Multi-monitor support in the noVNC surface.
- 💡 RDP backend — VNC-only today (VNC DES is a protocol limitation);
  RDP would improve Windows parity.
- 💡 Low-latency video path — Sunshine/Moonlight stream GPU-encoded
  H.264/HEVC at interactive latency; raw RFB over WebSocket cannot
  match that for video/3D workloads. Optional WebRTC/H.264 pipeline
  would be a distinct transport, not a VNC patch.
- 💡 Mobile client — every competitor ships Android/iOS; VRS is
  browser-only (works on mobile browsers but without touch-optimised
  input or app-store presence).

---

## Guiding Principles

1. **Security first**: Every feature must be secure by default. Insecure defaults are bugs.
2. **Reversibility**: Every change the project makes must be undoable.
3. **Idempotency**: Running setup twice should produce the same result as running it once.
4. **Minimal privileges**: Services run with the least privileges needed.
5. **Evidence over claims**: Tests and CI prove that features work.
6. **Linux primary, Windows practical**: Linux/RPi is the production target. Windows is local/LAN.
7. **No secrets in code**: Credentials live in `.env` or secret files, never in the repository.
