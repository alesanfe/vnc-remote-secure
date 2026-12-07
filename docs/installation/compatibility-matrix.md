# Compatibility matrix (PKG-009)

What is tested where, and what that means for support claims. The
honest version: a cell is only ✅ when something automated or a
documented drill actually exercises it — aspiration is not support.

## Server platforms × Python

| Platform | Python 3.11 | 3.12 | 3.13 | Evidence |
|---|---|---|---|---|
| Debian 12 (bookworm) | ✅ | — | — | CI `debian:12` container job |
| Ubuntu 22.04 | ✅ | ✅ | — | CI matrix |
| Ubuntu 24.04 | ✅ | ✅ | ✅ | CI matrix |
| Raspberry Pi OS aarch64 | ✅ | — | — | **production canary** (this host) — continuous real evidence |
| Windows Server/Desktop | — | ✅ | ✅ | CI windows matrix (local/LAN scope) |

## Architecture support (PKG-002)

| Arch | Status | Notes |
|---|---|---|
| amd64 | ✅ supported | CI produces the artifacts |
| arm64 | ✅ supported | production canary is arm64; the .deb/tarball build on this host IS the arm64 evidence |
| armhf | ❌ excluded | TigerVNC + binary-wheel availability on 32-bit ARM is a support trap — a platform we cannot test is a platform we must not claim. Decided 2026-12-07: excluded, revisit only with real hardware evidence |

No x86-specific assumptions exist in the Python codebase (pure-python
plus wheels published for both arches); the frontend bundle is
arch-independent static assets.

## Artifact ↔ platform matrix

| Artifact | arch / python | Produced by |
|---|---|---|
| `.deb` | per-arch + per-cpython (binary wheels inside) | `scripts/release/build_deb.sh` on matching hosts/CI |
| offline tarball | per-arch + per-cpython | `scripts/release/build_tarball.sh` |
| wheel / sdist | pure-python, universal | `python -m build` anywhere |
| Windows installer | x64 | `packaging/windows/` |

## Upgrade compatibility

| From → To | Supported | Evidence |
|---|---|---|
| 0.2.x → 0.3.0 | ✅ | upgrade drill 12/12 (`scripts/maintenance/upgrade_drill.sh --full`) |
| 0.3.0 → 0.3.x patch | ✅ by policy | semver-0.x: patches never break |
| any → downgrade | ⚠️ rollback-only | rollback restores the exact recorded prior version; arbitrary downgrades are not supported |

## Client-side

Any OS with a modern browser — the client surface is the SPA +
noVNC + xterm.js. No client matrix is maintained because there is
nothing to install.
