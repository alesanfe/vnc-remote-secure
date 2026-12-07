# Installation guide (DOC-002)

The single entry point. Platform detail lives in the linked docs —
this is the decision-ordered path.

## Requirements

- Linux (Debian 12+ / Raspberry Pi OS) or Windows 10/11 — exact matrix:
  docs/installation/compatibility-matrix.md
- Raspberry Pi 4/5 recommended for the appliance use case; armhf is
  explicitly NOT supported (untestable platform is not claimable)
- Python 3.11+; the .deb bundles every Python dependency (offline-safe)

## Platform paths

| Path | When | Doc |
|---|---|---|
| .deb package | Debian/Raspberry Pi OS production install | `apt install ./vnc-remote-secure_*.deb` — postinst builds the venv from bundled wheels, offline-capable |
| Tarball | other Linux / custom prefix | reproducible-build proven (PKG-003) |
| Ansible | fleet/headless | packaging/ansible role + example inventory |
| Repo deployment | development/dogfooding | clone + `vnc-remote install` |
| Windows | Windows hosts | docs/installation/windows.md — limitations documented there |

## Architecture you are installing

Browser → nginx (TLS) → landing/auth-gateway → loopback services
(vnc/websockify/terminal/health). No service besides nginx listens on
non-loopback by default — verified by the network-exposure tests.
Optional: Authelia forward-auth as additive defense (never trusted
identity — docs/installation/forward-auth.md).

## Ports, DNS, TLS

- 443/tcp nginx; loopback-only service ports (8080 health optional)
- DNS: dynamic DNS updater plugin (duckdns/cloudflare/manual) —
  docs/installation/dns-providers.md
- TLS: certbot/Let's Encrypt or self-signed — decision tree in
  docs/runbook/certificates.md

## Post-install verification

```bash
vnc-remote doctor --json     # zero fail = healthy install
vnc-remote status            # core services RUNNING
```
Both must pass before the install is considered done. The install
test harness (scripts/maintenance/install_test.sh) automates exactly
this — 6/6 PASS on the reference platform.

## Unattended installation

The installer is non-interactive by design: every step journals, a
failed run is resumable by re-running (steps are idempotent), and
`uninstall` reverses it. No prompts ever — automation-safe.

## Uninstall

docs/installation/uninstall.md — the journal-driven reversal.

## Frequent installation errors

- PEP 668 externally-managed-environment on Debian 12+: use the .deb
  or a venv — never `--break-system-packages`
- armv7l (32-bit) Pis: unsupported, install will not be attempted
- Existing VNC server on :5900: the installer detects and guides

## Raspberry Pi notes

TigerVNC version blacklisting exists for a reason — a distribution
update once shipped a broken Xvnc; the platform module pins around it
(docs/runbook/vnc-failure.md carries the lesson).

## Windows limitations

docs/installation/windows.md — service-model differences, firewall
integration, no systemd; hardening differs per platform.
