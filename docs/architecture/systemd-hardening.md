# Systemd hardening evaluation (HARD-001/002/003)

Per-directive evaluation of the packaged unit
(`native/linux/systemd/vnc-remote.service`). Workload: the service
manager spawns Python services (FastAPI/uvicorn), the TigerVNC
desktop session, and websockify; the desktop may run as an isolated
user via `sudo -n -u $VNC_DESKTOP_USER`.

## The central tension (finding H-1)

`NoNewPrivileges=true` — present in the packaged unit — neutralizes
the setuid bit of `sudo`. The desktop-isolation feature
(`VNC_DESKTOP_USER`) requires sudo to drop into the unprivileged
desktop user. **Both cannot be true at once**: a packaged install
that configures desktop isolation silently breaks, because the
hardening kills the very mechanism the isolation relies on.
Production evidence: the live deployment's custom unit carries no
NoNewPrivileges, and `sudo -n -u vnc-desktop` works there.

Resolution direction (decision pending — ADR candidate): the correct
architecture is a **multi-unit design** where systemd itself starts
`vnc-remote-desktop.service` as the desktop user directly, making
sudo unnecessary; then NoNewPrivileges becomes compatible with full
isolation. Until that refactor lands, the unit keeps
`NoNewPrivileges=true` because installs that do NOT configure
`VNC_DESKTOP_USER` are unaffected, and a failing sudo is loud
(the desktop never starts, doctor flags it) rather than silently
insecure. Deployments needing isolation today must either drop the
directive via a unit override or accept the service-user desktop.

`RestrictSUIDSGID=true` is **rejected** for the same reason — it
breaks sudo even when NoNewPrivileges is dropped in an override.

## Directives applied (safe for this workload)

| Directive | Why safe |
|---|---|
| ProtectKernelTunables=true | no /proc/sys or /sys writes needed |
| ProtectKernelModules=true | no module loading (uinput, when used, is host setup) |
| ProtectKernelLogs=true | no kernel log access needed |
| ProtectControlGroups=true | no cgroup writes needed |
| ProtectClock=true | no clock setting needed |
| LockPersonality=true | no personality(2) changes needed |
| RestrictNamespaces=true | no namespace creation in any child (Xvnc, python, websockify) |
| MemoryDenyWriteExecute=true | no JIT anywhere: C binary (Xvnc) + CPython both use non-exec data pages |

## Directives rejected or deferred (documented exceptions)

| Directive | Reason |
|---|---|
| RestrictSUIDSGID | breaks `sudo -u` desktop isolation mechanism (finding H-1) |
| NoNewPrivileges | already present; incompatible with desktop isolation — see H-1 |
| SystemCallFilter=@system-service | deferred to host drill: Xvnc's full syscall surface on Pi is unmeasured; a wrong filter kills the desktop with SIGSYS at runtime, not at boot. Validation path: apply via override at next maintenance window, exercise desktop+terminal+websockify, keep or revert |
| RestrictAddressFamilies | deferred same way: headless Xvnc plausibly needs only unix/inet/inet6/netlink, but netlink use is unverified |
| PrivateDevices | deferred: PTY allocation for the terminal service must be validated (devpts interaction) |
| ProtectProc/ProcSubset | deferred: the manager inspects /proc of its children — needs analysis |

## HARD-003 resource limits (measured baseline 2026-12-07, Pi 5 8GB)

Production cgroup measurement (read-only):
`MemoryCurrent=261.5MB`, `TasksCurrent=249`, manager open FDs ~6-64
per process, python fleet ~110MB across 6 processes, Xvnc desktop
session ~150MB.

Limits set as **leak tripwires, not sizing targets** — headroom ~3x:

| Limit | Value | Derivation |
|---|---|---|
| MemoryMax | 1G | 262MB baseline × ~3.8 — growth beyond this is a leak, restart is correct |
| TasksMax | 512 | 249 baseline × 2 — fork-bomb/runaway cap |
| LimitNOFILE | 1024 | observed peak allocation 512; actual usage <100 |

These are starting values: RC-004 performance baseline may revise
them. A limit that fires under legitimate load is worse than no
limit — if MemoryMax trips in the field, measure first, then raise
with justification here.

## HARD-001 privilege audit

- Packaged install: dedicated `vnc-remote` system user + group ✓,
  data/log/run separated under /var ✓, config under /etc ✓.
- Desktop isolation: optional `VNC_DESKTOP_USER` — restricted user
  with no access to secrets (see adapter.py spawn path).
- Root-requiring operations: install/uninstall, systemd unit
  management, nginx config, firewall, certbot — all install-time or
  host-admin operations, never runtime service operations.
- **Deployment delta (this host)**: production runs a custom
  repo-deployment unit as `User=alesanfe` with none of these
  directives — a maintainer choice for the dev-style deployment.
  End-user installs via the package get the hardened unit.
