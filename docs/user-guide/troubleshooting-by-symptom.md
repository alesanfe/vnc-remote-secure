# Troubleshooting by symptom (DOC-005)

Entry point organized by what you observe, not by component. Each
entry: probable causes → diagnostic commands → expected results →
safe action → destructive action (marked) → escalation. Component
detail lives in the runbooks linked per entry.

First move for almost everything:

```bash
vnc-remote doctor --json    # structured diagnosis, machine-readable
vnc-remote status           # service states
```

---

## "La interfaz no abre" (browser can't reach anything)

**Probable causes**: services down; nginx down/misconfigured; DNS not
resolving; TLS certificate invalid (browser refuses silently-ish);
firewall.

**Diagnose**:
```bash
vnc-remote status                     # are core services RUNNING?
ss -tlnp | grep -E '443|8080'         # anything listening?
curl -vk https://127.0.0.1/ 2>&1 | head   # loopback works?
```
**Expected**: status shows vnc/terminal/novnc/landing RUNNING; 443
listening; loopback curl reaches nginx even if the cert is self-signed.

**Safe action**: `vnc-remote restart` — idempotent, non-destructive.
**Destructive**: reinstalling nginx config — only after capturing
`nginx -t` output and the current config.
**Escalate**: collect `vnc-remote doctor --json` + `journalctl -u
vnc-remote --since today` before touching anything else.
→ details: docs/runbook/novnc-terminal-failure.md

## "La interfaz abre pero no puedo iniciar sesión"

**Probable causes**: wrong credentials; operator disabled; rate
limiting after repeated failures; session backend (sqlite) locked or
corrupt; MFA clock skew.

**Diagnose**:
```bash
vnc-remote operator list              # does the operator exist / enabled?
vnc-remote status                     # shared-state dependent services up?
tail -50 /var/log/vnc-remote-secure/audit.jsonl  # auth failure events
```
**Expected**: operator listed as enabled; audit shows
`auth.failure` events with rate-limit or bad-credential detail.

**Safe action**: wait out the rate limit (15 min default); verify
credentials; reset the operator password from CLI:
`vnc-remote operator passwd <name>` (requires host access —
this is the designed emergency path).
**Destructive**: deleting/recreating the operator — you lose their
session history correlation; never the first move.
**Escalate**: audit chain excerpt + doctor JSON.

## "El login funciona pero el escritorio no conecta"

**Probable causes**: Xvnc dead or blacklisted-driver mismatch
(see below); websockify bridge down; ephemeral session expired;
desktop user session broken.

**Diagnose**:
```bash
vnc-remote status          # vnc service state specifically
pgrep -af tigervnc         # is the X server alive?
```
**Expected**: vnc RUNNING; tigervncserver process present.

**Safe action**: `vnc-remote restart` — the dependency matrix restarts
vnc before its dependents.
**Known gotcha**: TigerVNC versions can be broken by distribution
updates — docs/runbook/vnc-failure.md carries the blacklist lesson.
**Destructive**: killing the desktop user's session processes by hand
— orphans accumulate; use the service manager.
→ details: docs/runbook/vnc-failure.md

## "El escritorio funciona pero la terminal no"

**Diagnose**: `vnc-remote status` — terminal service state; browser
console for the WebSocket error.
**Probable causes**: terminal service down; WS auth rejected (session
expired — re-login); reverse proxy buffering/upgrade misconfigured.
**Safe action**: restart; re-login to refresh the session.
→ details: docs/runbook/novnc-terminal-failure.md

## "Recibo 401"

**Meaning**: unauthenticated — no valid session. **Not** a permission
problem.
**Causes**: session expired (default TTL); cookie not sent (cross-site
or domain mismatch); clock skew.
**Safe action**: log in again. If it recurs immediately, check the
browser actually stores the cookie (no third-party-cookie blocking
on the domain).

## "Recibo 403"

**Meaning**: authenticated but not authorized — your operator lacks
the permission, or the operation needs step-up.
**Safe action**: check required permission in the parity matrix
(docs/api/parity-matrix.md); step-up when the UI offers it; ask an
admin operator to grant the role.

## "Recibo 502/504"

**Meaning**: nginx can't reach the backend service.
**Diagnose**: `vnc-remote status` — backend down or crash-looping;
`journalctl -u vnc-remote -n 100`.
**Safe action**: `vnc-remote restart`. If crash-looping, the watchdog
already throttles — read the logs before restarting again.

## "El certificado no es válido"

→ full decision tree: docs/runbook/certificates.md
**Quick**: self-signed deployments require a browser exception or
installed CA — this is expected, not a defect. Let's Encrypt failures:
check DNS propagation and port 80 reachability first.

## "El backup falla"

**Diagnose**: run `vnc-remote backup` manually — the error is specific:
disk space, encryption failure, nothing-to-backup, profile refusal.
**Expected**: encrypted backup requires `BACKUP_PASSWORD` in .env or
explicit plaintext opt-out in hardened profiles.
**Safe action**: free space (docs/runbook/disk-full.md); fix the
password; never disable encryption silently to make it pass.
→ details: docs/runbook/backup.md

## "El restore falla"

**Common**: format/corruption errors now surface precisely (deep
verify): `vnc-remote verify backup <file>` before any restore.
**Never destructive-first**: restore overwrites live config — verify
first, dry-run second, restore third.

## "La actualización se interrumpió"

**Diagnose**: `vnc-remote doctor` — detects the interrupted-upgrade
marker and prints the recovery hint.
**Safe action**: `vnc-remote upgrade --rollback` returns to the
previous version exactly (drill-verified). Then retry the upgrade.

## "El servicio se reinicia continuamente"

**Meaning**: crash-loop — systemd StartLimit and the internal backoff
are protecting you; the cause is in the logs, not in the restart.
**Diagnose**: `journalctl -u vnc-remote --since "10 min ago"`.
**Do NOT**: disable the restart limits to "fix" it — flapping forever
hides real faults.

## "El disco está lleno"

→ full runbook: docs/runbook/disk-full.md — including the invariant:
never delete the last remaining backup to free space.

---

## Evidence collection for escalation

```bash
vnc-remote doctor --json > doctor.json
vnc-remote status --json > status.json
journalctl -u vnc-remote --since today > service.log
ls -la backups/ run/ > tree.txt
```
Attach these four to any report — they cover 90% of diagnosis without
needing interactive access.
