# ADR 0014: Dedicated restricted users for remote surfaces (Linux)

## Status
Accepted

## Context
On Linux the graphical VNC desktop and every web-terminal command
historically executed as the **service owner** (the operator's own
login account). A compromised session — or a malicious share-link
guest reaching the terminal — inherited the operator's full home
directory, SSH keys, browser cookies, cloud credentials and sudo
rights. The blast radius of a remote-access breach was the entire
user account.

## Decision
Run every remote surface as a **dedicated, unprivileged, restricted
account** distinct from the operator:

- **Desktop**: `VNC_DESKTOP_USER` (deployment: `vnc-desktop`). The
  adapter spawns `tigervncserver` via `sudo -n -u <user>` with
  `HOME` pointed at the isolated account. The VNC DES password is
  piped through a `TemporaryFile` on stdin — written by the
  privileged wrapper into the isolated user's own `~/.vnc/passwd`,
  so no shared secret file needs cross-user permissions. The
  isolated home is seeded with a *copy* of the operator's desktop
  configuration (`.config`, `.gtkrc-2.0`, icons, fonts, xstartup)
  excluding secret-bearing entries (chromium profile, Bitwarden,
  kdeconnect keys, agent state), so the desktop looks identical
  while sharing nothing writable.
- **Terminal**: `WEBTERM_USER` (deployment: `vnc-term`). As root the
  drop uses `setpriv`/`runuser`; as an unprivileged service account
  the only privilege boundary is `sudo -n -u` with a scoped NOPASSWD
  sudoers rule naming caller and target — probed once and cached
  (`_sudo_user_prefix`), falling back to the bubblewrap filesystem
  sandbox when no drop mechanism exists. The shell starts in the
  drop user's own home.
- Sudoers entries are **downgrade-only**: they permit executing as
  the restricted user, never the reverse; the restricted accounts
  cannot sudo anywhere themselves.

## Alternatives Considered
- **Temporary user per session** (the original `TEMP_USER` model):
  account creation/deletion churn, inconsistent desktop state across
  sessions, and the user is created late (after services start) —
  kept for compatibility but superseded as the isolation boundary.
- **Containers/VMs per session**: strong isolation but far too heavy
  for a Raspberry Pi and incompatible with capturing the host's real
  desktop session.
- **Bubblewrap only**: confines the filesystem view but not
  uid-level privilege (signals, ptrace-scope, IPC); kept as the
  fallback layer, not the primary boundary.

## Consequences
- The desktop is a *sandbox clone*: it has the operator's look and
  feel but not their files, browser profile or ssh keys. Users must
  understand files created in the VNC session live in the isolated
  home, not the operator's.
- Alesanfe's own processes cannot even signal the isolated
  session's processes (verified: `pkill` from the operator fails
  against `vnc-desktop` processes) — isolation is bidirectional.
- Remote surfaces can still *read* world-readable parts of the
  operator home (`0755`); closing that requires `chmod 750` on the
  home, deferred because several docker bind-mounts read it.
- Windows has the equivalent AppContainer isolation (see
  `platform/windows/sandbox.py`); this ADR covers the Linux side.

## Risks
- A misconfigured sudoers rule (too broad) silently widens the
  boundary — mitigated by documenting exact runas specs and the
  `sudo -n` fast-fail probe warning at startup.
- If `VNC_DESKTOP_USER`/`WEBTERM_USER` are unset the services fall
  back to running as the service owner — the unsafe default is
  discoverable in `doctor` output and logs.
