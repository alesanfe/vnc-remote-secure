# ADR 0015: noVNC autologin via injected webutil.js defaults

## Status
Accepted

## Context
Opening the desktop from the portal always stopped at noVNC's
credentials dialog — a second password prompt after the user had
already authenticated to the portal. The RFB password could not be
placed in the URL (`vnc.html?password=...`) because it would leak
into browser history, referers and access logs.

## Decision
`services/novnc.py` serves `app/webutil.js` with the credentials
injected as `getConfigVar` **defaults** (`autoconnect`, `password`,
plus `compression`/`resize`/`reconnect` tuning). noVNC resolves
settings hash → query → default, so explicit URL parameters still
override the injection. The secret exists only inside the served
script body, which is delivered exclusively to sessions that already
passed the auth gateway — the same users who can fully control the
desktop anyway. If the vendored `webutil.js` anchor line drifts, the
patch skips itself with a loud warning instead of serving a broken
file.

## Alternatives Considered
- **URL parameter injection**: leaks the secret into history/referer/
  logs — rejected.
- **VNC security type "None"**: removes RFB authentication entirely;
  the direct RFB port and websockify bridge would accept any loopback
  connection with no credential at all — rejected as defence-in-depth
  regression.
- **Per-session rotating VNC passwords**: strongest model but
  requires reconfiguring/restarting the RFB server per share session —
  significant complexity for a marginal gain given the threat model
  (loopback-only RFB, authenticated script delivery).

## Consequences
- The RFB password is exposed to any authenticated session —
  including ephemeral share-link guests — in readable JavaScript.
  Accepted because guests are already granted desktop control by
  design, and the RFB port (`5900`+ displays) plus the websockify
  bridge are loopback-only: the credential is not usable from the
  network without first passing the gateway.
- The residual risk is a guest copying the password and using it
  *after revocation* — mitigated because revocation closes the WS
  transport itself (registry), and the RFB channel is unreachable
  without a valid session.

## Risks
- A future change binding the RFB port or websockify to a non-loopback
  interface would silently promote this accepted risk into a real
  exposure — the bind-address controls (ADR-002) and `doctor` checks
  are the guardrail.
