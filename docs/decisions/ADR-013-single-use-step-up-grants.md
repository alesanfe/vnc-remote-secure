# ADR 0013: Single-use step-up grants bound to operation, resource and session

## Status
Accepted

## Context
Step-up authentication (AAL2) originally measured *recency*: any
credential verification refreshed a per-user timestamp, and sensitive
operations were allowed while that timestamp was younger than a TTL.
Two defects emerged:

1. **Recency never expired in practice** — resolving an operator
   session cookie on ordinary requests re-stamped the clock, so any
   active session was permanently "fresh" and step-up gates were
   vacuous.
2. **A fresh authentication is a blank cheque** — within the recency
   window *every* sensitive operation was unlocked, so one XSS or
   CSRF bypass inside the window could perform any gated action, not
   the one the operator just re-authenticated for.

Additionally the MFA flag in the auth-policy context was stamped
whenever a `totp` field was *present*, even with MFA disabled or the
code invalid — a dishonest AAL2.

## Decision
Replace the recency model for destructive operations with
**single-use grants** (`security/step_up_auth.py`):

- `POST /api/v1/step-up` verifies the password **and** the enrolled
  TOTP factor (`_verify_step_up_factor` tri-states
  verified/skipped/failed; AAL2 is stamped only on `verified`), then
  mints a grant keyed by `(username, operation, resource)` carrying
  a random nonce and the caller's session id, with a 120 s backend
  TTL.
- Operations declared `authentication_policy="stepup-bound"` in the
  catalog (e.g. `open_terminal`) call `consume_step_up(...)`, which
  atomically claims the nonce through the shared-state backend
  (`set_if_absent` in the consumed namespace) before deleting the
  grant — a racing second consumer loses.
- `record_auth_time` fires **only** on credential-verification paths
  (login, passkey, step-up, fresh Basic auth) — never on session
  resolution, so ordinary activity cannot extend the window.
- The grant lifecycle is observable:
  `stepup_grants_created/consumed/denied_total` counters with denial
  reasons (`no_backend`, `no_grant`, `sid_mismatch`,
  `already_consumed`, `error`).

## Alternatives Considered
- **Pure recency window** (the old model): simpler, but a window is
  inherently reusable — fails the "one re-auth, one action"
  principle of AAL2 step-up.
- **Re-prompting the password inline per operation**: strongest
  binding, but terrible UX for wizards and impossible for the
  WebSocket upgrade flow, which has no interactive channel at open
  time.
- **Server-side session flag "stepped-up"**: equivalent to the
  recency window with extra state — same blank-cheque weakness.

## Consequences
- Every destructive or shell-opening action needs its own step-up
  ceremony; the frontend binds the dialog to the catalog operation
  (`operationId`) and resource so the grant matches exactly what the
  operator confirmed.
- Grants are worthless to an attacker in another session (sid
  binding), after 120 s (TTL), or after first use (nonce claim).
- Legacy recency-only behaviour remains for `stepup` (non-bound)
  operations during migration; new sensitive operations should be
  declared `stepup-bound`.

## Risks
- If the shared-state backend degrades to per-process memory,
  single-use enforcement weakens across processes — mitigated by the
  `vnc_remote_shared_state_degraded` gauge and fail-closed consume
  (`no_backend` denial).
- A miswired frontend (wrong `operationId`) produces denials, not
  silent bypasses — safe direction, but worth covering in e2e.
