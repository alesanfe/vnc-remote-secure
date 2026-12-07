# UX & accessibility audit (UX-001..005, A11Y-001) — 2026-12-07

Static evidence audit against the backlog checklists. Status:
**met** (verified in code) / **partial** / **gap** (ledger-tracked).

## UX-001 — first access — **gap (the real one)**

No setup wizard exists (`src/pages/` has no Setup/FirstRun surface).
Current reality: installation is CLI-driven, `.env` holds generated
credentials, the admin reads them from the host. Assessment against
the checklist:

- No universal default credentials — **met** (validate_password
  rejects defaults; doctor flags weak ones).
- Incomplete-setup detection — **partial** (doctor detects missing
  config, but the UI has no setup-incomplete state).
- Guided first-run flow in UI — **gap**. Honest scoping: the
  checklist items (DNS/TLS explanation, connectivity verification,
  timezone, recovery-after-interruption) require a dedicated wizard
  surface. Sized as the largest remaining UI work before v0.8 gate.
  Interim mitigation: getting-started.md documents the CLI-first
  bootstrap; install prints next-steps.

## UX-002 — login/MFA/step-up — **mostly met**

- Error differentiation without user enumeration — **met** (generic
  invalid-credentials; test_backends auth coverage).
- Session-expiry explanation — **met** (SESSION_EXPIRED handling in
  LoginPage/RemoteConsole/PortalPage).
- Step-up contextual + duration indication — **met** (step-up grant
  bound to operation+resource, 120s TTL surfaced in the console).
- Active-session management — **met** (Sessions page + revoke).
- Logout visible — **met**.

## UX-003 — desktop flows — **met with one note**

noVNC handles connect/reconnect states; the RFB relay enforces
auth before proxying (e2e: unauthenticated upgrade rejected).
Infinite-reconnect avoidance lives in noVNC's own UI. Shared-desktop
indication: sessions are visible in the admin console — **partial**
for the in-desktop indicator item (noVNC upstream constraint).

## UX-004 — terminal — **met**

Reconnection handling present in TerminalPage; connection state
indicator present; keyboard navigation native to xterm.js.

## UX-005 — long operations — **met**

Job system: pending/running states, discrete progress, operation ID,
double-execution prevention (atomic claim), reload recovery (jobs
persist in shared state — the page reloads into live status),
sanitized detail. Jobs/JobDetail/Activity pages exist.
Cancel-safety: operations are not cancelable by design once claimed;
the UI explains state instead — matches the checklist's "explicación
si no puede cancelarse".

## A11Y-001 — **met with strongest evidence in the project**

axe-core sweeps every admin surface (`e2e/a11y.spec.ts`) with
serious+critical violations asserted empty — including the memory-
isolation pattern learned on the Pi (one context per route, renderer
exhaustion is indistinguishable from a real violation). 44 source
files carry aria-* attributes. Manual screen-reader pass on critical
flows remains a human checklist item for the RC period (recorded in
the ledger as blocked-external).

## Ledger disposition

| Item | State |
|---|---|
| UX-001 | pendiente — setup wizard surface (the v0.8-sized gap) |
| UX-002/003/004/005 | implementada-por-validar (evidence above; fine validation during RC e2e) |
| A11Y-001 | implementada-por-validar (axe automated green; manual SR pass pending RC) |
