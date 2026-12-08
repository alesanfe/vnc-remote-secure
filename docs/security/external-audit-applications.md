# External audit — application materials (SEC-023)

Investigated 2026-12-08. The project is **public, MIT-licensed, with
SECURITY.md** — eligible for free community audit programs. This file
holds ready-to-submit texts; the owner only needs to submit the forms.

## Option A — Patch the Planet (Calif / OpenAI-funded) — FREE, submit NOW

Free security audit of open-source projects: frontier models + human
researcher verifies every finding. No contract, no cost. Reports only
high/critical privately.

- URL: https://calif.io/patch-the-planet
- No age requirement found — submittable today.

**SUBMITTED 2026-12-08** — nomination sent via the official form
(formspree endpoint, HTTP 200) with the owner contact email from `.env`.
Next step: watch alex.0002002@gmail.com for confirmation/triage mail
(Formspree may send a first-use verification). Reports, if any, arrive
privately at that address.

Submission text:


Project: vnc-remote-secure
Repository: https://github.com/alesanfe/vnc-remote-secure
License: MIT

Secure browser-based remote access system (VNC/noVNC, web terminal,
session recording, ephemeral share links, operator console). Python
canonical architecture (~150k LOC incl. tests), React/TS SPA, deployed
on Raspberry Pi / Linux / Windows. Security-critical surfaces: auth
gateway, HMAC-signed sessions, step-up auth, SSRF-guarded webhooks,
audit chain (tamper-evident), encrypted backups, sandboxed terminal.

An audit preparation package is in-repo at docs/security/audit-package.md
(scope, threat model, endpoint inventory, reproducible env). v1.0.0
tagged 2026-12-08.


## Option B — HackerOne Community Edition — FREE, eligible 2027-01-07

Free bug-bounty platform for OSS. Requirements status:

| Requirement | Status |
|---|---|
| OSI license | MIT — yes |
| Active 3+ months | First commit 2026-10-07 — **eligible 2027-01-07** |
| SECURITY.md | yes |
| Link from project website | add when applying |
| <1 week initial response | owner commitment |

- Apply: https://www.hackerone.com/company/open-source-community
- Note: a bounty platform is a continuous channel, not a scheduled
  audit — complements rather than replaces Option A.

## Option C — Freelance pentester (paid, fastest scheduled)

Scope in `docs/security/external-audit-scope.md` is small and
well-bounded. Realistic market cost for 2-4 days on this scope:
€400–1500 via independent consultants (Upwork/Fiverr Pro/vetted
researchers). The audit package cuts discovery time substantially.
Not free, but the only option that is a true *scheduled human audit*
available immediately.

## Recommended path

1. Submit Patch the Planet today (free, zero effort beyond the form).
2. Apply to HackerOne Community on 2027-01-07.
3. If either reports findings, remediate per the SEC-024..030 protocol
   already in the backlog; if silence after a reasonable window and the
   exposure profile grows, budget Option C.

## Honest status note

Until one of these produces a human-reviewed report, SEC-023 remains
open and the go/no-go risk acceptance in
`docs/project/go-no-go-1.0.0.md` stays in force. These applications are
the mechanism to close it — not evidence of closure.

