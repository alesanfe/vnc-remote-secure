# Security guide (DOC-004)

Operator-facing security configuration. The normative details live in
docs/THREAT_MODEL.md (with threat→test traceability) — this is the
"what do I do" layer.

## Threat model in one paragraph

The system assumes the network is hostile and the edge is not a trust
boundary: every request is authenticated by the application itself,
edge identity headers are NEVER consumed (forward-auth is additive
defense only). Assets: desktop screen content, operator credentials,
session tokens, backups (a full secret bundle). Actors: internet
opportunists, LAN adversaries, malicious share-link holders.

## Recommended deployment

1. nginx TLS termination, services loopback-only (default — verified
   by network-exposure tests)
2. Authelia forward-auth in front for defense-in-depth (optional)
3. `SECURITY_PROFILE=public-hardened` for internet exposure —
   profile semantics in security/profiles.py
4. Encrypted backups (`BACKUP_PASSWORD` set) — plaintext archives
   are a full session-forgery kit and hardened profiles refuse them

## MFA and step-up

TOTP MFA per operator; step-up elevation for destructive operations
is bound to operation+resource+session with a 120s TTL — a grant for
one operation can never unlock another.

## Port exposure

Only 443 (nginx) should ever be reachable externally. VNC's RFB port
is loopback-only — VNC DES authentication is a protocol artifact,
not a security boundary (8-char limit, fixed key). Never expose 5900+.

## Trusted proxies

If nginx/Authelia run on the same host, no forwarded-header trust
configuration is needed — the app does not consume them. If you front
with a CDN, terminate TLS there but understand the app still
authenticates every request itself.

## Secret management

- `.env` holds credentials — 0600, never committed (gitleaks in CI)
- Rotation: `vnc-remote secrets rotate` — session invalidation is
  part of the design; signing-key rotation has its own flow
- Logs never contain secret values (scrub filter)

## Backup protection

Backups contain every secret. Encrypted at rest when BACKUP_PASSWORD
is set; keep-count/keep-days retention prunes automatically but never
the last copy. Verify before trusting: `vnc-remote verify backup`.

## Vulnerability reporting

SECURITY.md in the repo root — coordinated disclosure.

## Host hardening

The packaged systemd unit carries the evaluated hardening set
(docs/architecture/systemd-hardening.md) — including finding H-1:
desktop isolation via sudo is incompatible with NoNewPrivileges;
read it before overriding.

## Accepted risks

docs/project/risks-1.0.md — the register, each with rationale.

## Operations you must NOT do

- Never expose RFB/websockify ports directly
- Never disable backup encryption to make a failing backup pass
- Never delete the last backup to free disk (runbook has the safe path)
- Never run the service as root — the packaged unit uses a dedicated
  user; privilege drops are designed in
