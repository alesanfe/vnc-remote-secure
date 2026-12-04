# Security review — structured self-review (2026-12-04)

**Status: INTERIM.** Performed by an automated agent against
`docs/security/external-review-scope.md`. This is **not** the
independent human review TD-17 requires — it is interim evidence and
a warmed trail for whoever performs the real one. Findings below are
verified against source, not assumed.

## Scope executed (of the scope doc's 5 areas)

1. Token signing & chain of trust — `security/token_signing.py`
2. Step-up grants — `security/step_up_auth.py`
3. Destructive-op job lifecycle — `security/jobs.py`
4. File-transfer boundary — `engine/application/files.py` (post-TD-06)
5. Session/ephemeral surface — via the TD-09 public-contract refactor
   landed same-day (`__all__` + `test_ephemeral_surface.py` gate).

## Verified controls (no findings)

| Control | Evidence |
|---|---|
| HMAC type-tag binding — a signature for type A can never verify as type B | `token_signing.py:61,90` — the tag is inside the signed material; `verify_token` compares `tag != token_type` before verify |
| Constant-time compare, non-ASCII safe | `token_signing.py:94-96` — `compare_digest` on **bytes** (a client-supplied non-ASCII sig raises TypeError on str/str; encoding both sides to bytes keeps the fail-closed path) |
| Verification accepts rotated secrets, signing uses only current | `_get_verify_secrets()` returns `[current, *previous]`; `sign_token` uses only `_auth_secret()` — correct rotation semantics |
| Step-up grant: single-use, session-bound, TTL | `step_up_auth.py` — `set_if_absent` CAS marks consumed before the grant row deletes (two racing consumers cannot both win); `sid` equality required (a missing/None sid can never satisfy a bound grant — fail closed); 120 s TTL via shared backend |
| Job claim atomicity | `jobs.py` — `set_if_absent` claim + record must be `state=queued`; phantom/claimed/TTL'd jobs never re-run |
| Job ids unforgeable remotely | `secrets.token_hex(8)` (64-bit) + the record must exist in shared-state — a remote caller cannot fabricate a job; the forge boundary is the same local-fs trust that owns the sqlite store |
| File share confinement | `files.py` — `_resolve` + realpath prefix check on every op; basename sanitization; tmp+rename atomicity; `.part` staging for chunked uploads keeps partial transfers invisible |

## Observations (not bugs — for the human reviewer's checklist)

1. **`compare_digest` early-exit on tag mismatch** — `verify_token`
   returns before comparing when the type tag differs. The tag is
   *metadata*, not secret — no oracle; noted for completeness.
2. **Chunked-upload staging files** (TD-06, new this review):
   `.upload-*.part` files in the share root are visible to list_dir
   (dot-prefixed but not filtered). Guests with `file_transfer` see
   partial uploads — cosmetic, not a leak of other sessions' data
   (same share root by design). A stale `.part` is abandoned disk
   usage; no sweeper exists today — **recommend** a janitor pass in
   the periodic cleanup (TTL on `.part` files, e.g. 24 h).
   *Tracking: open follow-up in TECH_DEBT if desired.*
3. **`sid=""` grant binding** — a grant minted while session
   resolution failed binds to `''` and only matches `''` at consume.
   Correct fail-closed reading, but it means a transport regression
   that drops sid resolution *silently unbinds* grants into the
   `''` bucket — verify the transport never produces `''` for an
   authenticated operator (worth one human eyebrow-raise).
4. **`job_id` entropy 64 bits** — sufficient vs. remote guessing
   (job records gate destructive ops behind session+step-up anyway);
   a paranoid reviewer may prefer 128 bits. Non-blocking.

## What remains for the human reviewer (TD-17)

Areas 1-2 of the scope doc — **auth_gateway bypass surface** and
**MFA/WebAuthn** — were not deeply re-read here (prioritized the
items touched by today's changes). Those still need the independent
pass; everything above is interim evidence, not sign-off.
