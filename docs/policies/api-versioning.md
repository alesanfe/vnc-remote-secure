# API compatibility policy (ADM-007)

## What is public API

Everything under `/api/v1/*` as documented in
`docs/api/openapi.v1.yaml` — the spec is the contract, and the
contract test (`tests/unit/api/test_openapi_contract.py`) fails when
implementation and spec drift. Anything not in the spec is private
and may change without notice. The versioned SPA is a consumer like
any other: no undocumented endpoints exist for its convenience.

## Compatible changes (may ship in patch/minor)

- new endpoints, new optional request fields, new response fields
- new error codes *added* to the catalog (existing codes unchanged)
- relaxed validation (accepting more than before)
- new operations in the catalog with `sync` execution on reads

## Incompatible changes (minor-only in 0.x, never patch)

- removing or renaming endpoints, fields, or error codes
- tightening validation on existing fields
- changing auth requirements *downward* in privilege is compatible;
  requiring MORE privilege is incompatible (breaks existing clients)
- changing execution mode of an existing op (sync→job changes the
  response shape)

## Deprecation cycle

Per `docs/policies/deprecation.md`: endpoints are marked
`deprecated: true` in the OpenAPI spec for at least one minor release
before removal; removal requires the migration guide entry and — for
machine clients — a `Deprecation` response header during the overlap
window. Minimum migration window: one minor release.

## /api/v1 strategy

A single versioned prefix. v2 is created only for changes that cannot
be expressed as compatible evolution of v1; when v2 exists, v1 enters
maintenance per the deprecation policy — never silent removal.
During RC: no incompatible changes at all; compatible additions only
with contract-test evidence.

## Automated enforcement

1. contract test — spec↔implementation divergence fails the suite
2. spec validation runs in the unit suite (every `run_tests.sh`)
3. breaking-change detection: spec diffs are reviewable in git;
   removal of any path/item in the spec is by-definition breaking and
   must appear in the migration guide — enforced by release gate
   review, since semantic breaking detection (tightened validation)
   cannot be fully automated honestly.
