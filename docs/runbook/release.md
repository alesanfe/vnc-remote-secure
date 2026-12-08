# Release engineering procedure (REL-011)

## Pre-release gate (all mandatory)

1. `bash tests/run_tests.sh` green on the release commit.
2. `vnc-remote doctor` free of blocking failures on a production-like host.
3. `vnc-remote status --json` — no known false negatives.
4. Backup → verify --deep → restore demonstrated within the quarter
   (drill D2, `docs/runbook/backup.md`).
5. Upgrade + rollback drill from the previous minor executed
   (`docs/migration/0.2-to-0.3.md` procedure).
6. Zero open P0/P1 regressions.

## Cutting the release

1. **Version sync**: bump `pyproject.toml` only (single source of
   truth — the consistency test enforces it everywhere else).
2. **Changelog**: move `[Unreleased]` entries into the new version
   section, keep the comparison links correct.
3. **Migration guide** published for any breaking change.
4. Tag: `git tag -s vX.Y.Z -m "vX.Y.Z"` — signed, never lightweight.
5. CI builds artifacts — never hand-built. The full set per PKG-004:
   - wheel + sdist (universal) — `scripts/release/build_artifacts.py`
   - `.deb` per supported arch/python (`build_deb.sh` on matching
     CI runners: amd64-cpXXX, arm64-cp311)
   - offline tarball per arch (`build_tarball.sh`) — reproducibility
     proven by double-build hash comparison in CI
   - Windows installer
6. **Published with the release**:
   - `SHA256SUMS.txt` covering every artifact, signed with the same
     key as the tag (cosign or gpg — `build_artifacts.py` handles both)
   - `sbom.cdx.json` (CycloneDX, generated from pyproject)
   - provenance/attestation: GitHub `gh attestation` or cosign
     attest on the checksums file — the artifact-integrity story
     must not depend on GitHub account security alone
   - release notes per the draft template
     (`docs/project/release-notes-0.3.0-draft.md` as model):
     breaking changes, behavior changes, **known issues**, upgrade
     guide link, rollback procedure, evidence links (drills, suite)
   - link to the versioned documentation
7. **Versioned docs**: `mike deploy --push vX.Y.Z latest` publishes the
   tag's doc set to `gh-pages` and marks it default — `mkdocs build
   --strict` must already be green in CI (DOC-004). Never `mike deploy`
   from a dirty tree or a non-tag commit.
8. **Upgrade and rollback guides** linked in the release notes —
   `docs/migration/` for upgrade, the rollback section of the
   migration guide for rollback. A release without a tested rollback
   path is not a release.

## Post-release validation

Within 24h of tagging:
- install the artifact on a clean host and run doctor + smoke flow;
- upgrade one real deployment through the documented procedure;
- confirm `vnc-remote version` reports the release everywhere.

## Recalling a defective release

1. **Immediately** mark the release as withdrawn in the release
   notes and pin a notice at the top of the changelog — silent
   deletion rewrites history downstream users may mirror.
2. Yank the artifacts from the distribution channel (PyPI `yank`,
   GitHub release marked pre-release) — yanking keeps the version
   number burned so a fixed re-release MUST use a new patch version.
3. Published checksums stay published (they document what NOT to
   install); add the withdrawn marker next to them.
4. Notify through the same channel the release was announced on,
   with the rollback procedure for anyone already upgraded:
   `vnc-remote upgrade --rollback`.
5. Post-mortem: root cause, why the gate missed it, and the new
   test that now covers it — added to `docs/project/debt-matrix.md`
   if systemic.
