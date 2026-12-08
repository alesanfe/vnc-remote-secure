# ADR 0016: MkDocs Material as the documentation platform

## Status
Accepted

## Context
DOC-001 requires a documentation platform for 1.0 that gives:
audience-separated navigation, built-in search, versioned docs per
release, link/structure validation in CI, and low maintenance cost for
a single-maintainer project. All documentation already lives as
Markdown under `docs/` inside the repository — any platform must render
that tree without restructuring content into a separate site project.

## Decision
Use **MkDocs with the Material theme**, versioned with **mike**
(per-release doc sets + version selector banner). The docs build runs
in CI with `--strict` so broken links or unreferenced pages fail the
pipeline; publication happens only from the release workflow on tags.

## Alternatives Considered
- **Docusaurus**: powerful versioning/l18n but adds a second Node
  toolchain on top of the existing frontend build, heavier CI, and a
  React-centric authoring model that buys nothing for plain operator
  docs. Rejected — maintenance cost outweighs features for a
  single-maintainer project.
- **Sphinx + RTD**: standard for Python API docs, but the corpus is
  operator/user guides, not autodoc of Python objects; reStructuredText
  or MyST adds friction and RTD hosting ties doc availability to an
  external service. Rejected.
- **Keep GitHub-rendered Markdown**: zero infrastructure, but no
  versioning, no search, no navigation model, no link validation, and
  `latest` silently replaces manuals needed for migrations — exactly
  the failure mode DOC-003 forbids. Rejected.
- **mdBook / Hugo**: viable but smaller Python-project ecosystems;
  Material's search, versioning via mike and admonitions cover the
  requirements with less custom work. Rejected.

## Consequences
- `mkdocs.yml` maps the existing `docs/` tree to nav; pages not in nav
  surface via `--strict` warnings so docs cannot silently orphan.
- Doc versioning is release-bound: `mike deploy <version>` on tags
  keeps `latest` aligned with the released product while old manuals
  remain reachable for upgrades from historical versions.
- Search is the theme's built-in client-side index — no external
  service, no telemetry.
- Adds a docs-only dependency (`mkdocs-material`, `mike`) installed in
  the docs CI job and release workflow — not a runtime dependency.

## Risks
- Nav drift: new pages not added to `mkdocs.yml` nav fail `--strict`
  only when `not_in_nav` warnings are enabled — kept on deliberately.
- mike publishes via a `gh-pages` branch; a release workflow must own
  that push exclusively (documented in `docs/runbook/release.md`).
