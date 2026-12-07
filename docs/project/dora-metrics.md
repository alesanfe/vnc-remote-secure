# DORA metrics (QA-002)

How the four key metrics are defined, calculated and reviewed for
this project. The point is honest signal about delivery health — a
metric that can be gamed by fragmenting work is worse than no metric.

## Definitions for this project

| Metric | Definition here | Data source |
|---|---|---|
| Deployment frequency | production deployments of the Pi canary per month — a deploy is a `vnc-remote deploy`/upgrade that changes running code, not every commit | git log + deploy journal (`data/deploy/`) |
| Lead time | median time from commit-merge to production deploy | git timestamps + deploy journal |
| Change failure rate | fraction of deploys followed within 48h by a hotfix deploy or rollback | deploy journal + git history (hotfix = commit referencing the deploy as broken) |
| MTTR | median time from defect-discovery-in-production to restoring deploy | incident notes + postmortems (`docs/runbook/postmortem-template.md`) |

## Method

- **Cadence**: monthly review, appended below in the log section.
- **Single-maintainer honesty**: the classic DORA team-friction
  signals don't apply; what matters here is deployment safety and
  recovery speed. Fragmenting changes to inflate frequency is
  explicitly not the goal — the target is low change-failure rate
  with fast recovery, at whatever frequency the work naturally has.
- **Anti-gaming rule**: a "deploy" counts once per production-visible
  change regardless of how many commits it contains.

## Current baseline (2026-12)

Bootstrapping — the deploy journal (`vnc-remote deploy` journaling,
REL-014) is the collection mechanism as of 0.3.0; earlier deploys are
unmeasured history. First review due 2027-01 with one full month of
journal data.

## Log

| Month | Deploys | Lead time (med) | CFR | MTTR | Notes |
|---|---|---|---|---|---|
| 2026-12 | — | — | — | — | baseline month, instrumentation landing |
