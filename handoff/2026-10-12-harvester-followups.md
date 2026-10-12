---
topic: harvester follow-ups from the #27 review (#30)
status: in-progress
owner: claude (with Cathrine)
created: 2026-10-12
branch: claude/harvester-followups
---

## Goal
Issue #30: (1) a failed fetch is never cached, and `--no-cache` covers every harvester cache, with
a version in the cache keys; (2) a GHSA id pulls its CVE alias's CVE.org and NVD dates, so
`disclosed` is the earliest; (3) the NVD CPE product becomes the PyPI name only when the PyPI
project's repository matches the advisory.

## Current state (what is done, what is verified)
- Branch created from `main` at 016fb31 (after #33).

## Next steps
- Read `harvest/sources.py`, the judge and patch caches; fix; offline tests; `make test-slow`.

## Gotchas / do not repeat
- PR #29 (`claude/safe-alternatives`) and PR #32 (`claude/resolve-sandbox`) also touch
  `harvest/sources.py`, `facts.py` and the caches. Keep the hunks small; rebase after they merge.
- Jawed's #24 fills the paper seeds' dates from `vexds seed harvest`: the GHSA-date fix matters there.

## Relevant wiki pages and files
- `wiki/decisions/2026-09-29-seed-harvester.md`; issue #30; Jawed's review on PR #27.
