---
topic: harvester follow-ups from the #27 review (#30)
status: done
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
- Branch from `main` at 016fb31.
- Done: failed fetches (no network, timeout, 429/5xx, GitHub 403) are recorded in
  `MultiAdvisory.fetch_failures` and as a gap, and not cached; `CACHE_VERSION` in the cache key;
  `--no-cache` bypasses the judge and patch caches (`fixcommit.BYPASS_CACHE`, set for one harvest);
  empty judge replies are not cached; a GHSA id pulls its CVE alias's CVE.org and NVD dates; the
  CPE product is accepted only on a repository match or, with no linked repository, a vendor match
  (`pypi_name_from` records which). Tests in `tests/unit/test_harvest.py`.
- Verified live: `GHSA-8q59-q68h-6hv4` now gets `cve.org:CVE-2020-14343` and the same `disclosed`
  as the CVE id; the 10 paper CVEs give the same versions and dates as before (ply via the vendor
  match: its PyPI page links only dabeaz.com).

## Next steps
- `make test-slow`, push, open the PR (closes #30). PRs #29 and #32 touch the same files; rebase
  whichever merges second.

## Gotchas / do not repeat
- PR #29 (`claude/safe-alternatives`) and PR #32 (`claude/resolve-sandbox`) also touch
  `harvest/sources.py`, `facts.py` and the caches. Keep the hunks small; rebase after they merge.
- Jawed's #24 fills the paper seeds' dates from `vexds seed harvest`: the GHSA-date fix matters there.

## Relevant wiki pages and files
- `wiki/decisions/2026-09-29-seed-harvester.md`; issue #30; Jawed's review on PR #27.

## Update, 2026-10-13: Jawed's review of #40

Rebased onto `main` after #31 (backup, local only: `backup/harvester-followups-before-rebase`).
Fixed: NVD 403 is a failure; any failed fetch (fix patches included, via
`sources.tracking_failures`) makes the harvest `incomplete`, never eligible, with `disclosed`
flagged; records with no PyPI package are not cached; judge cache under `judge/v<CACHE_VERSION>/`;
repo regex and vendor check tightened; `library.purl` provenance in v2. Status stays in-progress
until #40 merges.

## Closed (2026-10-14)
PR #40 merged. What was still open moved to `handoff/2026-10-14-cathrine-open-work.md`.
