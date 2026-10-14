---
topic: harvester follow-ups from the #39, #40, #29 and #32 reviews
status: in-progress
owner: claude (with Cathrine)
created: 2026-10-14
branch: claude/harvester-followups-2
---

## Goal
The non-blocking points Jawed left on the approved harvester PRs. The first two matter for #24
(the seed CVEs' dates are taken from this harvester).

1. #40-1: a record with a package but nothing eligible yet (GHSA without CWE, OSV 404) is cached
   as `rejected_buildable` and stays so until `--no-cache` (`sources.py`).
2. #40-2: the v2 draft of an `incomplete` harvest writes `advisory.disclosed` plain (`emit_v2.py`).
3. #40 small: a GHSA alias's REJECTED state is ignored; vendor `io` matches `someone-else.io`;
   cache file names from ids (`../../x`); a docs line on `GITHUB_TOKEN`.
4. #39: a bare pick becomes its class with `--resolve` (`decode` -> `PyJWT.decode`, `facts.py`
   `fq_call_form`); write `<module>.name` when the module exports the name.
5. #29: stdlib path walk without `--resolve` (`pathlib.os.system` verified); a commit message line
   that is exactly `---`; a failed resolver probe labelled "not checked (no --resolve)".
6. #32: `--no-cache` does not bypass the resolve cache.

## Current state
Branch from main at bc66b6c (#41 merged). All six done, one commit each, with tests (offline
963 passed): 3dfc0cf (1, 2), 77cb7af (3), 3248330 (4), 55e448b (5), 9632517 (6). Wiki: the
harvester decision page and the log. Docs line on GITHUB_TOKEN is on the decision page.
PR #43 opened 2026-10-14, Jawed reviewing.

## Next steps
In the order above; one commit per item, tests for each; `make test-slow`; PR with Jawed.

## Relevant wiki pages and files
- wiki/decisions/2026-09-29-seed-harvester.md
- src/vexds/harvest/
