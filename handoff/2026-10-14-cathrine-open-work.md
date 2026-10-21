---
topic: Cathrine's open work after the harvester and profile PRs merged
status: open
owner: claude (with Cathrine)
created: 2026-10-14
branch:
---

## Goal
One place for what is still open on Cathrine's side. It replaces the next-step lists of the seven
handoffs archived on 2026-10-14 (seed-harvester #27, cwe-labels #26, safe-alternatives #29,
resolve-sandbox #32, mutation-profiles #41, v2-align #39, harvester-followups #40); their items
that were still open are below.

## Current state (2026-10-20)
- Merged: #27, #32, #39, #40, #29, #26, #41, #44, #43 (2026-10-18), #42, #47, #45 (2026-10-20).
  #42, #47 and #45 each ran `make test-slow` on fresh images before merging (1236, 1238, 1245
  passed); #47 also re-harvested the 10 paper CVEs before vs after: only ply changed (excluded).
- Open PR: #51 (Jawed, v2 migration decision page, step 0 of #46): Cathrine's review 2026-10-20
  asks for 4 edits (step 1 state, pyjwt `mutation_profile` before step 6, everything dropping ply
  touches, monai as the replacement fixture).
- Decided: VCNP is the "dummy function" form (Jawed, `claude/mutation-transforms`); ply is dropped
  from the paper set (disputed); direct provided apps are refused in phase 1 (#46 point 8).
- Issues assigned to Cathrine and Jawed (Mohannad, 2026-10-18/20): #48 replay isolation (bug), #49
  reopened (a mutant answering a caught error with a 500 passes `benign_handled`; confirmed on
  main), #50 hardening, #52 (#42 follow-ups). Split proposed on #49 and #52 (2026-10-20).
- #23: Mohannad: disclose an `affected` case only with a PoC and a maintained repo; "twin"
  clarified to him (the same real app with one dependency at its unguarded version).

## Next steps (Cathrine)
1. **v2 loader** (step 4 of #46): adapter `SeedBundle -> Seed`, spec = the field list on #46 and
   #51; transitive and direct-provided seeds refused. Its own branch and handoff.
2. **#48**: one definition of the container flags for build and replay; drop the unused
   `network=` parameter (Jawed's note); test.
3. **#52.2** `fixed_version` for the transitive seeds; **#52.4** old seed keys out, with the ply
   removal (datasets, golden prompts, v2 fixture, 3 tests) once #51 is merged.
4. **#49.2** APP prompt rule (answer a failed request with a 5xx); #49.5 / #52.5 counts after a
   live build.
5. Step 5 (migrate the direct seeds) after the loader and Jawed's `forms:` PR; step 6 (remove
   `category`) after that and the pyjwt seeds' `mutation_profile`.
6. **#19**: CAPEC chosen in the c.api judge (proposal 2026-10-18), once Jawed agrees.
7. **#50** after #48.
8. Later: Mohannad's supply-chain paper CVE list through `vexds seed harvest` (title or link
   still needed); `sink_recipe` with an execution check (P7); delete `~/.cache/vexds-seedmin`
   (149 GB, unused since #32).

## Gotchas / do not repeat
- Rebases: every merge makes the open PRs conflict in `wiki/log.md` and often `wiki/index.md`.
  Keeping both sides blindly has gone wrong several times (a duplicated gap block, a duplicated
  `def`, a removed log entry brought back, an index line kept in old and new form). Check every
  block; in the index keep no blank lines inside a list.
- Push with the GitHub CLI's credentials (its path is `~/.local/bin/gh`; git's helper points to
  a missing `/usr/bin/gh`).
- While `make test-slow` runs, move `.env` aside so the tests do not read
  the keys, and put it back after.
- `git fetch` needs the same credential flags as push; without them it fails silently and
  `origin/main` stays stale (a merge of "main" then misses the latest PRs).
- A harvester change gets a re-harvest of the 10 paper CVEs, main vs the branch, compared on
  versions, dates, `fq_call` and disposition.

## Relevant wiki pages and files
- wiki/decisions/2026-10-05-mutation-profiles.md, 2026-10-11-justification-definitions.md
- wiki/decisions/2026-09-29-seed-harvester.md, 2026-10-05-schema-v2-alignment.md
- handoff/archive/ (the seven closed handoffs)
