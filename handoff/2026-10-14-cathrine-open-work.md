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

## Current state (2026-10-21)
- Merged: #27, #32, #39, #40, #29, #26, #41, #44, #43 (2026-10-18), #42, #47, #45 (2026-10-20), #55
  (2026-10-21). #42, #47 and #45 each ran `make test-slow` on fresh images before merging (1236, 1238,
  1245 passed).
- Open PRs:
  - #51 (Jawed, v2 migration decision page): approved; Jawed asked to merge (2026-10-21).
  - #56 (Cathrine, verified `sink_recipe`, #54): waiting for Jawed's review.
  - #57 (Jawed, mutation rework): Jawed updates VCNP after the dummy-function runs; then Mohannad reviews;
    no VCNP merge until everything is consistent (Mohannad, 2026-10-20).
  - #58 (Cathrine, v2 loader adapter, step 4 of #46): `load_seed` takes a v2 directory; 1258 passed on
    fresh images; waiting for Jawed's review. Its follow-ups (optional port, `system_deps`,
    `vexds build --seeds <v2 dir>`) touch #57's files and come after #57.
- Decided: VCNP is the dummy function; ply is dropped (disputed); direct provided apps refused in phase 1.
- #52: Jawed takes 1 and 3 (with his #49 items, after the VCNP work in `verify/dyn.py`); Cathrine 2, 4, 5.
- Real-world cases (#5, #23), all on `claude/transitive-discovery` (handoff `2026-10-12-transitive-discovery.md`):
  - Mohannad (2026-10-21): **discard anything not maintained**, judged by stars; bar proposed on #23
    (50+ stars, a commit within 12 months, not archived), pending. This discards RWS, resume-analysis
    (no report; the draft is retired) and every crawl candidate so far.
  - The crawl (`vexds crawl locks`, `vexds crawl callers`) and its first runs; the labelling procedure
    (`wiki/suggestions/real-world-labelling.md`); Jawed's CodeQL test on #23 (whole closure, all threat
    models, no path = unknown).
  - A real app through the pipeline with a generated PoC: not admitted; the `poc_client` audit blocks
    file-format CVEs (asked on #5, F07's allow-list).
- Board: Sprint 5; issues renamed (2026-10-20, agreed by the group); #23 and #37 are sub-issues of #5.

## Next steps (Cathrine)
1. **Crawl:** once the stars bar is agreed, the maintained filter as a stage; code-first search starting
   from popular apps (FastAPI/Flask/Streamlit repos above the bar). Jawed's CodeQL queries when he shares them.
2. **#52.2** `fixed_version` for the transitive seeds and **#52.4** old seed keys out, with the ply
   removal (datasets, golden prompts, v2 fixture, 3 tests): after #51 and #57 merge (shared seed files).
3. **#58 follow-ups** after #57 merges; then step 5 (migrate the direct seeds) and step 6 (remove `category`,
   after the pyjwt seeds get `mutation_profile`).
4. **#54 step 4:** recipes for the other seeds, after #56 merges.
5. **#48**, then **#50** (both touch #57's files: after #57).
6. **#49.2** APP prompt rule; #49.5 / #52.5 counts after a live build.
7. **#19**: CAPEC chosen in the c.api judge, once Jawed agrees.
8. Later: Mohannad's supply-chain CVE list through `vexds seed harvest`; delete `~/.cache/vexds-seedmin`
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
- Docker cannot mount the NFS home (the daemon is refused): container work goes under `/local/cshalby-vexds`;
  big clones under `~/vexds-work`, never `/tmp` (a shared 50 GB disk, filled once on 2026-10-21).
- A harvester change gets a re-harvest of the 10 paper CVEs, main vs the branch, compared on
  versions, dates, `fq_call` and disposition.

## Relevant wiki pages and files
- wiki/decisions/2026-10-05-mutation-profiles.md, 2026-10-11-justification-definitions.md
- wiki/decisions/2026-09-29-seed-harvester.md, 2026-10-05-schema-v2-alignment.md
- handoff/archive/ (the seven closed handoffs)
