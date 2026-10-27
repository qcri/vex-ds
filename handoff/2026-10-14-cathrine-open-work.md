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

## Current state (2026-10-27)
- Merged on 10-27, each after `make test-slow` on fresh images with the latest main merged in:
  #72 (replay runs with the build-time verify's isolation, closes #48), #70 (v2 seed directories in
  `vexds build`, optional port, V_stat's recorded rule), #67 (SYNTH's parser takes the last top-level
  object holding the key; PoC cap 16,000; `system_deps` accepts library packages), #71 (V_spec and
  V_stat over every file of a staged app, tests/docs skipped; an app.py-only mutant of a multi-file
  app is refused), #74 (non-root, cap-drop, no-new-privileges, read-only verify; closes #50).
  Jawed's #69 (CISA's wording, rules page) and #73 (one form per justification) also merged.
- Reopened after a merge closed them whole: #63 (points 2 and 3 open), #46 (steps 5 and 6, Jawed).
  #9 reopened (Todo, no sprint): contamination counts wait for the final seed set; the code is on
  `claude/issue-9-contamination` (#24, closed by Jawed).
- Open PRs: #76 (#54 step 4, Jawed reviewing), #65 (real-world cases, `vexds crawl`) and #59 (this
  overview), both with Mohannad (light reviews only while he is ill).
- Decided: VCNP option (b) and rule 10 (with Mohannad's caveat); past commits count for real-world
  cases; IMAE stays open (#68, Mohannad's call, as is point 3 of #63).
- Sink recipes (#54): Jawed reruns his three recipes and switches his seeds to `by: llm`; open on #54:
  giskard's sink, `sink.taint_param`.
- Real-world cases (#5, #23): scout (owners asked for a private channel on urban-toolkit/scout#1, no
  answer yet) and titiler-multidim at a past commit (0 of 4 PoCs admitted before #67/#71; rerun due).

## Next steps (Cathrine)
1. Rerun titiler-multidim through the pipeline (#67 and #71 merged).
2. Sync the team page with #69's rules-page changes.
3. `system_deps` for synthesized v2 seeds: an apt layer in the per-CVE image.
4. #52.2 / #52.4 and the ply removal (they share seed files with #66, merged).
5. After #65 merges: the crawl's stage 3 (the version at a past commit).
6. Review follow-ups (one issue): `harvest/resolve.py` onto `REPLAY_USER` + `isolation_args`; one
   engine lookup for replay and the gate; a slow test that runs a replay container; a null-port CLI
   seed fixture through `_delivery_declaration`/`exposed_port`.
7. Decisions to bring: where a v2 seed's declared skip reason is recorded (it feeds the report's counts).
8. **#49.2** APP prompt rule (after Jawed's PoC-prompt change, #63 point 2); **#19** CAPEC.
9. Later: Mohannad's supply-chain CVE list through `vexds seed harvest`; delete `~/.cache/vexds-seedmin`.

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
- The harness images need Python 3.11+; a real app pinned to 3.10 is staged on 3.11 (titiler: same
  result).
- A PR linked to an issue closes the whole issue on merge, even for one point of it: check the
  issue after merging (#63, #46 on 10-27).
- Live projects (scout, titiler): local copies only, nothing sent to a hosted service; PoCs come from SYNTH,
  never written by hand, and are not committed; anything reported goes to the owners privately first.

## Relevant wiki pages and files
- wiki/decisions/2026-10-05-mutation-profiles.md, 2026-10-11-justification-definitions.md
- wiki/decisions/2026-09-29-seed-harvester.md, 2026-10-05-schema-v2-alignment.md
- wiki/suggestions/mutation-rules.md (rules of record), wiki/sources/2026-10-25-recipe-generation.md
- wiki/suggestions/transitive-crawl.md, real-world-labelling.md (on `claude/transitive-discovery`, PR #65)
- handoff/archive/ (the seven closed handoffs)
