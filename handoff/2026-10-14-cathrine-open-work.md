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

## Current state (2026-10-26)
- Merged since 2026-10-21: #58, #51 (10-22); #61, #56, #62 (10-25); #57 (Jawed's mutation rework) and #64
  (10-26). Each ran `make test-slow` on fresh images before merging.
- Board: Sprint 6 (from 10-25) holds the open issues and every open PR; Sprint 5's open items rolled over.
- Open PRs, all with Jawed (suggested merge order on #71: #67 -> #70 -> #71; #70 and #71 touch neighbouring
  import lines in `verify/gate.py`, whichever lands second takes both):
  - #67 (#63 points 1 and 4): SYNTH's answer parser tries each `{`; the PoC gets a 16,000-token cap;
    `system_deps` accepts library packages (`command -v || dpkg -s`).
  - #70 (#58 follow-ups): `vexds build` takes v2 seed directories; the port is optional (CLI-transport v2
    seeds adapt); V_stat records the engine's own rule. All 28 repo seeds load byte-identically.
  - #71 (#63 point 5): V_spec and V_stat check every file of a staged real app's affected parent
    (titiler: 2 calls in `titiler/xarray/reader.py`, semgrep 2 findings; `app.py` alone gave 0).
  - #65 (real-world cases: `vexds crawl` and the wiki; replaces #60) and #59 (this overview).
  - Jawed's #66 (pyjwt names `PyJWKClient.__init__`) and #69 (CISA's wording, rules page, IMAE to #68):
    approved by Cathrine; after #69 merges, the team page gets its rules-page changes.
- In progress on `claude/container-isolation`: #48, replay runs with the build-time verify's isolation
  (one `isolation_args`, no `network=` opt-out); then #50 (non-root, cap-drop, no-new-privileges).
- Decided: VCNP option (b) and rule 10 (with Mohannad's caveat), every VCNP seed naming its functions once
  #66 merges and ply is dropped; past commits count for real-world cases; IMAE stays open (#68,
  Mohannad's call, as is point 3 of #63).
- Sink recipes (#54): #56 and #64 merged; Jawed reruns his three recipes and switches his seeds to `by: llm`.
- Real-world cases (#5, #23): scout (owners asked for a private channel on urban-toolkit/scout#1, no
  answer yet) and titiler-multidim at a past commit (pipeline setup verified; 0 of 4 generated PoCs
  admitted, framework points on #63). pyjwt and fsspec: 0 `affected` today.

## Next steps (Cathrine)
1. **#48** (PR after its `make test-slow`), then **#50** on the same isolation function.
2. After #67 merges: `system_deps` for synthesized v2 seeds (an apt layer in the per-CVE image).
3. After #69 merges: sync the team page; after #67 and #71: rerun titiler through the pipeline.
4. After #66 merges: #52.2 / #52.4 and the ply removal (they share seed files with #66).
5. After #65 merges: the crawl's stage 3 (the version at a past commit).
6. Decisions to bring: where a v2 seed's declared skip reason is recorded (it feeds the report's counts).
7. **#49.2** APP prompt rule (after Jawed's PoC-prompt change, #63 point 2); **#19** CAPEC; #54 step 4.
8. Later: Mohannad's supply-chain CVE list through `vexds seed harvest`; delete `~/.cache/vexds-seedmin`.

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
  result). `system_deps` only checks commands (`command -v`), so a library package always fails it.
- Live projects (scout, titiler): local copies only, nothing sent to a hosted service; PoCs come from SYNTH,
  never written by hand, and are not committed; anything reported goes to the owners privately first.

## Relevant wiki pages and files
- wiki/decisions/2026-10-05-mutation-profiles.md, 2026-10-11-justification-definitions.md
- wiki/decisions/2026-09-29-seed-harvester.md, 2026-10-05-schema-v2-alignment.md
- wiki/suggestions/mutation-rules.md (rules of record), wiki/sources/2026-10-25-recipe-generation.md
- wiki/suggestions/transitive-crawl.md, real-world-labelling.md (on `claude/transitive-discovery`, PR #65)
- handoff/archive/ (the seven closed handoffs)
