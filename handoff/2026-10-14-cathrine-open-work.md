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

## Current state (2026-11-04)
- Merged since 10-27 (each after `make test-slow` on fresh images with main merged in):
  - #81 v2 step 5: the eight paper10-direct seeds in schema v2 (#46; step-5 handoff archived).
  - #76 sink recipes, step 4 of #54 (11-01); #86 a recipe that uses `unittest.mock` is refused.
  - #82 (Jawed) `benign_handled` fails an http app that answers the harmless input with a 5xx (#49.1).
  - #83 (Jawed) SYNTH retries tell the next attempt why the last one was rejected (#80).
  - #84 harvester: build against the highest stable affected release; #92 the live harvester
    reference is snorkel CVE-2026-31223, not ply.
  - #85 USER/LOGNAME set in every container; #87 (Jawed) VCNP builds on transitive seeds.
  - #93 V_dyn stops a server 2 s after its PoC client, no trailing port wait (verify 23 s -> 5 s).
  - #94 a direct program's manifest lists the seed's `extra_reqs` (all 30 replay failures of #93's parity).
  - #97 (Jawed) witness rules describe the #57 mutations; `dominators_verified` dropped.
  - #65 the transitive crawl (`vexds crawl`) and the labelling procedure: `wiki/suggestions/
    transitive-crawl.md` and `real-world-labelling.md` are on main.
- Open PRs: #95 pip downloads in BuildKit caches, our tooling's apart from one per seed (#88; Jawed's
  BuildKit point and Copilot's cache-isolation point done); #100 the source probe finds a reach function
  in a library module not imported yet; #101 V_spec over a transitive staged app's files; the PoC-context
  PR (stacked on #100, opening 11-04); #59 (this overview). Jawed reviews; handoff-only PRs need his
  approval only (Mohannad, #59).
- Decided: IMAE (`inline_mitigations_already_exist`) is out of scope for this version (Mohannad, #68,
  11-04; Jawed switches it off in `mutation_profiles.yaml`). VCNP option (b), rule 10, past commits count
  for real-world cases (10-25) stand.
- Real-world cases (#5, #23): **2 admitted with a SYNTH-written PoC**: titiler-eopf at 208a4ce (transitive,
  fsspec via titiler-xarray, round 12b on 11-03) and titiler-multidim at a past commit (11-04, first
  attempt; its code calls fsspec itself, so direct). Both on the PoC-context branch + #100 + #101
  (`~/VEXDS-pocctx/handoff/2026-11-03-poc-context.md`). Affected candidates not staged: open-webui
  v0.3.7 (lxml via unstructured), LocalAI and text-generation-webui (torch via transformers). scout:
  owners asked privately (urban-toolkit/scout#1), no answer.
- Issues still open: #63 (points 2 and 3), #46 (step 6), #9 (contamination counts wait for the final
  seed set; code on `claude/issue-9-contamination`), #54, #88.

## Next steps (Cathrine)
1. Get the PoC-context PR, #100, #101 and #95 reviewed and merged; then the poc-context handoff closes.
2. Two more real-world apps admitted (target 4): stage the candidates above or harvest new ones.
3. The crawl's stage 3 (the version at a past commit): #65 is merged, nothing blocks it.
4. Left from v2 step 5: the ply + ai-prompter drop PR (the v2 reference fixture moves to monai); then the
   direct fixtures (pyyaml HTTP and CLI) in v2.
5. Sync the team page with #69's rules-page changes.
6. `system_deps` for synthesized v2 seeds: an apt layer in the per-CVE image.
7. #52.2 / #52.4.
8. Review follow-ups (one issue): `harvest/resolve.py` onto `REPLAY_USER` + `isolation_args`; one
   engine lookup for replay and the gate; a slow test that runs a replay container; a null-port CLI
   seed fixture through `_delivery_declaration`/`exposed_port`.
9. Decisions to bring: where a v2 seed's declared skip reason is recorded (it feeds the report's counts).
10. **#49.2** APP prompt rule (#63 point 2); **#19** CAPEC.
11. Later: Mohannad's supply-chain CVE list through `vexds seed harvest`; delete `~/.cache/vexds-seedmin`.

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
- Before any `docker rmi`, `docker builder prune`, `rm` or move of run outputs, write what will go to a
  log or the handoff first (Cathrine, 11-04). The pip caches are pruned by record ID only (`sandbox/docker.py`).
- Live projects (scout, titiler): local copies only, nothing sent to a hosted service; PoCs come from SYNTH,
  never written by hand, and are not committed; anything reported goes to the owners privately first.

## Relevant wiki pages and files
- wiki/decisions/2026-10-05-mutation-profiles.md, 2026-10-11-justification-definitions.md
- wiki/decisions/2026-09-29-seed-harvester.md, 2026-10-05-schema-v2-alignment.md
- wiki/suggestions/mutation-rules.md (rules of record), wiki/sources/2026-10-25-recipe-generation.md
- wiki/suggestions/transitive-crawl.md, real-world-labelling.md (on main since #65)
- wiki/decisions/2026-11-03-poc-context.md (on the PoC-context PR)
- handoff/archive/ (the seven closed handoffs)
