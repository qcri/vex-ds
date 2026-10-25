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

## Current state (2026-10-25)
- Merged since 2026-10-21: #58 and #51 (10-22); #61, #56, #62 (10-25). #56 ran `make test-slow` on fresh
  images before merging (1310 passed).
- Open PRs:
  - #57 (Jawed, mutation rework): approved by Cathrine (10-25: 1389 passed on fresh images at `37f906b`).
    Merges once terminal-controller lists `vulnerable_functions: run_command` (Mohannad's condition on
    VCNP (b)); small point: pyjwt should name `PyJWKClient.__init__` (what 2.13.0's fix changes).
  - #64 (Cathrine, follow-ups to Jawed's #56 approval): an outside reach (`pickle.loads`) counts only inside
    the sink and on INPUT, a third run tells results that change by themselves, prompt v6, and the seed's
    `extra_reqs` in the probe image (else terminal-controller's sink does not import). Waiting for Jawed.
  - #60 (Cathrine, how real-world cases are found and labelled) and #59 (this overview): asked Jawed to
    review them, since Mohannad is ill.
  - #24 (Jawed, CVE dates vs the model's cutoff): open since 10-04, not reviewed.
- Decided (10-25): VCNP is option (b), the dummies on the seed's `vulnerable_functions`, agreed by Mohannad;
  rule 10, the merge gate (pyyaml and utcp-cli end to end), agreed with his caveat that it does not check
  labels; jinja2 seeds get no VCNP; CNP refuses when `pip check` fails; a maintained project at a past
  commit counts (record the commit and the dependency date). The text of record is
  `wiki/suggestions/mutation-rules.md` (team page linked from the README).
- Sink recipes (#54): Jawed's three hand-written recipes are generated and verified on the first attempt
  (prompt v5). After #64 merges, Jawed reruns them and switches his seeds to `by: llm`.
- Real-world cases (#5, #23), on `claude/transitive-discovery` (crawl code and wiki, no PR yet; it conflicts
  with #60 in `wiki/log.md` and `suggestions/transitive-crawl.md`):
  - "Maintained" is judged by activity: a commit within 183 days, 5+ commits a year, not archived, not a
    fork; stars recorded only.
  - **scout** (pyarrow CVE-2023-47248): live and maintained; an upload reaches pyarrow 11 (harmless run).
    Mohannad: tell the owners privately first, then a seed from a local copy at a fixed commit. Asked for a
    private channel on urban-toolkit/scout#1 (10-25); the note goes out once they answer.
  - **titiler-multidim** at `1f31282` (fsspec GHSA-27vj-qcqg-25rc): a client's reference URL reaches
    fsspec's jinja2 rendering (harmless run). Through the pipeline: setup verified, 0 of 4 generated PoCs
    admitted; framework points on #63 (assigned to Jawed).
  - pyjwt (171 maintained repos) and fsspec (72): 0 `affected` today; code search finds users of a
    library, rarely attacker-controlled input. Jawed's CodeQL queries miss titiler's proven path (told on #23).

## Next steps (Cathrine)
1. **#64:** answer Jawed's review; then #54 step 4, recipes for the other seeds.
2. **After #57 merges:** the #58 follow-ups (optional port, `system_deps`, `vexds build --seeds <v2 dir>`);
   #52.2 `fixed_version` for the transitive seeds and #52.4 old seed keys out, with the ply removal; then
   #48 and #50 (both touch #57's files).
3. **Real-world:** the scout note once its owners answer, then its seed; titiler's seed once #63 is
   decided; a PR for `claude/transitive-discovery` (after #60, or folded into it); past commits now count,
   so the crawl's stage 3 (the version at a commit) is worth building.
4. **#63 points 1, 4, 5** (SYNTH parser, `system_deps`, V_spec/V_stat on multi-file apps) if Jawed agrees.
5. **#49.2** APP prompt rule; #49.5 / #52.5 counts after a live build. **#19** CAPEC in the c.api judge.
6. Later: Mohannad's supply-chain CVE list through `vexds seed harvest`; delete `~/.cache/vexds-seedmin`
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
- The harness images need Python 3.11+; a real app pinned to 3.10 is staged on 3.11 (titiler: same
  result). `system_deps` only checks commands (`command -v`), so a library package always fails it.
- Live projects (scout, titiler): local copies only, nothing sent to a hosted service; PoCs come from SYNTH,
  never written by hand, and are not committed; anything reported goes to the owners privately first.

## Relevant wiki pages and files
- wiki/decisions/2026-10-05-mutation-profiles.md, 2026-10-11-justification-definitions.md
- wiki/decisions/2026-09-29-seed-harvester.md, 2026-10-05-schema-v2-alignment.md
- wiki/suggestions/mutation-rules.md (rules of record), wiki/sources/2026-10-25-recipe-generation.md
- wiki/suggestions/transitive-crawl.md, real-world-labelling.md (on `claude/transitive-discovery` / #60)
- handoff/archive/ (the seven closed handoffs)
