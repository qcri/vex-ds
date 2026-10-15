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

## Current state (2026-10-15)
- Merged: #27, #32, #39, #40, #29, #26, #41.
- Open PRs: #44 (this cleanup, approved); #45 (schema v2 takes the mutation profile,
  `claude/v2-profile`, approved; merges after #42); #43 (harvester follow-ups,
  `claude/harvester-followups-2`, Jawed's review answered 2026-10-15; its own handoff); #42
  (Jawed's code pass: every point of Cathrine's 2026-10-14 review answered the same day,
  https://github.com/qcri/vex-ds/pull/42#issuecomment-6168388863; waiting for her re-check).
- Waiting on Mohannad (#16, Jawed's tables 2026-10-14): VCNP for fixes that only add a check;
  how to check an LLM-written fix; what IMAE's check is. Decided: VCNP = the CVE's fix applied to
  the installed library (an LLM judges the patch, else writes the fix), no separate strip, an
  LLM fix for seeds with no upstream fix.

## Next steps
1. **When #16 is answered:** in `mutation_profiles.yaml`, replace the planned `strip` form by
   the patch form; drop "applying the fix is `fixed`, not VCNP" from
   `wiki/decisions/2026-10-11-justification-definitions.md` (Jawed's non-blocking #41 note).
2. **Stage 2 of #16 and the v2 loader: one list on #46** (Jawed's plan, `claude/v2-migration`
   handoff). Phase 1 = direct seeds: decision page, #42 then #45, the mutation rework PR, the v2
   `mutation.yaml` block, the v2 loader for `vexds build` (unowned until now), migration, removing
   `category`. Phase 2 = transitive seeds, starting with #37. Jawed asks who takes which step.
3. **Transitive-discovery pilot** (branch `claude/transitive-discovery`, its handoff there):
   peddie-hacks -> abjad -> ply runtime-traced, CVE checked, wiki pages and the #23 comment done
   (2026-10-14). Waiting on Jawed's py-reach run; next PyYAML 5.3.1 for an `affected` case.
   ply CVE-2025-56005 (a paper-10 seed) is disputed: does the paper mention it?
4. **#19 (MITRE labels):** check the PoC prompt's Weakness line on a real build; decide whether
   the built `datasets/paper10*` get the labels (rebuild or migration).
5. **#12 schema text:** update for P4, P5, P7 (and the fixed-version field from #42); draft for
   Cathrine.
6. **v2 / harvester, later:** `sink_recipe` written with an execution check (P7), on
   `_run_in_container`; a rule for what counts as the same c.api (class vs method, alias vs
   path) before re-measuring the judge.
7. **Mohannad's supply-chain paper:** run its CVE list through `vexds seed harvest` (title or
   link still needed).
8. Cathrine can delete the old venv cache `~/.cache/vexds-seedmin` (149 GB, no longer read since
   #32).

## Gotchas / do not repeat
- Rebases: every merge makes the open PRs conflict in `wiki/log.md` and often `wiki/index.md`.
  Keeping both sides blindly has gone wrong several times (a duplicated gap block, a duplicated
  `def`, a removed log entry brought back, an index line kept in old and new form). Check every
  block; in the index keep no blank lines inside a list.
- Push with the GitHub CLI's credentials (its path is `~/.local/bin/gh`; git's helper points to
  a missing `/usr/bin/gh`).
- While `make test-slow` runs, move `.env` aside so the tests do not read
  the keys, and put it back after.

## Relevant wiki pages and files
- wiki/decisions/2026-10-05-mutation-profiles.md, 2026-10-11-justification-definitions.md
- wiki/decisions/2026-09-29-seed-harvester.md, 2026-10-05-schema-v2-alignment.md
- handoff/archive/ (the seven closed handoffs)
