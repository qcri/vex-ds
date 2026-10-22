---
topic: feature-off mutations raise a deliberate error (dead guard, CNP; VCNP later)
status: in-progress
owner: claude (with Jawed)
created: 2026-10-21
branch: claude/mutation-transforms (PR #57)
---

## Goal
Implement [decision 2026-10-21-feature-off-expected-error](../wiki/decisions/2026-10-21-feature-off-expected-error.md)
in PR #57: the dead guard and CNP raise `NotImplementedError("feature disabled")`. The verifier
accepts it only when the raise line ran and every uncaught crash came from that line.

## Plan (Jawed's answers, 2026-10-21)
- Error: `NotImplementedError("feature disabled")` everywhere.
- Where: change PR #57 itself, before Cathrine reviews it. Pushed only after Jawed's OK.
- The uncommitted trace-experiment edits on this branch were reverted. A copy is in
  `.claude/trace-experiment-2026-10-21.patch` (main checkout, not in git).
- #49: draft a comment for Jawed; it is posted only with his OK, and nothing merges before Mohannad
  and Cathrine agree.

## Work items
1. `build/mutate.py`:
   - dead guard: `else: raise ...` for every guarded statement;
   - CNP: `_GuardCallsOnAbsence` in raise mode;
   - refuse a sink call at module level;
   - remove `_UNSET`.
2. `verify/dyn.py`, the coverage runner:
   - record each uncaught crash's origin `(type, file, line)`;
   - find the raise lines in `app.py` and record which ran (`feature_off_found` / `feature_off_reached`).
3. Probes: `feature_off_reached` (PoC run) and `feature_off_handled` (harmless run). For VCNIEP and
   CNP they are liveness, and `benign_handled` becomes supporting. Add catalogue entries.
4. `verify/probes/rerun.py`: remove `SENTINEL_ERRORS` and the `_UNSET` text check.
5. Tests:
   - dead guard, CNP, benign run;
   - the runner's origin and raise finder;
   - a CLI case.
6. Wiki: `mutation-vcniep`, `mutation-cnp`, `mutations`, `vdyn-flow`; log.
7. `make test-slow` on fresh images. Then re-run the dead guard on pyyaml, banks, ai-prompter and
   snorkel (the admitted parents of 2026-10-20).
8. VCNP in the same PR (#57), not after #58 (Jawed, 2026-10-22): the renamed dummy (cherry-picked
   from `claude/vcnp-rename`) raises the same error; `feature_off_*` decide it; `dummy_function`
   built and wired (image, `harness.json` `vcnp`, library-first V_spec, archive + replay).

## Current state (2026-10-21, end of day)
Items 1-7 are done, all local, nothing pushed:
- `c387a12`: the decision page and this handoff;
- `1fe54d5`: the code and the wiki pages;
- the CNP fix: every line using the guarded import is guarded.

Tests:
- `make test-slow` on fresh images: 1326 passed, 4 skipped;
- on the 4 admitted parents, dead guard and CNP: 8 of 8 admitted. The table is on the decision page.

Waiting on:
- Jawed's OK to post the #49 comment (`results/draft-49-feature-off.md`);
- then Mohannad's and Cathrine's agreement;
- then the push to #57.

Item 8 (VCNP) is done in #57 as well (2026-10-22); see the git log.

## Gotchas
- The runner runs in the app's Python, without vexds. Its raise finder is a self-contained copy of
  the rule (like `_vcnp_dummies`).
- Obfuscated mutants are re-verified with the justification (`build/run.py:558`). The raise is
  found in the file being run, never by a stored line number.

## Relevant
- `wiki/sources/2026-10-21-vcnp-target-test.md` (on `claude/vcnp-rename`)
- #49, #8, #16, #11
