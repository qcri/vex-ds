---
topic: rework V_dyn as a per-CWE probe catalogue in a config file
status: done
owner: claude
created: 2026-09-28
branch: claude/vdyn-probes
---

## Goal
Rework V_dyn so the exploit checks come from a separate config file: a list of probes,
grouped by CWE, each checking one security property. Inspiration: arXiv 2609.23980
(MobileCybench, executable probes). **Next step is review, not code**: an agent should reason
on the proposed design before anything is implemented.

Original request (verbatim):

> hey i whant to rework the v dynamc verify more cleany i whant it to have a sepreated file config , wiht a list of probes theat will be checked and a clera catgosriaton of them deepdning of the cew , my inspreation if the paper axiv 2609.23980, lets first understand what v dynm look like copmare to teh paere and what we can have umm lest go wiht planning for now 

## Current state (what is done, what is verified)
- Current V_dyn and PoC flow traced from the code and written up: wiki/concepts/vdyn-flow.md.
- Paper read (arXiv HTML) and summarised: wiki/sources/2026-09-29-mobilecybench-probes.md.
- Proposed design, risks and review questions: wiki/suggestions/vdyn-probes.md.
- No code changed.

### Verified 2026-09-30 (closeout)
- Built: `verify/probes/` (fs_marker, ssrf_canary_hit, runnable, library_reach), `resources/probes.yaml`,
  role-based verdict in `dyn.py`, `library_file_reached` carried across the container hop. See
  wiki/concepts/vdyn-flow.md §6 and the Review (2026-09-30) on wiki/suggestions/vdyn-probes.md.
- **Parity identical** on paper10-direct: 108/112 admitted pre and post, 0 errors, 8 fields x 112
  programs equal. **library_file_reached** proven through the real Docker gate (True / False as
  expected; pre-fix False). **make test-slow**: 212 passed, 1 skipped (banks), fresh images.
- Not replayed: the transitive `paper10` dataset (84 programs, `app:` path).

## Next steps
1. Reviewer agent: read the three wiki pages, verify their claims against the code, answer the
   "Questions for the reviewer" in wiki/suggestions/vdyn-probes.md (add a "Review" section there).
   **A partial review exists** (2026-09-29, from the synth/PoC side): it removes two of the
   Known risks, suggests inverting §A, and answers Q3/Q6/Q7. **Q1, Q2, Q4, Q5 are still open.**
2. User decides; then write wiki/decisions/<date>-vdyn-probes.md.
3. Implement in phases (suggestion page, "Phases"), on branch claude/vdyn-probes in its own worktree.

### Suggested change of plan from that review
- **Explicit per-seed probe lists first, CWE profiles later.** Make the §A override the
  primary mechanism; add `cwe_profiles` afterwards as a defaulting layer. Q3 then does not
  block the start, and parity is trivial because each seed names the probe it already has.
- **This work can run in parallel with handoff/2026-09-29-poc-form.md** if it (a) owns the
  `_extract_ssrf_port` → config fix, (b) does not touch the deliver step (7), and (c) leaves
  `runnable` transport-specific until `app.launch` exists.
- Two Known risks (response plumbing, the nonce reaching the PoC) are removed by that work.

## Branch and merge protocol
- Branch `claude/vdyn-probes` in its own `git worktree` (already noted in step 3 above).
- **This is design point 4 of 5** in the current rework: 0 fixture-poc-double-launch ·
  1+2 synth-targets · 3 poc-form · 4 this.
- **Parallel with** `handoff/2026-09-29-poc-form.md` under the three conditions in the review
  section of the suggestion page (own the canary-port fix; do not touch deliver; leave
  `runnable` alone).
- **`verify/dyn.py` is shared with poc-form.** This work owns **check and verdict**
  (steps 4, 10, 11); that work owns **deliver** (steps 3, 5, 7). Coordinate any edit outside
  your region through the other handoff file.
- **Do not touch `src/vexds/spec/models.py`** until the seed-file split lands. Most of this
  work is new files (`verify/probes/`, `resources/probes.yaml`), so it is the least blocked of
  the four.
- **Docker images are global, not per-worktree.** `make test-slow` needs `docker rmi` of every
  `*-v<version>` image, tagged from `IMAGE_VERSION` in `src/vexds/__init__.py`, identical in
  every worktree. Concurrent runs delete each other's images or silently reuse the other
  branch's code. Serialise the runs, or bump `IMAGE_VERSION` for the life of the branch and
  revert before merge.
- **The dataset rebuild and `vexds report` happen once, on `main`, after all four merge.**

## Gotchas / do not repeat
- The branch claude/consistency-fixes had uncommitted edits by another session in
  store/progstore.py, store/replay.py, build/run.py and the Makefile (2026-09-28). Do not edit
  those files from this work without coordinating.
- Fixture poc.py files start their own app.py (see vdyn-flow, Observations).
- After changing framework code: docker rmi the *-v<version> images, then make test-slow.

## Relevant wiki pages and files
- wiki/concepts/vdyn-flow.md, wiki/suggestions/vdyn-probes.md, wiki/sources/2026-09-29-mobilecybench-probes.md
- src/vexds/verify/dyn.py, src/vexds/verify/gate.py, src/vexds/spec/models.py (VDynSpec, PocSpec)
- src/vexds/build/synth.py, src/vexds/build/synth_transitive.py, src/vexds/build/run.py
- src/vexds/resources/xi_cwe.yaml, src/vexds/resources/cwe_categories.yaml
