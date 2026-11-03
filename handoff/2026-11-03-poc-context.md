---
topic: PoC prompt context + titiler-eopf admission
status: open
owner:
created: 2026-11-03
branch: claude/poc-context (stacked on claude/reach-lazy-module)
---

## Goal
Get titiler-eopf 208a4ce (GHSA-27vj-qcqg-25rc, fsspec 2025.7.0, staged real app P -> M -> L)
admitted with a Synth-written PoC (no hand-written PoC: Cathrine's rule), by giving the PoC
prompt more context as framework code. Decision page: wiki/decisions/2026-11-03-poc-context.md.

## Current state (local commits, nothing pushed)
- `claude/reach-lazy-module` (worktree ~/VEXDS-reachlazy), 2e3c0ca: the recipe source probe finds
  a reach function in a library module not imported yet (fsspec's `_process_gen`). Unit suite passed.
- `claude/poc-context` (worktree ~/VEXDS-pocctx), on top of it:
  - 8ed036f: seed `advisory.description` / `Seed.cve.advisory_text`; `vexds seed advisory <seed>`.
  - 3216d61: build/context.py (library source + dependency path read from the sandbox image), PoC
    prompt v6 shows them and the advisory as fenced data; a staged app without poc.py gets
    `staged_poc_loop` (two_call_loop with `given_app`, #80 feedback). 24 new tests; full offline
    unit suite passed (exit 0).
  - f8db3a7: wiki decision page (draft), index, log.
- `claude/realapp-transitive-spec` (worktree ~/VEXDS-rtspec): the staged-app V_spec fallback in
  verify/gate.py + tests, STILL UNCOMMITTED there (unit suite passed). Diff saved at
  ~/vexds-work/eopf8-gate.diff.
- eopf run code: ~/vexds-work/wt-eopf-ctx = poc-context 3216d61 + origin/claude/fast-verify,
  manifest-extra-reqs, pip-cache (#93 #94 #95; wiki/log.md conflicts resolved "ours") + the gate diff.
  Run script: ~/vexds-work/realapps/titiler-eopf-208a4ce/pipeline/run-ctx.sh; results in run.out.
- **Round 12b (2026-11-03 15:43): admitted**, attempt 0.1 (attempt 0.0 rejected; 0.1 got its
  feedback). Fixed run (fsspec 2026.6.0): clean. V_dyn: fs_region + library_reach (_process_gen)
  triggered. V_spec: 1 call in titiler/eopf/main.py (the fallback). V_stat: 0 alerts, advisory mode
  on this seed (as titiler-multidim). PoC provenance: rho_poc_v1 v6, claude-opus-4-6.
  Output: pipeline/build-12b/. Sample status shows "Incomplete" somewhere in sample.json: not yet
  checked what that field means; check before reporting the admission as final.
- Rounds 1-11 (no context) all rejected; hand-written PoC and partial build-8 set aside in
  realapps/titiler-eopf-208a4ce/not-counted-handwritten/ (not counted).

## Next steps
1. Check the "Incomplete" status in build-12b's sample.json; confirm the PoC's benign run.
2. `make test-slow` on claude/reach-lazy-module and claude/poc-context (fresh images: rmi `-v0-2-0`
   tags first; nothing else may use Docker at the same time).
3. Commit the gate fallback on claude/realapp-transitive-spec.
4. Show Cathrine PR drafts (reach-lazy-module, poc-context, realapp-transitive-spec) before pushing.
   Clash: claude/e2e-for-jawed also edits the PROMPT_VERSIONS line in build/synth.py (one-line conflict).
5. Wiki: add the eopf result to the decision page and a source page for the run.

## Gotchas / do not repeat
- /var (Docker root on crimv3srv024) is 60 GB, shared; it filled on 2026-11-03. 120 vexds build-cache
  records were pruned by ID (~/vexds-work/prune-ids-safe.txt; what each was: prune-records.json).
  The 40 app-lockfile records were KEPT on purpose (see next point). ~5.7 GB free after round 12b.
- `datasets/paper10/spec/locks/banks-cve-2026-44209/requirements.lock` pins `litellm==1.51.1`, which
  PyPI no longer has (all 1.51.x gone): the banks paper10 closure cannot be reinstalled from PyPI.
  Find a saved wheel (srv038 Docker, Jawed) or re-lock. Not done yet.
- A `kill` of a `cd ... && python app.py &` subshell leaves the python running: check the port's PID.
- `vexds synth --app-from` shows no context (no sandbox); use `vexds build` with no app/poc.py.

## Relevant wiki pages and files
- wiki/decisions/2026-11-03-poc-context.md, wiki/decisions/2026-10-28-synth-retry-feedback.md
- src/vexds/build/context.py, src/vexds/build/run.py (stage_affected, staged_poc_loop, two_call_loop)
- ~/vexds-work/realapps/titiler-eopf-208a4ce/pipeline/{seed.yaml,run.out,run-ctx.sh,build-12b/}
