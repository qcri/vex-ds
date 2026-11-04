---
topic: PoC prompt context + titiler-eopf admission
status: in-progress
owner: claude (Cathrine's session)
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
  Output: pipeline/build-12b/. Checked 2026-11-03 evening, admission stands:
  - "Incomplete" is the CWE catalog's entry status (CWE-1336/CWE-94 maturity), not the sample's.
    VEX status: affected.
  - The witness file is written only by the Jinja payload inside fsspec `_process_gen` (server side);
    poc.py only sends HTTP and checks for the file. benign_handled, benign_no_effect, fixed_no_effect,
    poc_client all true.
  - V_spec "1 call of fsspec.url_to_fs in main.py" is the reach_via alias: TilerFactory( at main.py:67.
    Semgrep's 0 is consistent (no direct fsspec call; recorded only in transitive mode).
  - Minor: v_dyn_runs duration_s is 0.0 (timing not recorded); not looked into.
- The wt-eopf-ctx staged gate diff is IDENTICAL to commit 923015a on claude/realapp-transitive-spec
  (that branch is committed, clean, unit suite passed).
- Rounds 1-11 (no context) all rejected; hand-written PoC and partial build-8 set aside in
  realapps/titiler-eopf-208a4ce/not-counted-handwritten/ (not counted).

## Removed (images only, all rebuilt by vexds from their locks; no files deleted)
- 2026-11-03 17:05, before reach-lazy slow suite: vexds-cve app_app_7d8c8531 fsspec 2025.7.0 + 2026.6.0
  (the eopf round 12b images), vexds-harness base-py3.11. Recorded in slow-VEXDS-reachlazy-2026-11-03.log.
- Before pocctx (11-03) and rtspec (11-04) suites: the suite's pyyaml test images + harness; in their logs.
- 2026-11-04 ~10:26, before multidim round 1: 6 image IDs, output NOT logged at the time; from
  `docker events`: 495c7688, 85e19f4f, 4d82068f, bc75a127 (= the pyyaml test images listed at 10:22),
  8c8c2874, 34dd00e9 (presumed pyyaml_5_3_1 test image + harness from the rtspec suite).
- Moved, not deleted: realapps/titiler-multidim/pipeline-ctx/app/poc.py -> pipeline-ctx/poc-from-round4-not-counted.py
  (a copy; originals in pipeline/app and /local/cshalby-vexds/... untouched).
- From now on: list what will be removed into a log before every rmi/prune/move.

## 2026-11-04
- Slow suites, fresh images: reach-lazy 1584 passed, poc-context 1608, realapp-transitive-spec 1586 (all exit 0).
- PR drafts written (session scratchpad), not shown/pushed yet.
- titiler-multidim round 1 with the PoC context started ~10:26: realapps/titiler-multidim/pipeline-ctx/
  (seed = old seed + advisory_text; old round-4 poc.py set aside). **ADMITTED 10:35, attempt 0.0**
  (PoC by SYNTH, rho_poc_v1 v6). Deciding probes all true (fs_region, library_reach _process_gen,
  poc_client, benign_handled, fixed_no_effect: fsspec 2026.6.0 clean); the witness is written only by the
  jinja payload server side. Note: multidim at that commit carries titiler-xarray's reader in its own
  repo, so the fsspec.filesystem call is the app's own (direct, not transitive): V_spec 2 calls, semgrep 2.
  Real-world apps admitted: 2 (eopf transitive, multidim direct).
- open-webui / LocalAI / text-generation-webui: NOT staged (the staging attempt was stopped).
- PRs: #94 #97 merged 11-04. #95: main merged (0badfa8, log conflict) + Jawed's BuildKit point
  (d398563, docker_build helper, 6 sites); #65: main merged (7e037a7). Both unit suites pass; slow
  suites running (~/vexds-work/slow-2026-11-04-prs.sh), NOT pushed yet.

- 11:55 all up for review (Jawed): #100 = reach-lazy-module (+ Copilot fix 7e57203, slow 1604),
  #101 = realapp-transitive-spec (slow 1605), #102 = poc-context stacked on #100 (slow 1670, retarget
  to main after #100 merges). #95 pushed with the split pip caches (slow 1609); #65 merged (706305d);
  #59 updated for Mohannad (4f6f155). Old shared /vexds-pip cache record pruned (logged in
  ~/vexds-work/prune-old-vexds-pip-2026-11-04.log).

1. DONE: "Incomplete" and the benign run checked (above).
2. RUNNING (started 2026-11-03 evening, nohup, srv024): ~/vexds-work/slow-2026-11-03.sh runs
   `make test-slow` on VEXDS-reachlazy then VEXDS-pocctx, rmi of `-v0-2-0` images before each.
   Logs: ~/vexds-work/slow-VEXDS-{reachlazy,pocctx}-2026-11-03.log (each ends "exit N", then a grep
   count of the new recipe.py code in the image: must be > 0). Do not use Docker on srv024 from other
   code until both logs end. /var had 5.7 GB free at start; if a log shows "no space left", prune
   vexds build cache as in Gotchas and rerun. Not yet run: test-slow on claude/realapp-transitive-spec.
3. DONE: gate fallback is commit 923015a on claude/realapp-transitive-spec.
4. Show Cathrine PR drafts (reach-lazy-module, poc-context, realapp-transitive-spec) before pushing.
   Clash check 2026-11-03 (after fetch), files overlapping open remote branches:
   e2e-for-jawed: build/prompt.py, build/synth.py, golden_prompts/VERSIONS.json;
   exploit-kinds: harvest/facts.py, spec/models.py, spec/v2.py;
   issue-9-contamination: cli/commands.py, spec/models.py; transitive-discovery (#65): cli/commands.py;
   witness-rules (#97, Jawed): build/run.py. gate.py and test_staged_app_verify.py: no overlap.
   Rerun the check before pushing.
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
