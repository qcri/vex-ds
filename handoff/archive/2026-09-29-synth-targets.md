---
topic: one seed-driven synthesizer with app and PoC as separate targets
status: done
owner: claude (synth-targets session, 2026-09-30)
created: 2026-09-29
branch: claude/synth-targets
---

> **Design points 1 and 2 of 5**: (1) a single prompt **builder**, assembled from the seed and
> never carried as prose inside it; (2) **app** and **PoC** as two independently requestable
> synth tasks. The five: 0 fixture-poc-double-launch · 1+2 this · 3 poc-form · 4 vdyn-probes.
> Rewritten 2026-10-01 from a dated log into the current state; the history is in `git log`
> and `wiki/log.md`.

## Goal
One synthesizer whose prompt is **assembled from structured seed fields**, with **app** and
**PoC** as two separate model calls, so app-difficulty and exploit-difficulty are separately
measurable. The PoC is a `poc.py` script V_dyn runs. Design:
`wiki/decisions/2026-09-30-synth-targets.md` (16 decisions); proposal and review:
`wiki/suggestions/synth-targets.md`.

## Current state

**Implemented and committed** (branch based on the closed `claude/vdyn-probes`; nothing pushed;
offline suite 578 passed, 14 Docker tests deselected):

| area | what | where |
|---|---|---|
| prompts | one builder, targets `app` / `poc`, structured fields only; fixed rules in one tagged list; the poc rules differ by role | `build/prompt.py`, golden files in `tests/fixtures/golden_prompts/` |
| synthesis | `synthesize(seed, target, given=)`, `SynthResult`, per-target provenance | `build/synth.py`; `vexds synth` in `build/synth_cmd.py` |
| pipeline | one two-call loop for direct and transitive seeds; failures blamed on the app or the PoC; `--retry-app` / `--retry-poc`; cost split by target | `build/run.py` |
| old code | `synth_transitive.py` and the single-call `run_synth` deleted | |
| provenance | nested `synth: {app, poc}` map in `sample.json`; staged / reused markers; `rq1` reads both shapes | `spec/models.py`, `build/writer.py`, `evaluate/metrics/rq1.py` |
| storage | the script is `shared/poc.py` (and in `rejected/`) | `store/progstore.py` |
| filesystem witness | `fs_region`: a watched directory, `/tmp/vexds_watch/`; `fs_marker` kept as recorded-only; the effect line lives in `probes.yaml` | `verify/probes/` |
| PoC roles | `poc.py` is a **client** for http and a **payload builder** for stdin/argv/file/env, from one accessor `spec.models.poc_role` | `verify/dyn.py`, `build/prompt.py` |
| PoC audit | every `poc.py` runs under an audit hook; the `poc_client` probe flags a file write, a spawn, a native load or a read of the app's source; blame goes to the PoC | `verify/dyn.py`, `verify/probes/generic.py` |
| app audit | the coverage runner records the APP's spawn / exec / unpickle / connect events; the `app_audit` probe is supporting only | `verify/dyn.py`, `verify/probes/generic.py` |
| benign baseline | the PoC is re-run with `--benign`; the reading `benign_baseline` is recorded-only | `verify/dyn.py` (`v_dyn_baselined`), `verify/gate.py`, `build/run.py` |
| string payload | **deleted** (phase C): no generated client, no `poc.body` / `shared/poc.txt`, no fallback; a program with no `poc.py` has no PoC | `verify/dyn.py`, `store/`, `build/` |

**Not verified by any test that runs the real flow** (checked by reading only, because it needs
Docker or a live model):
- `v_dyn()` itself: no offline test launches an app inside the gate. What IS tested for real:
  the PoC audit runner and the CLI payload builder (subprocesses), the payload placement (a pure
  function), and the **coverage runner with the app audit hook** (real coverage, seven apps,
  old vs new identical). Still read-only: that `v_dyn()` runs the builder before launch and
  skips the client after it.
- The Docker integration tests (4 files, 14 tests) were rewritten to client / builder scripts
  and to the watched directory, and **have not been run**.
- **Phase C (the string-payload deletion) was done before the Docker run, at the user's request.**
  If the builder path has a bug there is no `poc.body` fallback to fall back on.
- No live synthesis has been run: the prompts are reviewed as text only.
- The runner and the audit runner ship in the Docker image: `docker rmi` the `*-v0-2-0` images first.

## Next steps
**2026-10-01: Docker released by the user; the Foundry key (claude-opus-4-6) was checked and works.
Step 1 DONE: the three `*-v0-2-0` images were removed, then `make test-slow` gave **591 passed,
1 skipped, 0 failed** (5 min 18 s). The rewritten Docker tests (builder, cheating builder not
admitted, http client, watched dir, benign baseline) all pass. The one skip is the known banks
lock rot (`litellm==1.51.1` gone from PyPI). Step 2 (live synthesis) is next, on three seeds:
`pyyaml_cve_2020_14343` (client, fs), `pyjwt_cve_2026_48522` (client, ssrf),
`pyyaml_cli_stdin_cve_2020_14343` (builder).

Step 2 DONE (2026-10-01). First live run admitted only pyyaml; pyjwt and the stdin builder
failed. Two fixes (wiki decision 19, commit f05e626): APP rule D19 pins the sink call to the
seed's exact `fq_call` name (pyjwt wrote `jwt.PyJWKClient`, static matchers wanted bare
`PyJWKClient`); the shared no-spawn PoC rule is now CLIENT-only (it had steered the builder to
`os.makedirs`, a dir not a file). Also `test_synth_backend` clears `ANTHROPIC_FOUNDRY_*`. After
the fixes ALL THREE admit (run2, run3): 30 samples, Y_synth=0.5, 2 disagreements, Y_mut=0.78.
poc_role clarified as a delivery mode in docs only (commit a08735a). Offline 578 passed; Docker
591 passed / 1 known skip. Runs under datasets/synth-targets-live/ (gitignored).**

1. **The Docker run (needs Docker).** `docker rmi` every `*-v0-2-0` image, then `make test-slow`.
   This is the first real run of everything listed above as unverified, including the rewritten
   CLI tests (a builder, a builder that cheats and must NOT be admitted, an http client).
2. **A first live synthesis run** on a few seeds, reading each rejected attempt and the new
   `app_audit` evidence: expect low admission (decision 7). Prompt changes follow what the
   failures show, as golden diffs.
3. **The benign baseline is built, recorded-only** (decision 18). It has not run on Docker. Read
   `benign_baseline` in the first live runs: `clean` is what we want, `effect` means the PoC's
   "benign" input exploited, `unmeasured` means the script ignores `--benign` or the app did not
   start. Flip `registry.BASELINE_ROLE` to `ROLE_ATTRIBUTION` to make it decisive once the data
   supports it. The two transitive fixtures read `unmeasured` by design.
4. **Choices taken by default, reversible** (decisions 15 and 16): payload as stdout bytes, a
   crashed builder launches the app with no payload, a flagged script is decisive (one line in
   `registry._select` makes it recorded-only).
5. Housekeeping: `rq1.load_samples` finds no samples in the lineage-layout datasets (an older
   bug); the seed-schema fields `prompt_template`, `sink_recipe`, `canonical_payload` and
   `PocSpec.transport` stay until the seed-file split removes them.

**Dangling wiki links (checked 2026-10-01; decision: leave them).** Four `[[...]]` targets do not
resolve on this branch. `[[2026-09-29-vdyn-rework]]` lives only on `claude/real-app-discovery` and
`claude/dataset-layout` -- our decision page links it 4x. This branch and `claude/vdyn-probes`
dangle it identically (they agree, so it is a lineage split, not a contradiction); it resolves when
all branches merge to `main`. The file was NOT copied here, to avoid a second divergeable copy
(AGENTS.md). The other three -- `[[verifier-gate]]`, `[[mutation-coverage]]`, `[[split-seed-configs]]`
-- predate this work (the last is a forward-ref to the seed-file split) and are not ours to fix.

## Gotchas / do not repeat
- **Run tests with `PYTHONPATH=src`**: plain `pytest` in this worktree imports `vexds` from the
  main checkout. `PYTHONPATH=src .venv-host/bin/python -m pytest -m "not slow"`.
- **Expect admission to drop on both arms.** The direct arm lost its hand-written prose, and
  the transitive arm lost `sink_recipe`; that is the result, not a regression (decision 7).
  The old parity (108/112 on `paper10-direct`) cannot be reused: programs whose PoC writes the
  old marker are no longer admitted on replay (decision 13).
- **Old datasets are not a goal.** Programs built before the PoC was a script cannot be replayed
  or reused (their payload string is gone); `migrate-layout` still carries a v0.2 dataset's
  `poc.txt` through verbatim.
- **Do not migrate the seed YAMLs from this work.** A colleague is splitting the seed file into
  app / poc / verifier; two work items rewriting the same 20 files is what AGENTS.md forbids.
  `spec/models.py` was edited with the user's permission (the `Provenance` map, `poc_role`);
  that colleague reconciles it.
- **V_dyn never writes a `poc.py`.** It runs the one in the workdir; with none, nothing runs and
  `poc_client` reads unmeasured.
- **Docker images are global, not per-worktree.** After changing framework code, `docker rmi`
  every image whose tag ends in `-v<version>` before `make test-slow`, or the Docker tests run
  stale in-container code. This matters here: `probes.yaml` and the audit runner ship in the image.

## Branch and merge protocol
- Branch `claude/synth-targets`, own `git worktree`, based on `claude/vdyn-probes`.
- **Merges last** of the four; it is the item that moves the numbers.
- **The dataset rebuild and `vexds report` happen once, on `main`, after all four merge.**
- It touches `verify/dyn.py`, `verify/probes/`, `build/writer.py` and `build/run.py`, which the
  earlier items owned; those handoffs are closed.

## Relevant wiki pages and files
- `wiki/decisions/2026-09-30-synth-targets.md` (the decisions), `wiki/suggestions/synth-targets.md`
- `wiki/concepts/vdyn-flow.md` (§1 where the app and PoC come from, §6 probes)
- `wiki/suggestions/poc-form.md`, `wiki/suggestions/vdyn-probes.md`
- `src/vexds/build/{prompt,synth,synth_cmd,run,writer}.py`, `src/vexds/verify/{dyn.py,probes/}`,
  `src/vexds/spec/models.py`, `src/vexds/store/progstore.py`
- `tests/unit/test_{prompt_builder,synthesize,two_call_loop,poc_audit,poc_payload_builder,synth_provenance,region_probe}.py`
