---
topic: one seed-driven synthesizer with app and PoC as separate targets
status: in-progress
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
offline suite 505 passed, 10 Docker tests deselected):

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
| PoC audit | every `poc.py` runs under an audit hook; the `poc_client` probe flags a file write, a spawn or a native load; blame goes to the PoC | `verify/dyn.py`, `verify/probes/generic.py` |

**Not verified by any test that runs the real flow** (checked by reading only, because it needs
Docker or a live model):
- `v_dyn()` itself: no offline test launches an app. Its helpers are tested with real
  subprocesses, and the payload placement (argv/env/file/stdin, UTF-8 and NUL handling, binary
  bytes) is now a pure function with its own tests. Still read-only: that `v_dyn()` runs the
  builder before launch and skips the client after it.
- The Docker integration tests (4 files, 10 tests) were updated to the new APIs and to write
  into the watched directory, and **have not been run**.
- No live synthesis has been run: the prompts are reviewed as text only.
- The audit runner now wraps every `poc.py` run, including the generated template and the two
  transitive fixtures. Reading shows they write nothing, but this is the first time they run
  under it.

## Next steps
1. **Phase B, the run (needs Docker).** The `test_cli_transport.py` tests are rewritten to use
   builder scripts (plus two new ones: the legacy `poc.body` fallback, and a builder that
   writes the effect itself and must NOT be admitted). They have not been run. `docker rmi`
   every `*-v0-2-0` image, then `make test-slow`. This is the first real run of everything
   listed above as unverified.
2. **Phase C (after B is green).** Delete the string-payload machinery: `_GENERATED_POC_CLIENT`
   and the nonce-token substitution, `poc.body`, `load_poc_body`, `shared/poc.txt`, `has_poc`
   in `progstore` / `gate` / `db`, the `poc_body` parameters, and `--reuse-app` of old datasets.
   The list and the reasons are in decision 15 of the decision page.
3. **A first live synthesis run** on a few seeds, reading each rejected attempt: expect low
   admission (decision 7). Prompt changes follow what the failures show, as golden diffs.
4. **Choices taken by default, reversible** (decisions 15 and 16): the payload travels as
   stdout bytes, a crashed builder launches the app with no payload, and a flagged script is
   decisive (one line in `registry._select` makes it recorded-only). Confirm or change them.
5. Housekeeping: `rq1.load_samples` finds no samples in the lineage-layout datasets (an older
   bug, untouched); the seed-schema fields `prompt_template`, `sink_recipe`, `canonical_payload`
   and `PocSpec.transport` stay until the seed-file split removes them.

## Gotchas / do not repeat
- **Run tests with `PYTHONPATH=src`**: plain `pytest` in this worktree imports `vexds` from the
  main checkout. `PYTHONPATH=src .venv-host/bin/python -m pytest -m "not slow"`.
- **Expect admission to drop on both arms.** The direct arm lost its hand-written prose, and
  the transitive arm lost `sink_recipe`; that is the result, not a regression (decision 7).
  The old parity (108/112 on `paper10-direct`) cannot be reused: programs whose PoC writes the
  old marker are no longer admitted on replay (decision 13).
- **Old datasets are not a goal.** Programs built before the PoC was a script keep working only
  through the `poc.body` fallback, which phase C deletes.
- **Do not migrate the seed YAMLs from this work.** A colleague is splitting the seed file into
  app / poc / verifier; two work items rewriting the same 20 files is what AGENTS.md forbids.
  `spec/models.py` was edited with the user's permission (the `Provenance` map, `poc_role`);
  that colleague reconciles it.
- **V_dyn no longer overwrites a script in the workdir** for non-`app:` seeds (it used to).
  The template left behind by the previous program is recognised by its content and replaced.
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
