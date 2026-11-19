---
title: "`vexds seed transitive`: a direct seed's transitive setting, with the wrapper named by SYNTH before the app"
type: decision
status: draft
sources: [../../src/vexds/spec/v2.py, ../../src/vexds/spec/adapt.py, ../../src/vexds/spec/models.py, ../../src/vexds/build/prompt.py, ../../src/vexds/build/run.py, ../../src/vexds/build/manifests.py, ../../src/vexds/verify/stat.py, ../../src/vexds/verify/gate.py, ../../src/vexds/harvest/emit_v2.py, ../../datasets/paper10/spec/seeds/, ../../datasets/paper10-direct/spec/seeds/]
updated: 2026-11-19
updated_by: claude (vex-ds-v4-53)
---

A new `vexds seed transitive <direct seed>` writes the transitive setting of a v2 direct seed. The result is a copy
with five edits, no new keys and no new provenance, the same shape as the 7 hand-converted paper seeds. Its
`reach_via` is left empty: the build asks SYNTH to name the wrapper M, checks the name against PyPI in a loop
before any app is generated, and refuses to verify while the name is empty (Cathrine's rule on #37). This is the
harvester part of #37. Approved by Jawed on 2026-11-11, before any code; status `draft` until it is built and run.

## Why
- The harvester writes only direct seeds (`harvest/emit_v2.py`: `"transitive": False`).
- The 7 paper transitive seeds were converted by hand ([[2026-11-09-transitive-seeds-no-app-block]], decision 4).
- 10 direct seeds have no transitive setting: copier, dulwich, flask-reuploaded, linuxfabrik-lib, numexpr,
  owlmixin, pyyaml-2017, redshift-connector, templated_dictionary and transmute-core.
- On #37 (11-09), Jawed proposed and Cathrine agreed: the harvester leaves `reach_via` empty, the build fills it
  from the M that SYNTH writes, the PyPI name check runs on that name, and the build refuses to verify while
  `reach_via` is empty.

## 1. The seed folder (checked against `spec/v2.py`)
What the schema allows:
- Every model is `extra="forbid"`, so the link to the direct seed can only be a `#` comment.
- `seed_id` must be the same in all 4 files (`SeedBundle._cross_file`).
- `SynthFile.reach_via` (default `[]`) is tagged `[synth] or fact of a provided app`. The v2 schema already
  accepts `transitive: true` with an empty `reach_via` for `consumer: synthesized`; only `provided` must name it.
- `unverified` may list only a file's model-proposed fields:
  - `seed.yaml`: the `sink.*` fields;
  - `verification.yaml`: `v_dyn.library_reach_function`.

  All 10 direct seeds have `unverified: []`.
- From `provenance` the build reads only `synth.provenance.sink_recipe` (`adapt.py:116`) and each model-proposed
  field's `verified` flag.

The command copies the 4 files and makes these edits:

| File | Copied as is | Edited | Added |
|---|---|---|---|
| `seed.yaml` | library, advisory, sink, provenance, unverified | `seed_id` → `<id>-transitive` | header comment naming the direct seed's folder and commit |
| `mutation.yaml` | justifications, skip | `seed_id` | header comment "The direct seed's choices." |
| `synth.yaml` | `consumer: synthesized`, `app.launch`, `sink_recipe` and its provenance, unverified | `seed_id`, `transitive: true` | `reach_via: []` (written out) with a comment |
| `verification.yaml` | `v_dyn`, `v_stat.mode`, `v_stat.rule`, provenance, unverified | `seed_id`, `v_stat.engine: codeql` | the #103 comment the 7 carry |

- **`v_stat.engine`.** Since #78, `semgrep` and `codeql` mean the same: `REACH_ENGINES = {"codeql", "semgrep"}`
  (`verify/stat.py:39`), and every reader tests membership. Readers: `gate.py` 144, 284 and 372,
  `sandbox/docker.py:634`, `build/writer.py:122`.
  - Both run CodeQL and Pysa, and a transitive seed's CodeQL database covers site-packages (M and L) either way
    (`gate.py:284`).
  - The edit replaces a stale label and changes no behaviour (Jawed, 11-11: keep it).
  - Renaming `semgrep` on the 17 direct seeds, and dropping it from the schema, is a separate cleanup after the
    freeze.
- **`v_stat.mode` is copied.** The 7's advisory mode on monai and snorkel was set by hand after their runs; a new
  seed that needs it gets it the same way, logged.
- **Refused:**
  - `consumer: provided` (a real app brings its own topology and `reach_via`);
  - a seed already transitive or whose id ends in `-transitive`;
  - an existing target folder (never overwritten);
  - anything that is not a v2 folder or fails `SeedBundle.load`.

  A valid but unbuildable seed is copied with its `unverified` kept, and `vexds build` refuses it as before.
- `vexds seed harvest --transitive` writes `<id>/` and `<id>-transitive/` through the same function.

Example, copier (generated and checked on 11-11 outside the repo): `SeedBundle.load` loads it as transitive and
buildable, with library, advisory, sink, launch, recipe, v_dyn and mutation skips equal to the direct seed's.
`load_seed` refuses it on main ("location.transitive is true but location.reach_via is empty"): the validator
edit in section 2 lifts that for a synthesized seed.

```diff
 synth.yaml
-seed_id: copier-cve-2025-55214
-transitive: false
+seed_id: copier-cve-2025-55214-transitive
+transitive: true
 consumer: synthesized
+# The wrapper M is SYNTH's: the build names it, checks the name is not on PyPI, and fills
+# reach_via before the app is generated (#37).
+reach_via: []
 app: {launch: python app.py, http 8000 POST /}       (unchanged)
 verification.yaml
-  engine: semgrep
+  # The transitive setting's: CodeQL and Pysa follow the app into the installed M (#103).
+  engine: codeql
```

## 2. The wrapper name: chosen and checked before the app
```
vexds build --synthesize, a transitive seed with reach_via: []
  NEW      name step: a small call to the SYNTH model returns {"package": ..., "function": ...}
           checks: Python identifiers; package is not L's import or distribution name; not a stdlib
           module; its distribution name is not on PyPI (manifests.pypi_has_project)
           taken -> ask again with the names refused so far and why; at most 5 tries, then the seed is
           refused with the names tried
           free  -> reach_via = ["<package>.<function>"], fixed for the whole build (every app and PoC retry)
  EXISTING _refuse_a_published_wrapper_name (#108): now has a name, a second lookup
  EXISTING app call: the topology prompt names M (build/prompt.py), as for the 7
  EXISTING verification, mutants, obfuscations, fixed run; each sample's seed.json records reach_via
```
- **Why before the app:** a taken name costs one small call, never an app, a PoC and a verification.
- **Why one name per build:** all attempts and samples of a seed share one M.
- **Reused unchanged:**
  - `manifests.pypi_has_project`;
  - `run._refuse_a_published_wrapper_name`, which until now skips an empty `reach_via`;
  - `manifests.refuse_published`, the last check when the manifests are written;
  - the topology prompt;
  - `run._synthetic_app` and `_generate_transitive_closure`.
- **Edited:**
  - `spec/models.py:Seed._transitive_signals_agree`: allow `transitive` with an empty `reach_via` only without
    an `app:` block;
  - `build/prompt.py`: no `wrapper.handle` fallback; an app prompt with an empty `reach_via` raises;
  - `build/run.py:run_seed`: the name step before the #108 check. With `--reuse-app`, the name comes from the
    reused parent's sample;
  - `verify/gate.py:verify`: refuse a transitive seed whose `reach_via` is empty.
- **Added:**
  - the name prompt and the loop (`build/prompt.py`, `build/synth.py`);
  - `harvest/transitive.py`;
  - its line in `cli/commands.py`;
  - `--transitive` in `harvest/cli.py`.
- **Not chosen:** running the name loop in the seed command and writing the name into `synth.yaml`. That goes
  against the agreed #37 rule and needs model credentials and network in a seed command.

## 3. Tests and run
- **Unit (offline, PyPI and the model stubbed):**
  - the edits and refusals of section 1;
  - regenerating the 7 keeps their facts;
  - the name loop: taken name passed back, L's own name refused, 5 refusals refuse the seed;
  - no `wrapper.handle`;
  - the gate refuses an empty `reach_via`;
  - `--reuse-app` reads the name back;
  - `test_every_committed_seed_agrees_with_itself` allows an empty `reach_via` only for a synthesized
    transitive seed.

  Then `make test-slow` on fresh images.
- **Seeds:**
  - 8 folders go into `datasets/paper10/spec/seeds/` on this branch, and the 8 are built. pyyaml-2017 (its
    recipe's explicit unsafe Loader makes the fixed run fire) and numexpr (never produced its effect) wait for
    their direct seeds' fixes, then are generated with one command each.
- **Run:**
  - `vexds build --synthesize --retry-app 5 --retry-poc 3 --cost-in 5 --cost-out 25`, the freeze's flags.
  - `--out ~/Documents/Vex-DS/freeze-test/transitive10/run1`, under the shared Docker lock behind the real-app
    freeze run, with a `RUN.txt`.
  - Reported apart from the freeze numbers, in `freeze-2026-11/README.md`'s format, plus each seed's M name and
    any names refused on the way.
- **Merge:** the PR opens after the freeze tag. New seed folders and a new subcommand would make the freeze diff
  (`e837df6` against the tag on `src/`, `datasets/*/spec`) non-empty.

**Result (2026-11-11, ad16033):** `make test-slow` 2244 passed, 5 skipped. 6 of 8 admitted, 82 samples, 1
disagreement; 8 of 8 wrappers named, one PyPI collision caught on the way. linuxfabrik and redshift crashed after
admission in `uv lock` (`requires-python ==3.11.*`, a manifests bug outside this command, fixed separately). See
[[2026-11-11-transitive10-run]].

**Regenerated after #138 (2026-11-19).** #138 gave the 8 direct seeds `sink.vulnerable_functions` and
`library.upstream_fix` and removed VCNP's fallback to fq_call's def, so the 8 copies were removed and written
again with this command (Jawed's choice over holding copier, owlmixin and templated_dictionary back, Mohannad's
#127 review). They differ from the old copies only by those two fields, their comments and the header's origin
commit; the golden prompts are unchanged. The transitive10 run above used the old copies, so its VCNP samples
predate the fix. Point 2 of the same review: `test_a_transitive_seed_keeps_its_direct_seeds_facts`
(`tests/unit/test_seed_transitive.py`) runs `_same_facts` on every committed `X-transitive` folder under
`datasets/*/spec/seeds/` against its direct `X`, and fails naming the seed, the fields and the command to rerun.
The 7 converted by hand differ by design in `synth.app.launch.http` and a named `reach_via` (and `v_stat.mode`
for monai and snorkel); the test's `HAND_SET` lists exactly those fields. It failed on the 8 old copies.

## See also
- [[2026-11-09-transitive-seeds-no-app-block]] - how the 7 were converted; the `app:` block the build makes
- [[2026-11-10-witness-check]] - transitive rules name the wrapper (`via`)
- [[2026-11-05-vspec-cases]] - V_spec's case T, which these seeds go through
