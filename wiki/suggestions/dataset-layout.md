---
title: Dataset layout named by lineage (option B)
type: suggestion
status: superseded
sources: [../../datasets/paper10/, ../../src/vexds/store/progstore.py, ../../src/vexds/verify/gate.py, ../../src/vexds/build/run.py]
updated: 2026-09-28
updated_by: claude
---

**Decided and implemented: see [[2026-09-28-dataset-layout]]** (which also lists where the
implementation differs from this page).

Proposal to reorganise a built dataset so each seed folder shows every program by how it
was made (`synth/`, `mut-<id>/`, `<parent>.obf-<id>/`), with that program's code and its
dataset record side by side, and one copy of what a seed's programs share. Chosen by the
user over a nested layout (option A). Not decided yet: this page is for review before a
decision page and any code change.

## Why: the current layout (paper10)

```
datasets/paper10/
  <seed>/_app/                 the synth closure (app.py, wrapper M, poc.body, requirements.lock)
  <seed>/vexds-<id>.json       one per sample, apart from its code
  <seed>/metrics.json
  programs/run-<id>/prog-<id>/ one Docker build context per program
  rq1_metrics.json, build.log, vexds.db
```

- **Folder names are random ids.** The step, the mutation type and whether the LLM wrote
  the code are only in the DB (`programs.step`, `transform`, `parent_program_id`).
- **The label is apart from the code.** The sample JSON is in `<seed>/`, the code in `programs/`.
- **Almost everything is duplicated.** Each program folder is a full build context, so
  paper10's 84 folders hold 756 files. `run_harness.py` is 84 copies with 1 distinct
  content. `seed.json`, `requirements.lock`, `Dockerfile` and `poc.txt` are 84 copies with
  8 distinct (one per seed). `poc.body` equals `poc.txt` in the same folder, and `_app/`
  equals the seed's synth program folder.
- **A program differs from its parent in one or two files.** A mutant changes the wrapper
  (`config_ingest/__init__.py` for pyyaml), an obfuscation changes `app.py`.

## Proposed layout

```
datasets/paper10/
  dataset.json                             manifest: model, git rev, seeds, counts + rq1 metrics
  vexds.db                                 index (same role; repo_path/json_path point at the new folders)
  build.log
  pyyaml-cve-2020-14343/
    seed.yaml                              the spec actually used
    metrics.json                           build stats (synth attempts, mutants applied/skipped)
    shared/
      requirements.lock                    one copy for every program of the seed
      poc.txt
    synth/                                 code/  sample.json
    synth.obf-rename_locals/               code/  sample.json
    synth.obf-alias_imports/
    mut-vcnp-remove_yaml_load/
    mut-vcnp-remove_yaml_load.obf-rename_locals/
    mut-vcnp-remove_yaml_load.obf-alias_imports/
    mut-vcniep-dead_guard/
    mut-vcniep-dead_guard.obf-rename_locals/
    mut-vcniep-dead_guard.obf-alias_imports/
    mut-vccnbca-constant_arg/
    mut-vccnbca-constant_arg.obf-rename_locals/
    mut-vccnbca-constant_arg.obf-alias_imports/
```

- **Folder name = lineage.** `synth`, `mut-<mutation id>`, and `<parent>.obf-<obfuscator>`.
  One level, so `ls` shows all programs and sorting keeps a mutant beside its obfuscations.
  Mutation ids are unique within a seed and obfuscator names are fixed, so names do not collide.
- **Each program folder holds only its own content.** `code/` is the program (app.py plus the
  wrapper package for transitive seeds). `sample.json` is today's `vexds-<id>.json`: the
  OpenVEX label, the V_spec/V_stat/V_dyn evidence and the provenance. Sample and program
  ids stay inside `sample.json` and the DB.
- **Where the code came from is explicit.** `sample.json` gains `origin`: `llm`, `fixture`,
  `mutation` or `obfuscation`.
- **`_app/` goes away.** `synth/code/` plus `shared/` is the frozen closure that
  `vexds build --reuse-app` re-stages.
- **Replay files are generated when needed, not stored.** `Dockerfile`, `harness.json`,
  `run_harness.py` and `seed.json` are derived from `seed.yaml`, `shared/`, `sample.json` and
  the installed package. Build-time verification already does exactly this in a temporary
  folder (`verify/gate.py:74-89`); `vexds replay` would do the same. A new
  `vexds export <sample_id> --out DIR` writes the full self-contained build context when a
  program has to leave the repo. The NAT input staging already strips these files
  (`evaluate/generators/nat/layout.py`), so scoring loses nothing.
- Disagreement samples (`under_investigation`) keep their lineage name; their status is in
  `sample.json`.

## What changes in code

Most readers find programs through the DB (`samples -> programs.repo_path`), so they follow
the new paths without edits: `evaluate/inputs.py`, `relabel/direct.py`, `relabel/pysa.py`.

| Module | Change |
|---|---|
| `store/progstore.py` | Write `code/` + `sample.json` under the lineage folder; stop writing build-context files; add the assembler used by replay/export. |
| `store/db.py` | `Recorder` records the new `repo_path` / `json_path`. |
| `build/run.py` | Lineage folder names; `shared/`; drop `_app/`; `--reuse-app` reads `synth/code/`; `dataset.json`. |
| `build/writer.py` | `origin`; `sample.json` beside the code. Also the place to fix the hard-coded `bandit` V_stat (see below). |
| `store/replay.py` | Build from the assembled context instead of the stored one. |
| `cli/commands.py` | `vexds export`, `vexds migrate-layout`. |
| `evaluate/metrics/realism.py` | Glob `*/code` instead of `programs/*/prog-*`. |
| `build/reaggregate.py`, `evaluate/metrics/rq1.py` | Read `metrics.json` / write `dataset.json` at the new paths. |

## Migrating paper10 and paper10-direct

A one-off `vexds migrate-layout DATASET` rebuilds the tree from `vexds.db` (lineage from
`parent_program_id` + `transform`), moves `code/` and `sample.json`, writes `shared/`, and
rewrites `repo_path` / `json_path`. No LLM call, no rebuild. Check: the same 84 / 112
samples with identical labels and code hashes, and `vexds replay` reproducing a few
verdicts (one per step).

## Also fix while here

Every sample JSON records `V_stat: bandit@1.7.x` and a Bandit witness
(`build/writer.py:88`, `:224` hard-code it), but the verdict evidence shows CodeQL for all of
paper10 and Semgrep for 100 of 112 paper10-direct samples. The re-labeler's disjointness
guard reads the engine from the seed YAML, so kappa is not affected; the published records
are. The migration can rewrite the field from the seed's `verification.v_stat.engine`.

## Open questions

- Keep rejected synth attempts under `rejected/attempt-<n>/`? It would have made the ply
  failure diagnosable (today a rejected attempt leaves only a line in `metrics.json`).
- One build per seed per dataset: a second run of the same seed into the same `--out`
  would now overwrite rather than add a `run-<id>` folder. Current practice already
  builds into a fresh `--out`.
- Order against the V_dyn rework: the replay harness is part of V_dyn, so settle both in
  one design pass.

## See also
- [[2026-09-27-src-layout]] - the package layout this builds on
- [[2026-09-27-paper10-synth-rerun]], [[2026-09-28-paper10-direct-rerun]] - the datasets to migrate
