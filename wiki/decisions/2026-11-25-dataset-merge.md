---
title: "`vexds dataset merge` and the merged 2026-11-22 rebuild (`rebuild-2026-11-22/all`)"
type: decision
status: draft
sources: [../../src/vexds/store/merge.py, ../../tests/unit/test_dataset_merge.py, ../../src/vexds/evaluate/metrics/paper.py]
updated: 2026-11-25
updated_by: claude (subagent, vex-ds-v4-e9/dataset-merge, for Jawed)
---

`vexds dataset merge` copies several built dataset folders into one. Jawed asked for "one clean
dataset from the 7 folders" of the 2026-11-22 rebuild, so that the reports run on a single folder.
The command builds `rebuild-2026-11-22/all` (outside git): 431 samples, 167 canonical and 264 twins.
These are the 436 samples of the 7 folders minus App B's first attempt in `realworld-p150` (5
samples: 3 canonical and 2 twins). App B's retry, the folder written `realworld-p150-<B>` below, stays
(folder names that hold a private app's name are written with its letter here; `MERGE.json` has them).

## Decisions

1. **Copy, never rename.** Every table row, every seed folder and every `nat3_runs/<run>/` folder is
   copied. Nothing is moved, and the sources are only read: their DBs are opened `immutable`, so
   SQLite writes no `-wal`/`-shm` beside them. A `-wal` that holds pages is refused. Text ids (seed,
   run, program, sample) are kept. An id, seed folder or run folder that is in two datasets stops the
   merge before anything is written; it is never renamed.
2. **Integer row ids are shifted.** `verdicts`, `generator_verdicts` and the other AUTOINCREMENT
   tables number their rows per DB from 1, so the same id appears in every dataset. Each dataset's
   ids are shifted by an offset; the first dataset keeps its own. Columns that reference such an
   id (`samples.verdict_id`, found through the DB's foreign keys) are shifted with them. The
   offsets are recorded in `MERGE.json`, and row order within a dataset is kept.
3. **raw_output points at the copy.** `generator_verdicts.raw_output.run_dir` is an absolute path
   into the source's `nat3_runs/`. A JSON string that starts with `<source>/nat3_runs/` is rewritten
   to `<out>/nat3_runs/`, so the copied run folders are the ones used. The number of rewrites per
   source is in `MERGE.json`. Other stored paths are left as they were: `samples.json_path` (the
   build host's path, which already did not resolve) and `seeds.raw_yaml`.
4. **`--skip-seed DATASET:GLOB`**, where DATASET is a `--dataset` folder name and the option can be
   repeated. It leaves out the matching seeds of that one dataset: the seed folder, the `seeds` and
   `runs` rows, and every row of their programs (programs, verdicts, samples, generator verdicts,
   relabels, harness runs). A GLOB that matches nothing is an error, and so is an unknown DATASET.
5. **Provenance.** `<out>/MERGE.json` records the command and the vexds git rev. For each source it
   records the path, its samples, canonical and twins after the skip, rows per table, the number of
   seed folders, its run folders, what was skipped (seeds, folders, samples, rows per table), the id
   offsets, the raw_output rewrites, and the top-level files not copied (`rq1_metrics.json`,
   `FROZEN.json`, `RUN.txt`: each describes its own dataset only). After the merge,
   `vexds reaggregate --dataset <out>` writes the merged `rq1_metrics.json`.
6. **`--out` must not exist or must be empty.** The merge is built in a temporary folder next to it
   and moved in at the end, so a failed merge leaves nothing behind.

## The merged dataset

```
vexds dataset merge --out rebuild-2026-11-22/all \
  --dataset rebuild-2026-11-22/{synthetic-direct,synthetic-transitive,transitive10,realworld-direct,
            realworld-transitive,realworld-p150,realworld-p150-<B>} \
  --skip-seed 'realworld-p150:<App B seed>-*'
vexds reaggregate --dataset rebuild-2026-11-22/all
```

| Source | Samples | Canonical | Twins |
|---|---|---|---|
| synthetic-direct | 178 | 69 | 109 |
| synthetic-transitive | 94 | 34 | 60 |
| transitive10 | 110 | 40 | 70 |
| realworld-direct | 21 | 9 | 12 |
| realworld-transitive | 10 | 6 | 4 |
| realworld-p150 (App B's first attempt left out: 5 = 3 + 2) | 12 | 6 | 6 |
| realworld-p150-<B> (App B's retry) | 6 | 3 | 3 |
| **all** | **431** | **167** | **264** |

Checks made on 2026-11-25:
- Rows per table equal the sum of the parts minus App B's first attempt: seeds 39, runs 39,
  programs, verdicts and samples 431 each, generator_verdicts 870 (NAT never ran on the left-out
  samples). Every sample joins its own verdict. Every `run_dir` lies in `all/nat3_runs/` and
  exists. `PRAGMA integrity_check` is ok. The copied file trees match the sources file for file
  (20,173 files).
- `vexds report rq2` (the multi-`--dataset` code of `.wt-p3-reports`), for `nat3-cisa-gemma4-26b-a4b`
  and `nat3-cisa-gemma4-26b-a4b-searxng-pretriage3`, canonical and `--both`: the JSON for `all`
  equals the JSON for the 7 parts given as repeated `--dataset`, except for the `dataset`/`datasets`
  labels. Canonical scores n=161, with 6 unadmitted samples excluded.

## Readers that depend on the folder name

- **`vexds report paper` takes a kind per `--part`, not per seed.** With `--part realworld-transitive=all`,
  the real-world table lists all 9 real apps, but it also lists the 30 synthetic seeds, and every row's
  Build reads transitive. A per-kind view works: one folder of symlinks into `all/` per kind, with the kind
  read from the seed's `seed.json` (realworld when `app.consumer: provided`; transitive when
  `cve.location.transitive`). That view's real-world table lists the 9 apps, with 49 samples:
  cirrocumulus, dtale, openml.org, docsifer, titiler-multidim, App A, App B (the retry), App C and App D.
  Outputs and the commands used are in `rebuild-2026-11-22/tables/all-paper/` (`one-part/`, `by-kind/`,
  `RUN.txt`). A fix in the report itself, such as taking the kind from the seed, has not been made.
- **`vexds report nat-failures`** (branch `vex-ds-v4-e9/nat-failure-modes`) finds run folders at
  `<D>/nat3_runs/<tag>-<D.name>/`. On `all` it finds none, and it exits 0 with "0 runs (425 verdicts
  without a run folder)". The smallest fix is in `_candidates`: try `<tag>-<name>` for every
  `sources[].name` in `<D>/MERGE.json` (else `D.name`). With that fix applied in a test, the JSON for `all`
  equals the 7-part JSON except for the `datasets` label (425 runs).
- **`vexds nat3 run`** names new run folders `<tag>-all`, and its opaque ids hash the folder name.
  Samples that already have a verdict for the generator version are skipped. A new sample would get
  a new image tag; nothing breaks.

## See also
- [[2026-11-17-paper-report]] - the report whose kinds are per part
- [[2026-09-28-dataset-layout]] - the per-seed folder layout the merge copies
