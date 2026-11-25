---
title: D, D_OBF and D_rej as separate stores (one DB, a store per program, a folder per store)
type: decision
status: draft
sources: [../../src/vexds/store/db.py, ../../src/vexds/store/progstore.py, ../../src/vexds/build/run.py, ../../handoff/2026-11-25-separate-stores-rej-obf.md]
updated: 2026-11-25
updated_by: claude (vex-ds-v4-81)
---

**Decision** (Jawed, 2026-11-25). The build output holds the paper's three sets as separate stores:
**D** (admitted parents P_s and admitted mutants P_m, the benchmark), **D_OBF** (admitted obfuscated
variants P_o) and **D_rej** (every rejected candidate of every stage, with its verdict). Refused faulty
rewrites are a fourth store, **refused**, outside D_rej (paper §3.3.3). There is still one `vexds.db`:
each program row says which store it is in, and each seed folder has one sub-folder per store. Old
single-layout datasets are converted once by a migration command; readers read the new layout only.

**Why.** Today D_rej is spread over three places: rejected SYNTH attempts only in `<seed>/rejected/attempt-<n>/`
and `metrics.json` (no DB row), rejected mutants and variants as `under_investigation` rows and folders mixed
in with the benchmark, refused rewrites only in `metrics.json`. The paper's counts (attempts,
r_rej = |D_rej| / (|D| + |D_OBF| + |D_rej|)) had to be put together from all three, and the benchmark
folder held samples that are not in the benchmark. One DB was chosen over three DB files because the sets
are linked (a variant's or a rejected mutant's parent is in D) and share seeds and runs: one DB keeps
those links as foreign keys and makes r_rej one `GROUP BY`.

## Layout

```
<out>/vexds.db                          programs.store = D | D_obf | D_rej | refused
<out>/<seed_id>/
  seed.json  metrics.json  shared/      as before (shared by every store)
  D/
    synth/                              P_s
    mut-<mutation id>/                  P_m, admitted
  D_obf/
    synth.obf-<obf id>/                 P_o, admitted
    mut-<mutation id>.obf-<obf id>/
  D_rej/
    synth.attempt-<n>/                  rejected SYNTH attempt: code/, poc.py, verdict.json
    mut-<mutation id>/                  mutant V rejected: code/, sample.json (under_investigation)
    <parent>.obf-<obf id>/              variant V rejected: code/, sample.json (under_investigation)
  refused/
    <parent>.obf-<obf id>/              rewrite refused: code/ (when one was made), reason.json
```

`programs.repo_path` becomes `<seed_id>/<store>/<lineage>`; every reader already goes through it
([[2026-09-28-dataset-layout]]).

Banks (freeze-2026-11, CVE-2026-44209): `D_rej/synth.attempt-0/` and `D_rej/synth.attempt-1/` (both
rejected by `benign_handled`), `D/synth/` (admitted on the third attempt), `D/mut-vccnbca_constant_arg/`,
`D/mut-vcniep_dead_guard/`, `D/mut-cnp_uninstall_from_image/`, and its 8 variants under `D_obf/`.
Banks had no rejected mutant or variant and no refused rewrite.

## What goes where

| Candidate | Store | DB rows |
|---|---|---|
| SYNTH attempt admitted (and not rejected by the fixed run) | D | program, verdict, sample |
| SYNTH attempt rejected by V, by the fixed run, or with no verify run (error) | D_rej | program (`step = synth`, `transform = attempt-<n>`), verdict (the error in `evidence` when there was no run) |
| Mutant admitted / rejected by V | D / D_rej | program, verdict, sample (`under_investigation` when rejected) |
| Variant admitted / rejected by V | D_obf / D_rej | program, verdict, sample (`held_out`; `under_investigation` when rejected) |
| Variant refused (rename-back check fails, or its app does not start) | refused | program, verdict when one ran; reason in `reason.json` |

Not candidates, so not in any store: a variant whose verify failed twice on Docker (nothing is known about it),
a mutation form refused or skipped before a program was made. Both stay in `metrics.json`, as today.

A rejected mutant or variant keeps its `sample.json` (Jawed's choice): the record is the same as today, only its
folder and store change. Scorers select by store (D for RQ2, D_obf for RQ3), never D_rej or refused.

## Old datasets

`vexds dataset migrate-stores OLD NEW` writes a copy of an old dataset in this layout: `rejected/attempt-<n>/`
becomes `D_rej/synth.attempt-<n>/` with a program and verdict row, `under_investigation` mutants and variants
move to `D_rej/`, refused entries of `metrics.json` `obfuscations[]` become `refused/` rows (reason only: their
code was never kept). OLD is not changed. The rebuild of 2026-11-22 reused apps, so its seeds have no rejected
attempts; `--attempts-from FREEZE` takes them from the freeze's `rejected/` folders.

## See also
- [[2026-09-28-dataset-layout]] - the per-seed lineage layout this splits by store
- [[2026-11-19-rejection-report]] - `vexds report rejections`, which reads D_rej after this change
- [[obfuscation]] - why a refused rewrite is not a sample
