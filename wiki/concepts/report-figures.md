---
title: "`vexds report figure` and `vexds report owasp-failures`: the paper's RQ3 figures and tables"
type: concept
status: stable
sources: [../../src/vexds/evaluate/figures/README.md, ../../src/vexds/evaluate/figures/registry.py, ../../src/vexds/evaluate/figures/inputs.py, ../../src/vexds/evaluate/metrics/owasp_failures.py, ../../configs/paper-figures/inputs-2026-11-30.json, ../../tests/unit/test_figures.py, ../../handoff/2026-11-29-b1-figures-reports.md]
updated: 2026-12-02
updated_by: vex-ds-v4-20 (for Jawed)
---

The RQ3 figures (Figs. 10-14) and the RQ3 results table of the paper come from `vexds report figure <name>`, so
their numbers come from a `vexds` command (AGENTS.md) and no longer from the temporary scripts in
`/home/user/Documents/Vex-DS/paper-figs-tmp/` (not in git). The command only **reads** JSON that other reports
already wrote (`vexds report rq3`, `rq3 --replicate`, `nat-failures`, `owasp-failures`); it opens no dataset, DB,
Docker or model. `vexds report owasp-failures` is the OWASP counterpart of `nat-failures`: it counts why
OWASP's SBOM-VEX tool gets a sample wrong, from its run logs, and feeds Fig. 11's OWASP panel.

## `vexds report figure`

```
vexds report figure --list
vexds report figure <name> --inputs configs/paper-figures/inputs-2026-11-30.json --out <paper>/Figures/<file>.tex [--notes <file>.md]
```

The `.tex` starts with `%` lines naming the command and the source paths; `--notes` writes every number shown, its
source and the check lines (`matches ...: yes/NO`). Code: `src/vexds/evaluate/figures/` (README.md there says how to
add a figure).

### Inputs file

`configs/paper-figures/inputs-<date>.json`:
`{"format": "vexds-figure-inputs/1", "description", "paths": {key: path}, "about": {key: text}, "options": {...}}`.
Only `paths` and `options` are read; a relative path is relative to the inputs file, an absolute one is used as
written. The committed files hold **local absolute paths** to the runs of record under `/home/user/Documents/Vex-DS/`
(run outputs are git-ignored, so there is no in-repo path to give; `configs/README.md` says so); `about` says what
each path holds and which command wrote it (a unit test checks every key has one). A new data set gets a new dated
file. Current files:

| File | Use |
|---|---|
| `inputs-2026-11-30.json` | data of record: every figure, the full results table (appendix) |
| `inputs-2026-11-29-compact.json` | as 11-29 plus `options.table-rq3-results-layout = compact` (the table in the RQ3 text) |
| `inputs-2026-11-29.json` | as 11-30 without the owasp-failures keys (Fig. 11 then has the blueprint panel only) |

### What each figure reads

| Name | Paper file | Required keys | Optional keys |
|---|---|---|---|
| `fig10-labels` | `Figures/eval-rq3-labels.tex` | `nat-{released,fixes}`, `owasp-{released,fixes}` (rq3 JSON per part) | `nat-subset-*`, `check-rq3-verdicts` (checks) |
| `fig11-causes` | `Figures/eval-rq3-causes.tex` | `nat-{released,fixes}` (+ their `nat-failures/synthetic.json`) | `owasp-failures-{released,fixes}` (adds the OWASP panel) |
| `fig12-versions` | `Figures/eval-rq3-versions.tex` | `nat-fbd-*`, `owasp-*` | `fig12-blueprint-*` (blueprint block on OWASP's subset, Jawed 11-29 option B), `check-rq3-utility`, `owasp-compare` |
| `fig13-tradeoff` | `Figures/eval-rq3-tradeoff.tex` | `nat-subset-*`, `owasp-*` | `owasp-compare` |
| `fig14-robustness` | `Figures/eval-rq3-robustness.tex` | `nat-subset-*`, `owasp-*`, `replicate-*` (run-to-run flips, #163) | `owasp-compare`, `replicate-compare` |
| `table-rq3-results` | `tables/rq3-results.tex` (compact), `tables/rq3-results-full.tex` (full) | the run-1 rq3 JSON of both tools and versions, `replicate-run2-alone` | `owasp-compare` |

Source: the `REQUIRED` / `OPTIONAL` lists at the top of each module.

### Regenerating a paper figure

Copy the `% Command:` line of the paper's file and run it from the repo root, with `--out` pointing at the paper
clone. On 2026-12-01 every output on the data of record equals the Overleaf B1 file apart from its `%` lines (Figs.
10-14, both table layouts). A figure's numbers move only when the inputs file names new JSON: write it with the
`vexds report` command its `about` text names, then add a new dated inputs file.

### Golden tests

`tests/unit/test_figures.py` runs every ported figure on its hand-made fixture
(`tests/fixtures/figures/<name>/inputs.json`, data in the same folder or in `rq3-mini/`) and compares with
`expected.tex` (header lines dropped). The fixtures were first the temporary script's output; a deliberate change
(style pass, `\Description`) regenerates `expected.tex` and the commit says which lines changed.
`tests/unit/test_figure_<module>.py` adds per-figure checks (numbers in the notes, check lines, layouts).

## `vexds report owasp-failures`

Port of the first-pass `logread.py` of the 2026-11-26 OWASP run. Both versions in one call (a library's place in
the OSV lookup is read from either version's fallback runs):

```
O=/home/user/Documents/Vex-DS/owasp-run-2026-11-26
vexds report owasp-failures \
  --released-runs $O/shipped --released-db $O/tables/mirror-owasp-shipped \
  --fixes-runs $O/patched --fixes-db $O/tables/mirror-owasp-patched \
  --aliases $O/tables/logread/osv_aliases_used.json \
  --part synthetic-direct --part synthetic-transitive --part transitive10 \
  --out-released $O/tables/owasp-failures/shipped/synthetic.json \
  --out-fixes $O/tables/owasp-failures/patched/synthetic.json
```

(`$O/tables/owasp-failures/RUN.txt`.) It scores the rows that `vexds report rq3 --skip-form 'cnp_*' --skip-form
'vcnp_*'` scores, and writes per version: `groups` (pooled, per build, synthetic, per scope and build x scope, as
`nat-failures`) with each cause as k/n over the runs in which it can occur, plus the per-run and per-attempt rows.
A run's build is read from its seed.json as `nat-failures` reads it (`seed_build`: `app.consumer: provided` is
real-world, else `cve.location.transitive`), the part's folder name only as a fallback, so a `vexds dataset merge`
folder (e.g. `all`) keeps its real-world and transitive runs apart.
Causes are split into *reasoning* (name found and called affected, no agent names the target, named then dropped)
and *defects* in the tool's code (name defect, prompt cut, first-five rule, writer JSON cut, check took another
agent's JSON, joined id, fallback); the module docstring defines each. Fig. 11 reads `groups.pooled.causes` and
refuses a JSON with real-world runs. A real app marked `app.disclosure: pending` appears under its `app.alias` and
without its VEX detail text ([[2026-11-17-paper-report]] decision 7); the mark is read from the seed's spec in the
repo first (`--seeds`, default every `datasets/*/spec/seeds`, through `paper.undisclosed_alias` as `report paper`
and `report rejections`), since builds made before 2026-11-23 stored no `app.disclosure`. On the data of record every count equals logread's `runs.csv`,
`attempts.csv` and `SUMMARY.md`. Tests: `tests/unit/test_owasp_failures.py`, one hand-made run per cause.

## See also
- [[2026-11-17-paper-report]] - `vexds report paper`: the dataset tables and figures, the hidden-app rule
- [[nat-failure-modes-report]] - `vexds report nat-failures`: the blueprint's failure causes, Fig. 11's upper panel
