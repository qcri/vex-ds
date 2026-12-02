---
title: "`vexds report paper` and a rewritten `vexds report realism`"
type: decision
status: stable
sources: [../../src/vexds/evaluate/metrics/paper.py, ../../src/vexds/store/rejection.py, ../../src/vexds/evaluate/metrics/realism.py, ../../src/vexds/spec/v2.py, ../../src/vexds/evaluate/metrics/rq3_tables.py, ../../src/vexds/evaluate/metrics/seed_set.py]
updated: 2026-12-02
updated_by: claude (subagent, vex-ds-v4-3f/blame-library-reach, #172 for Jawed; vex-ds-v4-20, seed-set in the two-table layout, for Jawed)
---

The paper's dataset tables and figures come from one command, `vexds report paper`: a per-CVE table for the
synthetic apps (a direct and a transitive row per CVE) and one for the real-world apps, three Sankeys
(synthetic direct, synthetic transitive, real-world), the app complexity table, and why SYNTH attempts were
rejected. It only reads what a build stored, and writes every number to `numbers.json`. `vexds report realism`
was rewritten from scratch and computes the complexity table for both commands. Jawed asked for both on
2026-11-17; there is no yield (Y_synth/Y_mut/Y_obf) table, at his request.

## Decisions

1. **One report command for the paper's dataset results.** Inputs are named by kind
   (`--part synthetic-direct=DIR`, ...); a kind may take several runs, and `--separate KIND=DIR` marks a run apart
   from the main one with a dagger (used for the transitive builds of the direct-only seeds, branch code).
   `--anonymize SEED=LABEL` hides an app (live apps are hidden by their seed, decision 7); `--flag SEED:FORM=NOTE` prints a wrong label in red (a NOTE ending
   in `?` marks a likely case not checked), so the marks go away when the data is fixed.
2. **The pitfalls found in the older report code are handled in it:**
   - the category is the seed's mutation profile (`profile_for`), not a guess from the CWE (`rq1.py`
     misfiles banks, flask-reuploaded and titiler);
   - a seed admitted by SYNTH and then rejected by its fixed-release run has no sample (pyyaml CVE-2017-18342);
   - obfuscated variants are kept / built / planned: an obfuscator with nothing to rewrite leaves no record;
     a twin refused since #142 (`counts.held_out_refused`) adds a "refused" column, only to a table that has one;
   - a V_stat cell is n/a only when the engine gave no verdict: `codeql_ok` / `pysa_ok` say whether the engine
     agreed with the label, so a finished run with no path is ✗ (#139 review);
   - a CVE whose builds disagree on the profile (an old stored `seed.json` with no `mutation_profile`, banks)
     is shown under the profile a seed sets, counted once, with a CHECK line;
   - `under_investigation` samples are counted apart, never as a label;
   - forms skipped by the seed are shown apart from forms the mutation refused;
   - a seed whose SYNTH failed (no `seed.json`) is read from its spec; a build that stopped after SYNTH (no
     `metrics.json`) is shown as crashed, not as zero.
3. **SYNTH rejection causes are the rejected attempts' `rej_cause`** ([[2026-11-25-separate-stores]]): from the
   part's DB, else the attempt's `rejection.json`, else its `verdict.json`, which every rejected attempt keeps
   (`D_rej/synth.attempt-*`). The cause is the first deciding check of V that failed, in `rejection.SYNTH_CHECKS`'
   order (V_spec, fixed release, `poc_client`, harmless input, `fs_region`, `library_reach`, then V_stat when
   V_dyn passed), else a cause outside V. `metrics.json`'s feedback is the next attempt's input, so the last
   failure of a seed is not in it. The order and the "Blamed on" column (`rejection.BLAMED_BY_CAUSE`) are SYNTH's
   own (`build.run.blame`, #172): a failed `library_reach` counts only once the effect appeared, and then blames
   the consumer ("effect appears without the code of $L$", as Fig. 9 and Table blame row 7); with no effect the
   attempt is "no effect observed", the PoC's. Until 2026-12-02 the order put the harmless input before
   `poc_client` and `library_reach` before `fs_region`, blamed on the PoC ("PoC does not reach the library"):
   every attempt counted there had no effect at all. A dataset typed before keeps its stored `rej_cause`
   (`migrate-stores` refuses a typed dataset and keeps a cause it finds); the 2026-12-02 log entry says how its
   copies were typed again.
4. **`realism.py` was rewritten, not patched.** The old module found the call into the library only through
   `import lib` or `from lib import f`, so it gave no call depth on 6 of 15 synthetic direct apps and 4 of 6 real
   apps (`from owlmixin import util; util.load_yaml()`, `docs = UploadSet(); docs.save()`). Its real-world cohort
   was the old RQ4 apps, no longer on disk. The new one:
   - measures the app's own code: no scaffolding, test files or the wrapper sources staged under `_vexds_*/`;
   - matches the seed's own call (`fq_call`, or `reach_via` for a transitive seed) by its last name and the
     library it comes from, following imports, submodule imports, objects built from the library, `with`/`for`
     bindings and `self.<attr>`;
   - starts at the entry points (route handlers, `do_GET`-style methods, else app.py) and adds one hop for the
     wrapper of a transitive seed; it says why when it finds no path.

   On the freeze run every app gets a depth: 1 for synthetic direct, 2 for synthetic transitive, 2-5 for the real
   apps. titiler (4) and LegalAssistant (3) were checked by hand against their source.

5. **All or nothing.** The files are written to a temp dir next to `--out` and moved in at the end, so a run
   that fails (e.g. `PreReworkProgramError` on an old dataset) leaves no `.tex` without its `numbers.json`.
6. **`--synth-from DATASET`: SYNTH facts from the build the apps were reused from** (2026-11-22, Jawed).
   A `vexds build --reuse-app` rebuild re-stages each seed's admitted app and PoC and re-verifies them, so its
   labels are the new truth, but its SYNTH facts are those of a reuse: App 1, PoC 1, cost 0, no rejected
   attempt, and a time without SYNTH. For every seed with a dir in a `--synth-from` dataset, App, PoC, Time (that
   build's wall time for the whole seed), Cost and the rejected attempts (`synth-failures.tex`) come from that
   dir; the outcome cells, OBF, V_stat, N, the Sankeys and the flags stay the `--part`'s. A seed in two
   `--synth-from` datasets is an error; a seed in none keeps its own facts. A seed whose earlier build crashed
   after SYNTH (no `metrics.json`: transitive10's linuxfabrik and redshift) shows -- in the SYNTH columns and the
   rebuild's labels, and still counts as a crashed build in `synth-failures.tex`. `numbers.json` gives each row's
   `synth_from` (the dataset, or `part`) and the list of datasets; the captions say where the columns come from.
   `reused_from` names the dataset dir the rebuild copied (`transitive10` for `v4-transitive10/run1`), so it is
   not checked against the `--synth-from` path.
7. **Live apps are hidden by their seed, with no flag** (2026-11-23, #139 review: Mohannad, Cathrine). A provided
   app that is live and not yet disclosed carries `app.disclosure: pending` and `app.alias: "App B"` in its
   `synth.yaml` (legacy `AppSpec` too, so new builds store both in `seed.json`). The real-world table shows the
   alias in place of the app's name; an `--anonymize` label wins over it. Validated in `spec/v2.py` and
   `spec/models.py` (`disclosure_problem`): `pending` is the only value, `pending` needs a non-empty alias, an
   alias needs `pending`, and a synthesized app takes neither. The marker is read from the seed's spec in the
   repo (`--seeds`, by default every `datasets/*/spec/seeds`) when there is one, since an app can be disclosed
   after its build; else from the `seed.json` the build stored (builds before 2026-11-23 stored none).
   `numbers.json` gives each row's `alias` (or null). To name a disclosed app, drop both fields from its seed.
   Marked on 2026-11-23, Cathrine's names and list (#150, [comment](https://github.com/qcri/vex-ds/issues/150#issuecomment-7099962337)):
   plagiarism-detection = App A, ATS-Resume-Analyzer = App B, LegalAssistant = App C, Studlyf_v2 = App D.
   On the 2026-11-22 rebuild, the report with no `--anonymize` writes the same `.tex` files, byte for byte, as
   `paper-tables-2026-11-22/run-report.sh` with its three `--anonymize` flags.
8. **The generated wording follows the paper's terminology** (2026-11-24, Jawed): [[2026-11-24-paper-terminology]].
   Captions and headers say consumer (synthesized / real-world) for app, intermediate package $M$ for wrapper
   package, "five candidates" for "five canonical samples", and "$V$ rejected it; the rejected candidate stays
   under_investigation" for "an oracle disagreed" (the key covers every rejected cell, so it names V, not one
   role); likewise the Sankey caption says the others are "rejected by $V$" for "lost to an oracle
   disagreement". The Sankey band "disagreement ($n$)" reads "rejected ($n$)", and band width is proportional to candidate
   count; the SYNTH failures table blames the consumer; the `--synth-from` help names the Consumer column. Data
   names stay: the flow key `disagreement` in `numbers.json`, the colour `cdisagreement`, `--reuse-app`, the App
   A-D aliases. Only wording changed, and `numbers.json` is byte-identical: 16 lines in 7 `.tex` files on the
   2026-11-22 rebuild (run-report.sh's flags, before the #161 review), 8 lines in 4 files on the committed
   `datasets/paper10*` after it.
9. **Two more paper tables are `vexds report` subcommands** (2026-11-24), ported from the scratch scripts
   `rq3_tables.py` and `seed_table.py` (scratchpad `paper-tables-2026-11-22/`), so every number in the paper comes
   from a `vexds` command. They are separate modules, not part of `report paper`, which reads datasets only.
   - `vexds report rq3-tables --out DIR NAME=PATH ...` writes `rq3-verdicts.tex`, `rq3-utility.tex`,
     `rq3-robustness.tex` and `rq3-flips.tex` from the `vexds report rq3` JSON of each build (NAME is the row
     label). It takes the JSON, not datasets: a build can be several datasets merged into one JSON, and the JSON
     already holds every count, so no DB or generator spec is needed to redraw. Every printed count is copied;
     only bar widths and a label's stable pairs (`n_pairs - n_flips`) are computed. The two figures show the
     synthetic builds only: a NAME starting with `Real` is in the tables, not the figures; a bar reads `dir.` when
     NAME contains `direct`. IMAE is never drawn. It reads `fnr_lenient` (#157) and `paired_flips.per_label` (the
     per-label PR on top of #168); a JSON without them stops with the missing keys named. A scope `report rq3` left
     unscored (`{"n": 0, "note": ...}`) prints `--` and draws no bar; an undefined McNemar p (no A<->N flip)
     prints `--`.
   - `vexds report seed-set --out DIR --part BUILD=DATASET ...` (BUILD `direct` or `transitive`, repeatable)
     writes the paper's two seed tables (2026-12-01, Jawed: Table 3 by class, the per-CVE list to the appendix;
     the V_stat mode columns dropped): `seed-set.tex` (tab:seedset), per class and kind of vulnerability the kind
     with its CWEs, the number of CVEs and the libraries, with a caption whose counts (CVEs, packages, seeds, the
     CVEs without a direct or transitive seed) are computed; and `seed-list.tex` (tab:seed-list, float `[H]`), per
     class one row per CVE: library and version, CVE, CWEs ascending, api_c (`sink.fq_call`). The kind is named
     from the class and a CWE (`KIND_NAMES` in seed_set.py); generic CWEs (CWE-20) and CWEs that map to the other
     class decide none, as in `profile_of`. A CWE with no kind name stops the report. It reads each seed the way
     `report paper` does (stored `seed.json`, else the spec from `--seeds`) and the class from `profile_for`, made
     one per CVE by `one_profile_per_cve`. Builds of a CVE that disagree on library, version, CWEs or api_c stop
     it. Seed ids are not printed; the caption names a library as its seed's purl writes it (`PyYAML` for
     CVE-2017-18342, whose spec says `pkg:pypi/PyYAML`).

   Both header comments say "Generated by `vexds report ...`" and name the inputs (JSON basenames; dataset dirs
   as `parent/name`). Captions use the paper's terminology pass of 2026-11-24 (label, parent, api_c, role):
   "per label", "admitted parent", `$\capi$`, "the vulnerable API", "reachability role".
10. **A part of several kinds takes each seed's kind** (2026-11-25, Jawed, for `vexds dataset merge`
   output; [[2026-11-25-dataset-merge]]). When the seeds of one `--part` folder are of several kinds, each seed
   takes its own kind: realworld when its app is provided (`is_provided_app`: `app.consumer: provided`),
   else synthetic; transitive when `cve.location.transitive`, else direct. The given KIND is then a
   placeholder, the run prints a line saying so, and the row gets `kind_from_seed: true` in `numbers.json`.
   The complexity rows follow the seed's kind, within that part only: the same seed in a one-kind part
   keeps that part's KIND in its complexity row (parts are measured one by one). A part whose seeds share one kind keeps the KIND it is given,
   so the earlier commands are unchanged: b8's 2026-11-22 `run-report.sh` command and the 7 original parts
   of the 2026-11-22 rebuild give byte-identical files with origin/main's code (f0d870c6) and with this one.
   `--separate` still marks a whole part: inside one merged folder it cannot dagger only transitive10's
   seeds, since the folder does not record which source a seed came from. Use the original parts for the
   daggers.

## Checks

Totals equal `vexds report rq1`'s on the five datasets used (freeze-2026-11's four parts and transitive10/run1).
Unit tests: `tests/unit/test_paper_report.py`, `tests/unit/test_realism.py`.
On the 2026-11-19 rebuild with `--synth-from` the freeze's synthetic-direct, synthetic-transitive and
transitive10/run1: every row of `per-cve-synthetic.tex` has the freeze table's App, PoC, Time and Cost and the
rebuild table's other columns, and `synth-failures.tex` has the freeze table's counts.
`report rq3-tables` and `report seed-set` (decision 9), on the inputs of the paper's tables of 2026-11-24 (the
`rebuild-2026-11-22/tables/nat/*.rq3.json` and the rebuild's seeds): the output differs from the scratch scripts'
only in the header comment and, in `seed-set.tex`, the caption and column-header wording. Unit tests:
`tests/unit/test_rq3_tables.py`, `tests/unit/test_seed_set.py`.
`report seed-set` in the two-table layout (2026-12-01), on the seeds of the 2026-11-25 rebuild
(direct=stores/synthetic-direct, direct=unchanged/synthetic-direct of 2026-11-19, transitive=stores/synthetic-transitive,
transitive=stores/transitive10): `seed-set.tex` and `seed-list.tex` equal the paper's hand-edited files except the
header comment and the `\jawed{}` marks.

## See also
- [[2026-11-10-realapp-mutants]] - the real-app mutation rules behind the skipped and refused forms
