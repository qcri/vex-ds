---
title: "`vexds report paper` and a rewritten `vexds report realism`"
type: decision
status: stable
sources: [../../src/vexds/evaluate/metrics/paper.py, ../../src/vexds/evaluate/metrics/realism.py, ../../src/vexds/spec/v2.py]
updated: 2026-11-26
updated_by: claude (subagent, claude/paper-report, for Jawed)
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
3. **SYNTH rejection causes come from `rejected/attempt-*/verdict.json`**, which every rejected attempt keeps:
   the first deciding check that failed, in a fixed order (V_spec, fixed release, harmless input, `poc_client`,
   `library_reach`, `fs_region`). `metrics.json`'s feedback is the next attempt's input, so the last failure of a
   seed is not in it.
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
8. **A part of several kinds takes each seed's kind** (2026-11-25, Jawed, for `vexds dataset merge`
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

## See also
- [[2026-11-10-realapp-mutants]] - the real-app mutation rules behind the skipped and refused forms
