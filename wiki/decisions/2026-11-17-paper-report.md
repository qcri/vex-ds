---
title: "`vexds report paper` and a rewritten `vexds report realism`"
type: decision
status: stable
sources: [../../src/vexds/evaluate/metrics/paper.py, ../../src/vexds/evaluate/metrics/realism.py]
updated: 2026-11-17
updated_by: claude (session 9d2312fb, for Jawed)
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
   `--anonymize SEED=LABEL` hides live apps; `--flag SEED:FORM=NOTE` prints a wrong label in red (a NOTE ending
   in `?` marks a likely case not checked), so the marks go away when the data is fixed.
2. **The pitfalls found in the older report code are handled in it:**
   - the category is the seed's mutation profile (`profile_for`), not a guess from the CWE (`rq1.py`
     misfiles banks, flask-reuploaded and titiler);
   - a seed admitted by SYNTH and then rejected by its fixed-release run has no sample (pyyaml CVE-2017-18342);
   - obfuscated variants are kept / built / planned: an obfuscator with nothing to rewrite leaves no record;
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

## Checks

Totals equal `vexds report rq1`'s on the five datasets used (freeze-2026-11's four parts and transitive10/run1).
Unit tests: `tests/unit/test_paper_report.py`, `tests/unit/test_realism.py`.

## See also
- [[2026-11-10-realapp-mutants]] - the real-app mutation rules behind the skipped and refused forms
