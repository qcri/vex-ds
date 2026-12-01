---
title: "`vexds report rejections`: why SYNTH attempts and mutation forms fail"
type: decision
status: draft
sources: [../../src/vexds/evaluate/metrics/rejections.py, ../../src/vexds/resources/probes.yaml, ../../tests/unit/test_rejections.py]
updated: 2026-12-01
updated_by: claude (subagent, vex-ds-v4-81/separate-stores)
---

Issue #90 asks, for each rejected SYNTH attempt, which verifier said no and why, and for the causes to be
tallied from the run records. `vexds report rejections` does that, and also says why mutation forms were refused
or skipped. Like `vexds report paper` ([[2026-11-17-paper-report]]) it reads only what a build stored
(`metrics.json`, `seed.json`, `rejected/attempt-*/verdict.json`): no LLM, Docker or analyzer. Same options:
`--part KIND=DIR`, `--separate KIND=DIR`, `--anonymize SEED=LABEL`, `--synth-from DIR`, `--seeds DIR`, `--out DIR`.

## Decisions

1. **One row per rejected attempt** (`synth-attempts.csv`), from `rejected/attempt-N/verdict.json`: every
   failed check that gates SYNTH (not only the first), the pattern, the
   evidence behind it (app HTTP statuses from the stored stderr tail, the harmless run's statuses, the PoC's
   own file events from `poc_client`, the vulnerable function and whether it was reached, files in the watch
   dir, the fixed release) and the first 200 characters of the feedback the next attempt got. Blame comes from
   `metrics.json`; an attempt SYNTH admitted and the fixed-release run then rejected gets `fixed_run`.
   The checks that gate SYNTH (which admits the affected program): V_spec; V_stat only when the seed's
   `verification.v_stat.mode` is `hard` (`verify/gate.py`; the verdict does not store `v_stat_required`, so the
   mode is read from the stored `seed.json`, and a seed without one, which SYNTH never admitted, lists
   `v_stat?`); probes whose role is `decides_both` or `decides_affected` (a pre-#77 role, `required` or
   `attribution`, is read as its new name through `verify/probes/base.LEGACY_ROLES`). A `?` marks a probe that
   was not measured. The CSV's `detail` column is filled only for `v_spec` (V_spec's own explanation) and
   `other` rows; the other patterns have their evidence columns. A record written without a verify run
   (`{"verdict": null, "error": ...}`, e.g. a PoC that does not handle `--benign`) is `other`, its error in
   the detail column. A comment-strip refusal (`synth.rejected_by: comment_strip`) archives the admitted
   verdict, so its detail is `metrics.json`'s `synth.error`. A verdict with no stored probe list (older
   builds) has no probe evidence: the fixed release's effect is read from `fixed_no_effect` itself (it
   triggers when the effect was not seen, `verify/probes/rerun.py`).
2. **Patterns by fixed precedence, first that holds** (`synth-patterns.tex`, `tab:synth-patterns`):
   V_spec refused the app; `fixed_no_effect` failed (effect also on the fixed release); `benign_handled` failed
   (the app crashes on the harmless input); `poc_client` failed with recorded violations (the PoC carried out
   the attack itself), or without violations and with `library_reach` failed too (the PoC never delivered its
   input to the app), or otherwise (PoC client failed, other); `library_reach` failed (vulnerable function not
   reached); `fs_region` failed (payload had no effect); else other. Only a probe whose role decides the
   affected verdict selects a pattern, and a probe that was not measured never does, as in
   `paper.rejection_cause`. The order differs from paper's causes only in splitting
   `poc_client` in three.
   *Never delivered* (2026-11-26, Jawed, from Cathrine on #151): her featurebyte direct build had 3 attempts
   whose `poc_client` failed with `n_violations: 0` (only `allowed_native: pyarrow`, no app exec) and
   `library_reach` failed: the PoC built its payload with the library and the request never reached
   `open_stream`. They were "PoC client failed (other)". The retry feedback those attempts got ("Your script
   must only deliver input to the app...") is wrong for this case; Cathrine fixes it in a separate PR.
3. **Mutation forms** (`mut-forms.tex`): admitted / rejected / refused / skipped per form, synthetic vs
   real-world, over the seeds with an admitted affected sample (`paper.form_outcome`). Refusal and seed-skip
   reasons (`mut-refusals.tex`, `mut-skips.tex`, raw text in the CSVs) are grouped by ordered regular
   expressions on the stored text; a reason none matches is `other`, so a new reason shows up instead of
   being misfiled. The skip table includes IMAE, which every seed skips with one of two recorded reasons.
4. **All outputs or none**: files are written to a temp dir beside `--out` and moved in at the end. A target
   that exists and is not a file (e.g. a directory named `synth-patterns.tex`) stops the run before any file
   is replaced. Each old file is moved to a backup in the temp dir before its new one is moved in; if a move
   fails, the files already moved in are removed, the backups put back, and the error re-raised.
   Old outputs are backed up and restored with `os.path.lexists`, so a symlink that dangles once moved
   into the backup dir is still put back.
5. **Live apps hidden as in `report paper`** (2026-11-26, Jawed, #151 review): a seed marked
   `app.disclosure: pending` is shown by its `app.alias` with no flag, through `paper.undisclosed_alias`
   (the repo's spec, `--seeds`, by default every `datasets/*/spec/seeds`; else the stored `seed.json`);
   `--anonymize` wins over the alias. Decision 7 of [[2026-11-17-paper-report]]. Before this, the report named
   every real app unless `--anonymize` was given: on the freeze run tab:synth-patterns showed
   ats-resume-analyzer, plagiarism-detection and legalassistant; it now shows App B, A and C, and no live name
   is in any output file. Hidden seeds appear in the .tex files only by their alias or label; the CSV and JSON
   copy raw reason and feedback texts and stay local.
6. **`--synth-from DIR`** (2026-11-26, Jawed), as in `report paper`: a seed with a dir in DIR takes its SYNTH
   attempts (`metrics.json`'s attempts, `rejected/attempt-*`) from that dir, the earlier build a
   `vexds build --reuse-app` rebuild took its app and PoC from. The forms and the outcome stay the part's own.
   The caption adds one sentence when a seed took its attempts this way; `rejections.json` lists the dirs.

## On the freeze run (freeze-2026-11, four parts, plus transitive10/run1 as separate)

**Store layout** (#169, 2026-12-01): the report also reads `D_rej/synth.attempt-*/` of a dataset in the store
layout ([[2026-11-25-separate-stores]]), and a seed folder holding only `D_rej/` (an attempt-only seed of
`migrate-stores --add-unbuilt`). Attempts copied by `migrate-stores --attempts-from` (each has `origin.json`)
are read with the `metrics.json` of the build they came from, as `--synth-from` does. In the store layout the
`CHECK` compares with the attempts that made a program (an infra error or a failed model call is not in D_rej).

Rerun 2026-11-26 after decisions 5 and 6 and the never-delivered pattern: the same counts below, no attempt
moves to the new pattern (dtale's two reach the library), and only the live app names changed.

47 rejected attempts; `metrics.json` blames 42 on the PoC, 4 on the app, and 1 is `fixed_run`. An earlier tally
of 46 summed `metrics.json`'s non-admitted attempts only: pyyaml CVE-2017-18342's one attempt is admitted there
(`synth.rejected_by: fixed_run`), yet it has a `rejected/attempt-0` record. With that counted, every seed's
records match `metrics.json` (no `CHECK` line).

15 rejected attempts have `v_stat_ok: false`, all real-world transitive. Every real-world seed with a stored
`seed.json` (6 of 6) is `advisory`, so 6 of them (dtale, openml.org, one undisclosed app; 2 each) do not list `v_stat`;
ats-resume-analyzer (8) and featurebyte (1) have no `seed.json` and list `v_stat?`. No pattern depends on V_stat.

| Pattern | Attempts | Where |
|---|---|---|
| payload had no effect | 24 | all 15 numexpr; copier, pyyaml CVE-2020-14343 and templated_dictionary (direct and transitive, 1 each); flask-reuploaded (2, transitive10); one pdfminer app (1) |
| PoC carried out the attack itself | 12 | the three pdfminer apps (the PoC opened `*.pickle.gz` files itself) |
| vulnerable function not reached | 4 | openml.org (2), two pdfminer apps (1 each) |
| app crashes on the harmless input | 3 | banks (2), dulwich (1) |
| PoC client failed (other) | 2 | dtale |
| effect also on the fixed release | 1 | pyyaml CVE-2017-18342 |
| V_spec refused the app | 1 | featurebyte |

Mutation forms, 28 synthetic and 6 real-world seeds: CNP 26/0/2/0 and 1/1/4/0, VCNP 26/0/0/2 and 3/0/0/3,
VCNIEP 28/0/0/0 and 3/0/0/3, VCCA 23/2/3/0 and 0/1/2/3 (admitted/rejected/refused/skipped). Every refusal and
skip reason matched a rule (no `other`).

The verdict keeps only the tail of the app's stderr, so the HTTP status column usually shows the last request
only.

## See also
- [[2026-11-17-paper-report]] - the paper tables; `synth-failures.tex` there counts the first failed check
- [[2026-11-10-realapp-mutants]] - the real-app rules behind the refused and skipped forms
