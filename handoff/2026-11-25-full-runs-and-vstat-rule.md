---
topic: every candidate gets attack + harmless + fixed run; V_stat gates synthetic consumers only
status: in-progress
owner: claude vex-ds-v4-2c (session 2c8adc35)
created: 2026-11-25
branch: vex-ds-v4-2c/full-runs-vstat-rule
---

## Goal

Two code changes Jawed decided on 2026-11-25, then ONE rebuild that carries both
(plus the separate stores of `2026-11-25-separate-stores-rej-obf.md` if it is merged by then).

1. **Full runs for every candidate.** SYNTH, MUT and OBF candidates all get the attack run, the
   harmless (`--benign`) run and the fixed-version run (L@v_fix, second container).
   Today: SYNTH gets attack + harmless, plus a fixed run on the admitted parent; MUT gets attack +
   harmless (no fixed run); OBF gets the attack run only (paper Table 11, `tab:runs`).
   Jawed: "if we need to go cleaner, let's go fully".
2. **One rule for V_stat instead of a per-seed advisory switch.**
   - Synthesized consumers: V_stat always gates (`hard`). No exceptions.
   - Provided (real-world) programs: V_stat is run and recorded but never gates. The rule follows from
     `consumer: provided` (`src/vexds/spec/models.py:262-268`, `is_provided_app`), not from a field set
     by hand or by the harvester.

## Current state (verified 2026-11-25, session vex-ds-v4-3f)

- Advisory today: `verification.yaml` `v_stat.mode: hard | advisory` (`VStatSpec.mode`,
  `spec/models.py:430-455`); `verify/gate.py` `v_stat_required = (mode == "hard")`. The harvester proposes
  `advisory` for every `deserialization_rce` CWE (`harvest/facts.py:126-129`); monai-T and snorkel-T were set
  by hand; `vexds seed transitive` copies the mode. Advisory synthetic seeds: owlmixin D/T,
  transmute-core D/T, pyyaml-2017-18342 (D), monai-T, snorkel-T. Every real-world seed is advisory.
- What hard mode would drop on `rebuild-2026-11-22/all/` (425 admitted; ad hoc script, NOT a vexds
  command): 47 samples. Real-world 35/47, 8 of 9 apps emptied (only plagiarism-detection stays):
  every real-world affected parent has `codeql_ok: false` and Pysa false or no verdict. Synthetic: only
  snorkel-T, 12/12 (file-mediated deserialization, `LabelModel.load` reads a file the consumer wrote).
  owlmixin, transmute-core and monai-T: both engines find the path, so hard mode changes nothing there.
- Where the runs are decided: `src/vexds/build/run.py` (`verify_twin` :818, `_emit_obfs` :893, the fixed
  run on the SYNTH parent :1515-1555, mutant verification further down); probe roles in
  `src/vexds/verify/probes/registry.py` (`BENIGN_ROLES` :123, `JUSTIFICATION_BENIGN_ROLES` :142,
  `FIXED_ROLES` :165, today `fixed_no_effect` decides affected only); run groups in
  `src/vexds/resources/probes.yaml` (`benign_run`, `fixed_run`, lines ~383-385).

- **Step 0 done (11-25, GitHub check):** `origin/main` = f0d870c6, nothing new; branch stays on it.
  Open PRs that matter: **#162** (3f, `report seed-set`) prints a "V_stat mode" column from
  `seed.verification.v_stat.mode` (hard / advis.) and its test sets `mode="advisory"`: if the field goes or
  becomes derived, #162 must follow (or the column becomes "gates: synthetic yes / provided no").
  **#164** (Cathrine, changes requested) edits `run.py` `blame()` only (~:257): no overlap expected.
  **#165** (`dataset merge`) is needed for the rebuild step 7. **Separate stores** (81, `.wt-81-stores`):
  claim commit only, no code yet; it will touch the OBF/rejected write path next to `_emit_obfs`, so
  agree the order with 81. #151/#153/#158/#167 touch `cli/commands.py` only (rebase noise).

- **Decided (Jawed, 11-25):** `v_stat.mode` stays as a field, validated: synthesized program must be `hard`;
  on a provided program it is recorded, never gates. CNP fixed run: explained again, answer pending (A skip +
  record "n/a: L absent" / B rerun in the CNP image).
- **Merge order agreed with vex-ds-v4-25/81 (11-25):** separate-stores merges FIRST, this branch rebases on it.
  Their shape: `_emit_obfs`, `verify_twin` keep signatures; `_archive_program` / `Recorder.record_program`
  get `store=` (D | D_obf | D_rej | refused); new `_refuse_variant(...)` for refused rewrites; rejected
  mutants/variants land in D_rej by `admitted` False (sample.json kept). So a fixed run that shows the
  effect only has to leave `admitted` False; call `_refuse_variant` only for a non-runnable result.
  They message before changing this shape. Rebuild writes the new `<seed>/<store>/` layout.

- **Scope narrowed (Jawed, 11-25, after the reasoning in the decision page):** fixed run only where the
  attack shows the effect = affected parents (as today) + OBF variants of an affected parent; mutants and
  their variants record `fixed_run: n/a`. Harmless run for EVERY OBF variant. So steps 4-5 below are done
  in that narrower form and the CNP question is moot. CNP answer: no fixed run (Jawed).
- **Code done (11-25, vex-ds-v4-65), branch commits f7cf2903, 1473baf3, 5aeffb02:** decision page + log/index;
  `SeedBundle._cross_file` checks `v_stat.mode == vstat_mode_for(consumer)`; harvester always `hard`;
  7 synthetic seeds -> hard; `_emit_obfs` and `vexds run`'s `_emit_obfuscations`: `baseline=True`,
  `parent_output=parent_benign`, fixed run for an admitted affected twin, metrics `fixed_run` / `baseline`;
  CNP twin's inherited `component_absent` removed (measured by its own harmless run). Unit: 2570 passed.
  `make test-slow` 11-25 20:11 on fresh images at 90bc4f70: 2637 passed, 5 skipped (run outside the lock beside
  the NAT run, Jawed OK; NAT uses no -v0-2-0 image). NOT yet: PR (text in scratchpad e0b0a7e3), rebase on
  separate-stores.

- **11-25 evening (vex-ds-v4-65):** rebased onto vex-ds-v4-81/separate-stores (22d4e266); OBF salted with the
  reused build's parent id (f72f0daf; 266/266 old twins reproduce byte for byte); `vexds carry-verdicts` on
  branch vex-ds-v4-65/dataset-carry (554dbe4d, worktree ../.wt-65-carry): id-map.json + NAT verdicts carried by
  program hash. Rebuild script: /home/user/Documents/Vex-DS/rebuild-2026-11-25/run-rebuild.sh (test-slow first,
  then 3 parallel streams, reuse from rebuild-2026-11-22). First try stopped at test-slow: 81's layout broke
  tests/integration/test_program_db.py (expected <seed>/<lineage>); fixed here, 81 told.
- **After the rebuild (81, 11-25):** rejected SYNTH attempts are not in a --reuse-app build; per part run
  `vexds migrate-stores --dataset <part> --out <copy> --attempts-from <source>` (needs 81's 31ca8b29):
  F=local-paper-freeze-dataset/v4-freeze/freeze-2026-11; synthetic-direct $F/synthetic-direct;
  synthetic-transitive $F/synthetic-transitive; realworld-direct $F/realworld-direct; realworld-transitive
  $F/realworld-transitive --skip-seed 'ats-resume-analyzer-*'; realworld-p150 $F/realworld-transitive (no
  --add-unbuilt); transitive10 freeze-test/transitive10/run1. `--add-unbuilt` (numexpr 15, pyyaml-2017 1,
  featurebyte 1 attempts) changes r_rej: Jawed to decide. Carry NAT only after the no-search run ends.
- **Status 12-02 (vex-ds-v4-65): steps 1-8 done; PR pending.** Rebuilt 11-25 at ac1562cf (realworld-direct again
  at 7f59a1d8 with the clean glue), typed into stores, NAT verdicts carried, merged: dataset of record
  `rebuild-2026-11-25/all-35c01bab`, tables `tables/paper-35c01bab` (D_rej re-typed with main 35c01bab, 12-01).
  Only snorkel-T changed (dropped, v_stat); the OBF harmless and fixed runs rejected no variant. Branch rebased on
  #169 (c990e361), then main 35c01bab merged in (b31e34f9); unit 2936 passed, test-slow 3003 passed on fresh
  images. PR to main asked by Jawed (12-02), text shown first. `vexds carry-verdicts` (vex-ds-v4-65/dataset-carry,
  2c merged in) is the follow-up PR; archive this handoff when both are merged.

## Next steps

0. **Check GitHub first** (Jawed, 11-25): `git fetch`, then look at what landed on `origin/main` since
   f0d870c6 and at the open PRs (`gh pr list --repo qcri/vex-ds`, e.g. #151, #153, #158, #165, #166) and
   open issues. New code may already touch run.py, the store, `report`, `dataset merge` or the seeds.
   Base your branch on the current `origin/main`, say which PRs you depend on or must wait for, and
   tell Jawed before coding if something changes the plan.
1. Claim this file (owner + `status: in-progress`, commit alone). Branch `vex-ds-v4-<you>/full-runs-vstat-rule`.
2. Write a decision page `wiki/decisions/2026-11-25-full-runs-and-vstat-rule.md` (rule, why, what
   changes), log it in `wiki/log.md`.
3. **V_stat rule.** Admission gates V_stat iff the program is synthesized. Keep V_stat running and
   recorded for provided programs (evidence, `oracle_agreement` without V_stat as today). Remove the
   per-seed `advisory` choice: harvester no longer proposes it, `seed transitive` no longer copies it,
   seed files of owlmixin D/T, transmute-core D/T, pyyaml-2017, monai-T, snorkel-T lose it. Decide with
   Jawed whether `v_stat.mode` stays as a field (validated: synthetic must be hard) or goes.
4. **Harmless run for OBF.** Roles mirror the parent's label and justification (same `benign_probes_for`
   call as the parent: affected variant -> affected roles; a VCCA/VCNIEP/CNP/VCNP variant -> that
   justification's roles).
5. **Fixed run for MUT and OBF.** Affected variant: `fixed_no_effect` decides affected, as for the parent.
   not_affected mutant/variant: the effect must not appear with L@v_fix either (decides not_affected).
   A fixed run that shows the effect rejects (mutant -> under_investigation like other V_dyn rejections;
   variant -> rejected). **Ask Jawed about CNP** (see Gotchas) before coding it.
6. Tests (unit + new cases for each kind), `pytest tests/unit -m "not slow" -o addopts=""`, then
   `make test-slow` with fresh images. PR text shown to Jawed before any push.
7. **Rebuild** (after the PR merges, and after the separate-stores PR if it is ready): same seeds and
   flags as `rebuild-2026-11-22` (`--reuse-app`, no LLM). **No Claude API key any more (Jawed, 11-25):**
   SYNTH cannot generate new consumers, so **snorkel-T is built with `--reuse-app` like the others and,
   under hard mode, is expected to be dropped** (both engines report no path on its affected parent).
   Record it as dropped with the reason; do not try another model or key. Then `vexds dataset merge` ->
   new `all/`, `vexds report paper` for every table.
8. Report back to Jawed: per kind, what the new runs rejected (counts from a vexds command), snorkel-T's
   outcome, any OBF variant that changed. Update `.claude/WORKBOARD.md` items 35-36.

## Gotchas / do not repeat

- **CNP and the fixed run.** A CNP image has L removed; a "fixed-version" image would install L@v_fix,
  which contradicts CNP. Options: run it in the CNP image (no L, so trivially no effect) or skip it with a
  recorded reason. Ask Jawed; do not choose silently.
- Every Docker use goes through the shared lock: `flock /run/user/1000/vexds-docker.lock bash -c
  '/home/user/Documents/Vex-DS/freeze-test/docker-fresh.sh && <run>'`. Keep `vexds-harness:pysa-check-py3.11`.
  The NAT no-search run (`rebuild-2026-11-22/RUN-nat-nosearch.txt`, started 11-25 12:01, ~11 h) may hold it.
- `--reuse-app` with a rejected reused PoC does no SYNTH (#156). With no LLM key that is what we want: a seed whose
  reused consumer fails the new rules is dropped, not regenerated (snorkel-T).
- **NAT scores.** RQ3 tables score NAT on the current samples. If OBF is deterministic and a variant's code
  is unchanged, its NAT score stays valid; changed or new samples need a NAT run (11 h for all 431). Check
  determinism first and tell Jawed what must be rerun.
- Never touch `configs/nat/.env`. Do not commit datasets or results.
- Numbers for the paper only from `vexds report` (or another vexds command).

## Relevant wiki pages and files

- `wiki/decisions/2026-11-10-witness-check.md` (V_stat is evidence, never the witness)
- `wiki/decisions/2026-11-11-seed-transitive-command.md` (mode copied to transitive seeds)
- Paper (Overleaf clone, local): impl.tex `tab:runs`, the advisory paragraph in "Verifier caveats",
  `algorithm-verify.tex` (`e_stat.ok ∨ s is advisory`), `tables/seed-set.tex` (V_stat column). The paper
  side is done by the paper session (vex-ds-v4-3f) after the rebuild.
- Code answers behind this: scratchpad of session 0dae8204,
  `/tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/0dae8204-c439-44b6-85b8-fa53921880f2/scratchpad/comments-part2-code.md`
  (Q60/Q63 advisory, Q62/Q65 runs).
