---
topic: separate stores for D, D_OBF and D_rej (rejected attempts and refused variants included)
status: done
owner: vex-ds-v4-81
created: 2026-11-25
branch: vex-ds-v4-81/separate-stores
---

## Goal

Jawed (2026-11-25): keep the rejected candidates and the obfuscated variants in their own stores,
separate from the benchmark, so the paper's three sets exist as such in the output:

- **D**: admitted parents P_s and admitted mutants P_m (the benchmark).
- **D_OBF**: admitted obfuscated variants P_o.
- **D_rej**: every rejected candidate of every stage, with its verdict: rejected SYNTH attempts
  (consumer or PoC), mutants rejected by V (today kept as under_investigation), rejected variants.
- Refused faulty rewrites (OBF reversal check fails, or the variant's program does not start) are
  recorded too, but marked as refused, outside D_rej (paper §3.3.3).

Each store must be readable by `vexds report` so the paper's counts (attempts, rejection rate
r_rej = |D_rej| / (|D| + |D_OBF| + |D_rej|)) come from a vexds command.

## Current state (verified 2026-11-25, session vex-ds-v4-3f)

- Run DB `vexds.db` (`src/vexds/store/db.py`, tables :39-193): `programs` holds synth, mutate and
  obfuscate programs only; under_investigation mutants are rows there. Everything is in one DB.
- Rejected SYNTH attempts are NOT in the DB: per seed, `<out>/<seed>/rejected/attempt-<n>/`
  (`code/`, `poc.py`, `verdict.json`; `store/progstore.py:528-552` `write_rejected`) and
  `metrics.json` `synth.attempts[]` (`build/run.py` `_new_rec` :631, `two_call_loop` :640-801).
  Example: freeze `synthetic-direct/banks-cve-2026-44209/rejected/attempt-{0,1}/`.
- Refused OBF variants: only `metrics.json` `obfuscations[]` (`build/run.py` `_emit_obfs` :893-970),
  counts `held_out_refused`, run-level `obf_refused`. 0 refused in the 2026-11-22 rebuild.
- `vexds dataset merge` builds `rebuild-2026-11-22/all/` from 7 parts (PR #165).
- A `vexds report rejections` exists on PR #151 (session vex-ds-v4-45, stacked on #139): read it first,
  it may already cover part of the reporting.

### Progress 2026-11-25 (vex-ds-v4-81)

- Layout chosen by Jawed: one vexds.db with `programs.store`, a folder per store in each seed, one-shot
  migration (`vexds migrate-stores`), rejected mutants/variants keep sample.json. Decision page written.
- Implemented on `vex-ds-v4-81/separate-stores` (7b1eb574 code, 90a7b3d3 docs; local, not pushed):
  build, `vexds run`, DB, `report rq1` (sets + r_rej), `report paper`, `realism`, `migrate-stores`.
  Unit: 2576 passed. `make test-slow`: see below.
- Real data (scratch copy only): rebuild-2026-11-22's 4 parts migrated with `--attempts-from` the freeze;
  every freeze attempt accounted for; report paper unchanged except SYNTH rejection causes.
- Not yet: #151 `report rejections` and #165 `dataset merge` readers (not on main); a migrated copy of the
  freeze for `report paper --synth-from`; transitive10 and realworld-p150 parts not tried.

## Done (2026-12-01, vex-ds-v4-81)

- #169 approved by Cathrine on c990e361. Pre-merge fixes on the branch (local, not pushed): origin/main merged
  (#151, #153, #157, #158, #161, #162, #164, #165, #166, #168, #170); nat3 `build_context` finds `shared/` through
  `seed_dir_of` (a store-layout transitive sample kept no lock and no M); the fixed run blames `seed`, the comment
  strip `consumer`, a reused parent the gate rejects its verdict's blame, `rej_reused` on every reused path
  (build, `vexds run`, migrate-stores, which also completes a dataset typed before by migrating it again);
  migrate-stores on a read-only OLD; pre-#77 roles in `synth_cause`; `report rejections` (#151) reads D_rej
  (an `--attempts-from` attempt with the metrics of the build its origin.json names); `dataset merge` (#165)
  tested on store-layout datasets. The decision page has the rules.
- rebuild-2026-11-25 re-typed on scratch copies: only pyyaml-2017 (fixed_run, blamed NULL -> seed) and the reused
  snorkel-T closure (v_stat, NULL -> consumer, rej_reused 1) change; `report rq1` sets and `report paper` numbers
  unchanged. The stored copies (`stores-c990e361/`, `all-c990e361/`, `freeze-2026-11-stores/`) are not re-typed:
  the owner of the rebuild reruns `vexds migrate-stores --dataset <typed part> --out <new>` when this merges.
- Follow-ups: `report paper`'s CAUSES table still shows `-` as blamed for fixed_run / comment_strip and `app` for
  v_stat (one order and one blame table in `rejection.py`, #172 point 1); `report rejections` has no V_stat pattern
  (snorkel-T's reused attempt is `other` there).

## Next steps (as planned on 2026-11-25)

1. Claim this file (owner + `status: in-progress`, commit alone). Branch `vex-ds-v4-<you>/separate-stores`.
2. Propose the layout to Jawed before coding (separate DB files `D.db` / `D_obf.db` / `D_rej.db`, or
   separate tables in one DB with the dataset export split in three folders). Show one concrete example
   (banks: where its 2 rejected attempts, its admitted parent, a mutant and a variant end up). Write the
   chosen layout as `wiki/decisions/2026-11-25-separate-stores.md`, log it.
3. Implement: build writes each candidate to its store at the moment its verdict is known; `dataset merge`
   and `vexds report` (paper, rq1, rejections) read the new layout. Keep reading the old single-DB layout
   or provide a one-shot migration for `rebuild-2026-11-22/` (tell Jawed which).
4. Tests, `pytest tests/unit -m "not slow" -o addopts=""`, `make test-slow` with fresh images. PR text shown
   to Jawed before any push.
5. Tell the owner of `2026-11-25-full-runs-and-vstat-rule.md` when merged, so its rebuild uses the new stores.

## Gotchas / do not repeat

- **Merge order agreed 11-25 with vex-ds-v4-65** (full-runs-vstat-rule): this PR merges first, 65 rebases.
  `_emit_obfs` / `verify_twin` signatures unchanged; `_archive_program` and `record_program` get `store=`;
  new `_refuse_variant` helper. Tell 65 before pushing if that shape changes.

- **Coordinate on `src/vexds/build/run.py`**: the full-runs handoff edits the MUT/OBF verification there.
  Keep your run.py changes to the store calls, and agree the order of merges through the two handoff files.
- The rebuild reused apps (`--reuse-app`), so every rebuild seed shows `n_attempts = 1`; real attempt counts
  are in the freeze (`/home/user/Documents/Vex-DS/local-paper-freeze-dataset/v4-freeze/freeze-2026-11/`).
- `target` in `synth.attempts[]` reads "poc" for every generated pair; use `app_try`/`poc_try`.
- Docker only through the shared lock (`flock /run/user/1000/vexds-docker.lock ... docker-fresh.sh`).
- Do not commit datasets or results. Never touch `configs/nat/.env`.

## Relevant wiki pages and files

- Paper sets: Overleaf clone, `formalization.tex` (D, D_OBF, D_rej, admission), `impl.tex` "What is recorded".
- Code answers: `/tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/0dae8204-c439-44b6-85b8-fa53921880f2/scratchpad/comments-part2-code.md`
  (Q40 refused variants, Q41/Q57 rejected attempts).
