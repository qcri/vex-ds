---
title: D, D_OBF and D_rej as separate stores (one DB, a store per program, a folder per store)
type: decision
status: draft
sources: [../../src/vexds/store/db.py, ../../src/vexds/store/progstore.py, ../../src/vexds/store/rejection.py, ../../src/vexds/build/run.py, ../../src/vexds/store/migrate_stores.py, ../../handoff/2026-11-25-separate-stores-rej-obf.md]
updated: 2026-12-02
updated_by: claude (subagent, vex-ds-v4-3f/blame-library-reach)
---

**Decision** (Jawed, 2026-11-25). The build output holds the paper's three sets as separate stores:
**D** (admitted parents P_s and admitted mutants P_m, the benchmark), **D_OBF** (admitted obfuscated
variants P_o) and **D_rej** (every rejected candidate of every stage, with its verdict). There is still
one `vexds.db`: each program row says which store it is in, and each seed folder has one sub-folder per
store. Old single-layout datasets are converted once by a migration command; readers read the new layout only.

**Change** (Jawed, 2026-11-26, relayed by session vex-ds-v4-3f; audit of D_rej on #169):
1. A refused faulty rewrite (OBF rewrite that fails the rename-back check, or a variant whose app does
   not start) goes **into D_rej**, at `<seed>/D_rej/<parent>.obf-<id>/`. The fourth store `refused` of
   2026-11-25 is dropped.
2. Every D_rej record carries a machine-readable type: `programs.rej_kind`, `rej_cause`, `rej_blamed`
   (and `rej_reused`, added later the same day, see "Rejection record")
   (NULL outside D_rej, added to an older DB when it is opened), and the same fields in a
   `rejection.json` in every D_rej folder, which replaces `reason.json` (`verdict.json` stays). See
   "Rejection record" below.
3. One rule for every stage: **only a candidate that produced a program is in D_rej**. An infrastructure
   error (verify failed twice on Docker) stays out, in `metrics.json` only: SYNTH archived such an attempt
   until now while OBF dropped one; both drop it. A reversal failure that made no code stays out too.
4. Readers count D_rej by kind, from the DB only (below), with a rate per stage and the pooled one.
5. `vexds run` follows the same rules.

**Why.** Today D_rej is spread over three places: rejected SYNTH attempts only in `<seed>/rejected/attempt-<n>/`
and `metrics.json` (no DB row), rejected mutants and variants as `under_investigation` rows and folders mixed
in with the benchmark, refused rewrites only in `metrics.json`. The paper's counts (attempts,
r_rej = |D_rej| / (|D| + |D_OBF| + |D_rej|)) had to be put together from all three, and the benchmark
folder held samples that are not in the benchmark. One DB was chosen over three DB files because the sets
are linked (a variant's or a rejected mutant's parent is in D) and share seeds and runs: one DB keeps
those links as foreign keys and makes r_rej one `GROUP BY`.

## Layout

```
<out>/vexds.db                          programs.store = D | D_obf | D_rej; rej_kind, rej_cause, rej_blamed, rej_reused
<out>/<seed_id>/
  seed.json  metrics.json  shared/      as before (shared by every store)
  D/
    synth/                              P_s
    mut-<mutation id>/                  P_m, admitted
  D_obf/
    synth.obf-<obf id>/                 P_o, admitted
    mut-<mutation id>.obf-<obf id>/
  D_rej/                                every folder also has rejection.json
    synth.attempt-<n>/                  rejected SYNTH attempt: code/, poc.py, verdict.json
    mut-<mutation id>/                  mutant V rejected: code/, sample.json (under_investigation)
    <parent>.obf-<obf id>/              variant V rejected: code/, sample.json (under_investigation),
                                        or rewrite refused: code/, no sample.json
```

`programs.repo_path` becomes `<seed_id>/<store>/<lineage>`; every reader already goes through it
([[2026-09-28-dataset-layout]]).

Banks (freeze-2026-11, CVE-2026-44209): `D_rej/synth.attempt-0/` and `D_rej/synth.attempt-1/` (both
rejected by `benign_handled`), `D/synth/` (admitted on the third attempt), `D/mut-vccnbca_constant_arg/`,
`D/mut-vcniep_dead_guard/`, `D/mut-cnp_uninstall_from_image/`, and its 8 variants under `D_obf/`.
Banks had no rejected mutant or variant and no refused rewrite. The two attempts are `synth_rejected`,
cause `benign_handled`.

## What goes where

| Candidate | Store, `rej_kind` | DB rows |
|---|---|---|
| SYNTH attempt admitted (and not rejected by the fixed run) | D | program, verdict, sample |
| SYNTH attempt rejected by V, by the fixed run or the comment strip, or a PoC without `--benign` (no verify run); a `--reuse-app` parent the current gate rejects | D_rej, `synth_rejected` | program (`step = synth`, `transform = attempt-<n>`), verdict (the error in `evidence` when there was no run), written when the seed is done (`Recorder.record_attempts`); a seed SYNTH never admitted gets a run closed as `rejected` |
| Mutant admitted / rejected by V | D / D_rej, `mut_rejected` | program, verdict, sample (`under_investigation` when rejected) |
| Variant admitted / rejected by V | D_obf / D_rej, `obf_rejected` | program, verdict, sample (`held_out`; `under_investigation` when rejected) |
| Variant refused (rename-back check fails, or its app does not start) | D_rej, `obf_refused` | program, verdict when one ran; no sample |

Not candidates, so not in any store (no program was produced, rule 3): a SYNTH attempt or a variant whose
verify failed twice on Docker (nothing is known about it), a rename-back failure that made no code, a
model call that gave no usable response, a mutation form refused or skipped before a program was made.
All stay in `metrics.json`, as today.

## Rejection record

`store/rejection.py`; the row and `rejection.json` hold the same four fields (`rejection.json` may add a
free-text `detail`: a refusal's reason, the comment strip's message).

| `rej_kind` | `rej_cause` | `rej_blamed` |
|---|---|---|
| `synth_rejected` | the first failed check of V in `SYNTH_CHECKS` order (`report paper`'s CAUSES, `build.run.blame`'s since #172): `v_spec`, `fixed_no_effect`, `poc_client`, `benign_handled`, `fs_region`, `library_reach` (the effect appeared without the library's code: the consumer's), then `v_stat` (named only when V_dyn passed, so an advisory V_stat is never the cause); or `fixed_run`, `comment_strip`, `unverified` (PoC without `--benign`); `other` when no check can be named | the attempt's blame: `consumer` (app), `poc`, `seed` (`blame` on its verdict, also for a reused parent the gate rejects); the fixed run blames `seed` (the effect also fires on the fixed release: the seed's CVE/version facts are what is wrong), the comment strip `consumer` (the consumer's code does not survive the strip; the PoC is not stripped); NULL only when no blame is known (`other`) |
| `mut_rejected`, `obf_rejected` | the failed roles, `+`-joined: `v_dyn`, `v_stat+v_dyn`, ... (V_stat only when the seed's `v_stat.mode` is hard) | NULL |
| `obf_refused` | `reversal_failed` or `not_runnable` (detail: the reason) | NULL |

`rej_reused` (INTEGER 0/1 in the row, NULL outside D_rej; `true`/`false` in `rejection.json`) is 1 for a
candidate taken from an earlier build with `vexds build --reuse-app` and rejected in this one: by the current
gate (`run.py` `stage_affected`, `reuse_affected`, `_stage_frozen_closure`), or after it by the fixed run or
the comment strip; else 0.

**Fix** (#169 review, 2026-12-01): until then `reject_by_fixed_run` never passed a blame, so the fixed run,
the comment strip and a reused closure the gate rejects all had `rej_blamed` NULL, and a reused parent the
fixed run or the strip rejected had `rej_reused` 0. `rejection.BLAMED_BY_CAUSE` holds the blame of the two
causes outside V and, for a reused parent recorded without a blame, the blame its failed check gives
(`report paper`'s CAUSES). A dataset typed before the fix is fixed by migrating it again (below).

**Change** (Jawed, 2026-11-26, later the same day, relayed by vex-ds-v4-3f): the cause `reuse_gate` is
dropped. A reused parent's cause is the check that actually failed, as in a fresh run (snorkel-T: `v_stat`),
`other` when none can be named; that it was reused is said by `rej_reused`. A dataset typed with
`reuse_gate` is fixed by migrating it again: the cause comes from its `verdict.json`, else from the `detail`
that named the check, and `rej_reused` is set to 1 (every other D_rej row gets 0). `report paper` counts a
cause it has no row for as `other`.

The failed checks are read from V_dyn's detail line; a verdict from before #77 names its probe roles the old
way (`required`, `attribution`, ...), read as the new ones through `verify.probes.base.LEGACY_ROLES`, as
`report rejections` reads them (#169 review point 3).

A rejected mutant or variant keeps its `sample.json` (Jawed's choice): the record is the same as today, only its
folder and store change. The scorers are not changed here: PR #166 (open, on #153) makes the NAT run skip unadmitted
(`under_investigation`) samples, and `programs.store` gives the same set without reading the label.

`vexds run` (one seed) writes the same layout and records; its parent is archived once V has decided, in
`D/synth/` or, rejected, `D_rej/synth/` with its sample.json (`synth_rejected`, cause from its verdict or
`fixed_run`, blamed as `vexds build` blames an attempt).

## Readers

`vexds report rq1` reads `programs.store` and `rej_kind` only, and writes to FROZEN.json `sets`: |D| (`P_s`,
`P_m`), |D_OBF|, |D_rej| and `D_rej_by_kind`, and the rates (no `refused` key any more)

- r_SYNTH = |synth_rejected| / (|synth_rejected| + |P_s|)
- r_MUT = |mut_rejected| / (|mut_rejected| + |P_m|)
- r_OBF = (|obf_rejected| + |obf_refused|) / (|D_OBF| + both), also split as `r_OBF_rejected`, `r_OBF_refused`
- r_rej = |D_rej| / (|D| + |D_OBF| + |D_rej|), pooled.

On a DB without stores, or without kinds (a D_rej row with no `rej_kind`, the old `refused` store), it stops
and names `vexds migrate-stores`.
`report paper` reads samples from D, D_obf and D_rej; each rejected attempt's cause is its `rej_cause` in the
part's DB (else its `rejection.json`, else its `verdict.json`), and CAUSES gained `v_stat`, `unverified`,
`fixed_run` and `comment_strip`. The refused rewrites are counted from D_rej (`obf_refused`),
not from `metrics.json` `counts.held_out_refused`, which lists them too;
`report realism` reads `D/synth`. Readers of single programs go through `programs.repo_path`
(`replay`, `export`, relabelers, NAT staging) and find the seed folder with `progstore.seed_dir_of`, which also
accepts the old layout. `--reuse-app` reads the reused build in either layout (`progstore.find_program_dir`),
because the freeze it reuses predates the stores. `report rejections` (#151) reads D_rej's attempts too (an attempt copied with
`--attempts-from` with the metrics of the build its `origin.json` names), and `dataset merge` (#165), which copies
folders and rows as they are, keeps every program's store and rejection record (tested on #169, 2026-12-01).

## Old datasets

`vexds migrate-stores --dataset OLD --out NEW` writes a copy of an old dataset in this layout: `rejected/attempt-<n>/`
becomes `D_rej/synth.attempt-<n>/` with a program and verdict row, `under_investigation` mutants and variants
move to `D_rej/` (typed from their latest verdict), refused entries of `metrics.json` `obfuscations[]` become
D_rej `obf_refused` rows with only a `rejection.json` (their code was never kept; an infrastructure error is not
a refused rewrite; one with a row at that path already is not added again). Each attempt gets its
`rejection.json` from the `metrics.json` of the build that made it (`synth.attempts[].blame`,
`synth.rejected_by` on the admitted attempt; a `reused_from` attempt gets `rej_reused`), else from its verdict;
the fixed run and the comment strip are blamed as above, and a reused attempt with no `blame` in its metrics
takes its cause's (`BLAMED_BY_CAUSE`). An attempt copied with `--attempts-from` is typed from the build its
`origin.json` names. A store-layout dataset typed before the 2026-12-01 fix (those attempts with
`rej_blamed` NULL) is completed by migrating it again; nothing else in it changes.
An attempt whose verify errored (no verdict, not a PoC without `--benign`) is left out and counted
(`infra_dropped`, printed). A store-layout dataset written before the kinds is typed by migrating it again,
its `refused/` folders moved into D_rej. OLD is not changed, and
a non-empty NEW is refused. The rebuild of 2026-11-22 reused apps, so its seeds have no rejected attempts;
`--attempts-from FREEZE` copies them from the same seed in the build that made them (each with `origin.json`
naming where it came from), and stops when a seed has attempts in both. A dataset already in the store layout
(a `--reuse-app` build on the current code) is accepted with `--attempts-from`: only the attempts are added
(its own refusals are not imported again from `metrics.json`).
`--add-unbuilt` also brings in the attempts of FREEZE's seeds that NEW does not have (SYNTH never admitted a
parent there, e.g. numexpr's 15), as a seed folder holding only `D_rej/`; `--skip-seed GLOB` leaves out a seed
rebuilt in another part, so no attempt is counted twice. Those attempts count in D_rej and r_rej (Jawed, 2026-11-26),
so the paper's parts are migrated with `--add-unbuilt`. OLD's DB is opened read-only, and immutable when it has no WAL
content, so a freeze gets no `-wal`/`-shm` files. A read-only OLD (an extracted archive, `dr-x` folders) is
accepted: NEW's copy is made owner-writable. A migration that fails removes what it wrote to NEW and says so,
so it can be rerun into the same NEW (#169 review). The committed `datasets/paper10*` stay as they are;
the tests read them through a migrated temp copy.

## See also
- [[2026-09-28-dataset-layout]] - the per-seed lineage layout this splits by store
- [[2026-11-19-rejection-report]] - `vexds report rejections`, which reads D_rej after this change
- [[obfuscation]] - why a refused rewrite is not a sample, and its D_rej record
