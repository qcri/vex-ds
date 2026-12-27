---
title: The fixed-release run decides nothing; it audits the admitted PoCs in two steps (RQ)
type: decision
status: draft
sources: [../../src/vexds/verify/audit.py, ../../src/vexds/evaluate/metrics/fixed_audit.py, ../../src/vexds/verify/gate.py, ../../src/vexds/build/run.py, ../../src/vexds/cli/__init__.py, ../../src/vexds/store/rejection.py, ../../src/vexds/verify/dyn.py, ../../src/vexds/verify/probes/registry.py, ../../tests/unit/test_fixed_audit.py]
updated: 2026-12-20
updated_by: claude (vex-ds-v4-hs)
---

Jawed, 2026-12-17, on [#186](https://github.com/qcri/vex-ds/issues/186), accepting Catherine's
three points there. Supersedes [[2026-12-13-no-fixed-reading-rejects]] (its G, H and I were
reverted on the #183 branch; its K, `vexds recheck fixed`, is the base of the audit, renamed
`vexds audit fixed`). Jawed's review of 2026-12-20 added Mohannad's step-2 reference run (his
#186 comment of 2026-12-17), two fixes to how step 2 reads, and the rename. The same day the
code was brought in line with Mohannad's revised issue text (2026-12-20): `blocked` and
`program_broken` replace `valid` and `program_changed`, and `affected_run_failed` and
`answer_unstable` were added. Jawed then decided the open questions (2026-12-20): dropped
calls, what counts as reaching api_c, `no_reading` for either image's container, and keeping
`harmless_not_measured`, `no_reading` and the old-build report rows (see "Decided").

## Admission

The fixed-release run no longer decides admission. Admission rests on V_spec, V_stat and the
runs with Lib@vuln. This follows x.js (arXiv:2610.18585), which runs each exploit against the
patched release, labels the patch, and keeps the entry either way.

- `vexds build --fixed-run` and `vexds run --fixed-run` turn the old run on (default off). It
  then records its reading for the parent, the P12 re-verification and the affected variants
  (`gate.record_fixed_reading`, metrics.json `fixed_run*`) and rejects nothing.
- `fixed_no_effect` is recorded only (`registry.FIXED_ROLES`) and is no SYNTH check
  (`store/rejection.py` `SYNTH_CHECKS`, `V_DYN_CHECKS`, `BLAMED_BY_CAUSE`).
- Old builds stay readable: rej_cause `fixed_run` (`rejection.FIXED_RUN`) is still read; `report
  paper` keeps its causes row and `report rejections` its pattern, both labelled "build before
  #186" and shown only when non-zero.

## The audit: `vexds audit fixed` on a stored build

One outcome per seed, for the PoC of its admitted affected parent P_s (`<seed>/D/synth`),
synthetic and real-world. The not_affected samples and the variants reuse that PoC and add
none. Both steps run on the seed's consumer deployed with Lib@fix (the fixed image), in order,
each with a reference run on Lib@vuln (the affected image) in the same audit run.

1. **Harmless input.** `poc.py --benign` on both images in the same validation (Catherine's
   point 1: a fresh reference, since an error text or a repr may change across releases).
   - Stop, no verdict, `no_reading`: a container gave no reading at all (a crash, a timeout, no
     output), the affected image's checked first; the row's `no_reading_image` (affected | fixed)
     says which.
   - Stop, no verdict, `affected_run_failed`, checked before the fixed image: the app fails the
     harmless input on the affected image (`benign_handled` failed there: a crash, a server
     error), or it never took the input there while the fixed one did. The deployment no longer
     reproduces the admitted program.
   - Stop, no verdict, `program_broken`: it fails on the fixed image, by a crash, a server error
     (`benign_handled` failed: an unhandled error, a 5xx, a CLI's non-zero exit) or an app that
     no longer starts or takes the input. No attack is run; the error is the evidence. The PyYAML
     6.0.1 example of #186 stops here.
   - The answers are compared by the rule MUT uses for a mutant and its parent (an exact match of
     `rerun.answer_of`), and only when the affected image's answer reproduces P_s's `benign_answer`
     recorded at admission (its sample.json, `evidence.v_dyn_runs[].probes[]`), if one was
     recorded. Otherwise the flag `answer_unstable` and no comparison (the 2026-12-17 probe study
     saw the answers of equivalent programs differ by a nonce, random id, uuid or temp path for 4
     of the 39 paper parents, banks among them).
   - A different answer is a flag (`answer_differs`, both answers kept), and the attack still runs
     (point 2).
2. **Attack.** The PoC with the sink's calls captured (`poc_sink_args`;
   `v_dyn(capture_sink_args=True)`, since the runner captured them only in a benign run or a
   VCCA mutant's PoC run), on both images with the same probes.
   - **First on the affected image** (Mohannad, #186): every effect is seen only through what the
     run sets up (the watched directory for `fs_region`, the planted file for `file_read_canary`,
     the canary service for `ssrf_canary_hit`). Admission ran `verify` and the fixed run in one
     sandbox, so the affected run's effect proved that setup; the audit runs later, as its own
     command on a stored build, maybe on rebuilt images. No effect there: no verdict,
     `effect_not_reproduced`, checked before the fixed attack is judged. CyberGym likewise runs a PoC on the pre- and the post-patch version.
     The affected attack's evidence is kept in the row wherever the audit stops.
   - Then on the fixed image:
     - `effect_persists` (point 2's name for `invalid`): the effect appears, and the PoC only delivered its
       input (Client, 2026-12-24).
     - No verdict, `no_reading` (`no_reading_image: fixed`): the effect reading is not measured
       (the app did not run for the attack), or the PoC may have made the effect itself (2026-12-24); never `blocked` or `attack_not_delivered` from it.
     - No verdict, `delivery_not_recorded`: no effect, and the runner captured no sink calls or
       dropped some (past its 50-per-name cap), even when a call of api_c was captured: that call
       may be the app's startup while the attack's own was dropped.
     - `blocked` (the issue's name; `valid` before 2026-12-20): no effect, and a call of api_c
       itself during the request. Only api_c's own names count (`audit.sink_qualnames`: `name`,
       `Head.name`, and `name.__init__`, which only a class api_c has). The Head class's
       constructor, which the runner records for VCCA, does not: an attack that only built a
       `Prompt` never reached banks' `Prompt.text`. A wrapper M's calls do not count either. An
       error the attack causes does not prevent `blocked`.
     - No verdict, `attack_not_delivered`: no effect, api_c never called.

No verdict without the steps: `no_fixed_release` (no release and no fix commit; nothing runs),
`fixed_image_not_built`. Added here and kept (Jawed, 2026-12-20; to be added to the issue):
`harmless_not_measured` (neither image gave a harmless reading, e.g. a PoC without `--benign`)
and `no_reading` (a container printed nothing, or the fixed attack gave no measured effect
reading).

Flags, never an outcome: `answer_differs`, `answer_unstable` (the affected answer is not the
admission one), `answer_not_compared` (an answer missing on either image).

**Evidence per seed** (one row of `--out`): what the fixed image installed, both harmless readings
(measured, handled, errors, statuses or exit code, reason, answer), the admission answer, whether
the answers match,
and for each image's attack (`affected_attack`, `attack`) the effect (seen, measured), whether the
app ran, the sink calls captured, the calls of api_c
(the first one's arguments), dropped calls, V_dyn's detail; image and container errors. `stopped_at`
says where the audit stopped.

**Built on #183's `recheck fixed`, renamed `vexds audit fixed`** (Jawed, 2026-12-20; module
`vexds.verify.audit`). The command already found the admitted parents, took the fix from
`--spec-seeds`, pointed a closure at the dataset's own code, lock and M, staged read-only and ran
`--jobs` at once. Its old verdict (the gate's rule) had no use once the run decides nothing.

## The RQ's report

`vexds report fixed-audit --part KIND=<audit json> ... --out DIR`: fixed-audit.csv (per seed:
kind, fixed release, outcome or cause, flags, evidence, the effect on each image) and fixed-audit.json (rows; counts overall
and per kind). It replaces the fixed-run half of `paper-figs-tmp/count_vstat_fixed.py`, a script
outside the repository.

## Not done here

- The rebuild of PyYAML CVE-2017-18342 (rejected in the paper build only by the fixed run) and the
  regenerated RQ1 tables and figures: a data run, later.
- The audit run on the paper build and the RQ's paper tables.
- The probe study's other role changes (V_dyn "recorded-only" pass): a later PR.

## Decided (Jawed, 2026-12-20)

- Dropped calls give `delivery_not_recorded`, as the issue text says, even with an api_c call
  captured.
- Reaching api_c counts only api_c's own calls; the Head class's constructor only when api_c is
  that class.
- A container with no reading is `no_reading` for either image (`no_reading_image`);
  `affected_run_failed` is only the app failing the harmless input on the affected image.
- `harmless_not_measured` and `no_reading` stay; Jawed asks Mohannad to add them to the issue.
- The "build before #186" rows of `report paper` and `report rejections` stay for old builds.
- Accepted limit: a fix that renames or moves api_c makes the capture miss it, and the seed would
  read `attack_not_delivered`. The row keeps the names looked for (`api_c_names`) and the counts
  of captured calls, and **RQ4 checks every `attack_not_delivered` row by hand**.

## Notes

- The admission answer is read from P_s's sample.json; a P12-stripped parent's is the stripped
  program's re-verification answer, as stored.

## See also
- [[2026-12-13-no-fixed-reading-rejects]] - superseded; K kept
- [[2026-12-10-fixed-run-harmless-input]] - the harmless input on the fixed version (part F)
- [[2026-12-10-fixed-commit]] - a fix commit when no fixed release is on PyPI
