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
`answer_unstable` were added.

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
   - Stop, no verdict, `affected_run_failed`, checked first: the input fails on the affected
     image (`benign_handled` failed there), or that image took no input while the fixed one did,
     or the affected container gave no reading. The deployment no longer reproduces the admitted
     program.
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
     `effect_not_reproduced`, checked before the fixed attack is judged (also when the affected
     container gave nothing). CyberGym likewise runs a PoC on the pre- and the post-patch version.
     The affected attack's evidence is kept in the row wherever the audit stops.
   - Then on the fixed image:
     - `effect_persists` (point 2's name for `invalid`): the effect appears.
     - No verdict, `no_reading`: the effect reading is not measured (the app did not run for the
       attack); never `blocked` or `attack_not_delivered` from it.
     - `blocked` (the issue's name; `valid` before 2026-12-20): no effect, and a call of api_c (the seed's `fq_call`, under the names
       `dyn.sink_capture_env` gives it; a wrapper M's own calls do not count) during the request.
       An error the attack causes does not prevent it. A captured call of api_c proves delivery
       even when later calls were dropped (the runner's 50-per-name cap).
     - No verdict, `attack_not_delivered`: no effect, api_c never called.
     - No verdict, `delivery_not_recorded`: no effect, no call of api_c captured, and no sink calls
       were captured at all or some were dropped.

No verdict without the steps: `no_fixed_release` (no release and no fix commit; nothing runs),
`fixed_image_not_built`. Added here, to be confirmed: `harmless_not_measured` (neither image gave
a harmless reading, e.g. a PoC without `--benign`) and `no_reading` (the fixed container printed
nothing, or its attack gave no measured effect reading).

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

## Open points

- `harmless_not_measured` and `no_reading` are causes #186 does not name.
- `affected_run_failed` also covers an affected container that gave no reading (infrastructure,
  not only the program); `affected_container_error` in the row tells them apart.
- The admission answer is read from P_s's sample.json; a P12-stripped parent's is the stripped
  program's re-verification answer, as stored.
- A fix that renames or moves api_c makes the capture miss it: `attack_not_delivered` would then
  be wrong. The row keeps the names it looked for (`api_c_names`) and every captured call count.
- `effect_not_reproduced` is also given when the affected container printed nothing (no reference
  for step 2); the row's `affected_attack.reason` tells the two apart.

## See also
- [[2026-12-13-no-fixed-reading-rejects]] - superseded; K kept
- [[2026-12-10-fixed-run-harmless-input]] - the harmless input on the fixed version (part F)
- [[2026-12-10-fixed-commit]] - a fix commit when no fixed release is on PyPI
