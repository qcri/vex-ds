---
title: The fixed-release run decides nothing; it audits the admitted PoCs in two steps (RQ)
type: decision
status: draft
sources: [../../src/vexds/verify/recheck.py, ../../src/vexds/evaluate/metrics/fixed_audit.py, ../../src/vexds/verify/gate.py, ../../src/vexds/build/run.py, ../../src/vexds/cli/__init__.py, ../../src/vexds/store/rejection.py, ../../src/vexds/verify/dyn.py, ../../src/vexds/verify/probes/registry.py, ../../tests/unit/test_fixed_audit.py]
updated: 2026-12-17
updated_by: claude (vex-ds-v4-hs)
---

Jawed, 2026-12-17, on [#186](https://github.com/qcri/vex-ds/issues/186), accepting Catherine's
three points there. Supersedes [[2026-12-13-no-fixed-reading-rejects]] (its G, H and I were
reverted on the #183 branch; its K, `vexds recheck fixed`, is the base of the audit).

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

## The audit: `vexds recheck fixed` on a stored build

One outcome per seed, for the PoC of its admitted affected parent P_s (`<seed>/D/synth`),
synthetic and real-world. The not_affected samples and the variants reuse that PoC and add
none. Both steps run on the seed's consumer deployed with Lib@fix (the fixed image), in order.

1. **Harmless input.** `poc.py --benign` on the fixed image, and in the same validation on the
   affected image (Catherine's point 1: the reference is a fresh answer, never a stored one, since
   an error text or a repr may change across releases; the 2026-12-17 probe study saw the answers
   of equivalent programs differ by a nonce, random id, uuid or temp path for 4 of the 39 paper
   parents). The answers are compared by
   `rerun.answer_of`, the rule MUT uses for a mutant and its parent.
   - Stop, no verdict, `program_changed`: a crash or a server error on the fixed image
     (`benign_handled` failed: an unhandled error, a 5xx, a CLI's non-zero exit), or an app that
     took the input on the affected image and never on the fixed one (it did not come up).
   - A different answer is a flag (`answer_differs`), and the attack still runs (point 2).
2. **Attack.** The PoC on the fixed image with the sink's calls captured (`poc_sink_args`;
   `v_dyn(capture_sink_args=True)`, since the runner captured them only in a benign run or a
   VCCA mutant's PoC run).
   - `effect_persists` (point 2's name for `invalid`): the effect appears.
   - `valid`: no effect, and a call of api_c (the seed's `fq_call`, under the names
     `dyn.sink_capture_env` gives it; a wrapper M's own calls do not count) during the request.
     An error the attack causes does not prevent it.
   - No verdict, `attack_not_delivered`: no effect, api_c never called.
   - No verdict, `delivery_not_recorded`: no effect, and no sink calls were captured or some were
     dropped (past the runner's per-name cap).

No verdict without the steps: `no_fixed_release` (no release and no fix commit; nothing runs),
`fixed_image_not_built`. Added here, to be confirmed: `harmless_not_measured` (neither image gave
a harmless reading, e.g. a PoC without `--benign`) and `no_reading` (a container printed nothing).

Flags, never an outcome: `answer_differs`, `answer_not_compared` (an answer missing on either
image), `affected_harmless_failed` (the reference run failed in this validation).

**Evidence per seed** (one row of `--out`): what the fixed image installed, both harmless readings
(measured, handled, errors, statuses or exit code, reason, answer), whether the answers match,
and for the attack the effect, whether the app ran, the sink calls captured, the calls of api_c
(the first one's arguments), dropped calls, V_dyn's detail; image and container errors. `stopped_at`
says where the audit stopped.

**Why extend `recheck fixed` and not add `vexds audit fixed`.** The command already finds the
admitted parents, takes the fix from `--spec-seeds`, points a closure at the dataset's own code,
lock and M, stages read-only and runs `--jobs` at once. Its old verdict (the gate's rule) has no
use once the run decides nothing. Renaming it to `vexds audit fixed` is a one-line change in
`cli/commands.py` if wanted.

## The RQ's report

`vexds report fixed-audit --part KIND=<audit json> ... --out DIR`: fixed-audit.csv (per seed:
kind, fixed release, outcome or cause, flags, evidence) and fixed-audit.json (rows; counts overall
and per kind). It replaces the fixed-run half of `paper-figs-tmp/count_vstat_fixed.py`, a script
outside the repository.

## Not done here

- The rebuild of PyYAML CVE-2017-18342 (rejected in the paper build only by the fixed run) and the
  regenerated RQ1 tables and figures: a data run, later.
- The audit run on the paper build and the RQ's paper tables.
- The probe study's other role changes (V_dyn "recorded-only" pass): a later PR.

## Open points

- `harmless_not_measured` and `no_reading` are causes #186 does not name.
- "Never took the input on Lib@fix while it did on Lib@vuln" counts as a crash (`program_changed`).
- A fix that renames or moves api_c makes the capture miss it: `attack_not_delivered` would then
  be wrong. The row keeps the names it looked for (`api_c_names`) and every captured call count.
- Dropped calls give `delivery_not_recorded` even when api_c calls were recorded (as `poc_sink_args`
  reads them; a drop happens only after 50 calls of one name).

## See also
- [[2026-12-13-no-fixed-reading-rejects]] - superseded; K kept
- [[2026-12-10-fixed-run-harmless-input]] - the harmless input on the fixed version (part F)
- [[2026-12-10-fixed-commit]] - a fix commit when no fixed release is on PyPI
