---
title: No fixed-version reading rejects the sample; an effect on the fixed version always rejects
type: decision
status: superseded
sources: [../../src/vexds/verify/gate.py, ../../src/vexds/store/rejection.py, ../../src/vexds/build/run.py, ../../src/vexds/evaluate/metrics/paper.py, ../../src/vexds/evaluate/metrics/rejections.py]
updated: 2026-12-17
updated_by: claude (vex-ds-v4-ea)
superseded_by: 2026-12-17-fixed-run-audit
---

> **Superseded (2026-12-17).** Jawed decided on [#186](https://github.com/qcri/vex-ds/issues/186)
> that the fixed-release run no longer decides admission: it becomes an audit of the admitted
> PoCs for a new RQ ([[2026-12-17-fixed-run-audit]]). Sections G, H and I below were reverted on
> the #183 branch (a missing reading rejects nothing; an effect over a failed harmless input is
> no rejection rule; the harvester writes a seed with no fix, `fixed_version` null). Section K
> (`vexds recheck fixed`) stays and is the base of the audit; its "reject: unavailable" label
> is now "no reading". The text below is kept as the record of the 2026-12-13 decision.

Jawed, 2026-12-13 (relayed). The background: a `vexds build --reuse-app` on main with
linuxfabrik-lib `fixed_version: 5.0.0` admitted the parent and its obfuscated variant with
"fixed run: clean". This confirms the false pass that [[2026-12-10-fixed-run-harmless-input]]
describes. This replaces "unavailable never rejects" (#42 review, 2026-10-14):

## G. No fixed run means reject

Any unavailable fixed reading rejects the sample, whatever the reason: no fixed version,
the app fails the harmless input on the fixed version, the image did not build, no reading,
the app did not run, or the host backend.

- `gate.apply_fixed_reading` rejects an unmeasured reading. V_dyn's detail says
  "REJECTED: no fixed-version reading (<reason>)".
- A new rejection cause, `fixed_run_unavailable`, sits beside `fixed_run`
  (`store/rejection.py`). For a parent it is `rej_cause`, with the reason in rejection.json's
  `detail`; `synth.rejected_by` takes the same value, and metrics.json keeps
  `fixed_run_reason`. `vexds run` records the same cause.
- **Blame: the seed, for every reason.**
  - No fixed version, or one the parent's consumer cannot run on (linuxfabrik 5.0.0's argv-only
    `shell_exec`): both are facts of the seed. The consumer was written against the affected API.
  - The image did not build: the seed's fixed release or commit does not install.
  - No reading or the host backend: infrastructure. But a fixed-run rejection makes no new SYNTH
    attempt, so the blame steers nothing, and the seed is where it would be fixed.
- An obfuscated variant rejected by the fixed run goes to D_rej as `obf_rejected` with cause
  `v_dyn`, as a variant whose effect fires on the fixed version already did. Its metrics entry
  keeps `fixed_run_reason` and `fixed_run_harmless`.
- Reports:
  - `vexds report paper`: numbers.json `fixed_run` counts the parents that reached the fixed run
    (`checked`, `clean`, `fires`, `no_fixed_run` by reason), and of those with no reading how
    many were rejected for it (`rejected_unavailable`) or admitted (`admitted_unavailable`, a
    build made before this change). The per-CVE table reads "no fixed-release reading", and the
    SYNTH causes table has a row for it.
  - `vexds report rejections`: pattern `fixed_unavailable` ("no fixed-release reading"). It is the
    one case where an unmeasured probe decides: the fixed probe is unmeasured, V_dyn failed, and
    no other deciding probe failed.
  - The build summary (rq1_metrics.json `fixed_run`): the same counts over every parent that
    reached the fixed run.
- The host backend ("not docker") gives no reading, so it now rejects. The host backend is used
  only by unit tests with the container stubbed. The one slow test that runs `_run_pipeline` on
  a seed without a fixed version (`tests/integration/test_program_db.py`, about mutant transform
  ids) now stubs a clean fixed run.

On the 2026-11-25 paper build, the 7 parents with no reading would be rejected under G. A
rebuild is needed for the paper's counts.

## H. An effect on the fixed version rejects, even when the harmless input fails

In `gate.with_harmless`:
- If the PoC's effect fired on the fixed version, the sample is rejected for the effect
  (`fixed_run`), even when the harmless input also fails there. The effect on the fixed release
  means the sample does not test its CVE. This replaces the case that
  [[2026-12-10-fixed-run-harmless-input]] left as unavailable.
- If the harmless input fails and there is no effect, the reading is unavailable, and G rejects
  it with the reason "the app fails on the fixed version (harmless input)".

## I. The harvester writes no seed for a CVE with no fix to install

`vexds seed harvest` skips a CVE that has neither a fixed release on PyPI nor a fix commit
(`sources.no_fix_skip`): it writes no seed, legacy or v2, because the gate would reject every
sample of it. The skip goes into the existing `harvest.json` row as `skipped: {reason: "no fix",
case, detail}`. The case is the `UNSET (...)` case of `library.fixed_version`'s provenance: no
fix, fix only as a commit (when the commit cannot be installed), or fixed release not on PyPI.
Stderr counts the skips.

On 2026-12-13, terminal-controller CVE-2025-61492 and snorkel CVE-2026-31223 are skipped
("no fix"), while linuxfabrik-lib (5.0.0) and templated_dictionary (a fix commit) are written.
Hand-written seeds do not go through the harvester; the gate (G) is their backstop.

## K. `vexds recheck fixed`: the fixed check again on a built dataset

`vexds recheck fixed --dataset <built> --out <json> [--spec-seeds DIR ...] [--seeds a,b] [--jobs N]`
(`src/vexds/verify/recheck.py`).
- It reruns only `gate.fixed_run`, with the PoC and the harmless input, on every admitted
  affected parent (`<seed>/D/synth`, or `<seed>/synth` in a dataset made before the stores). It
  stages the program in a temporary folder and writes only `--out`, never into the dataset.
- **The seed.** By default, the seed the build stored. With `--spec-seeds` (repeatable; the first
  folder that has the seed wins), `fixed_version` and `fixed_commit` come from the spec. Use
  paper10-direct and paper10 together for the twins. A transitive or real-world consumer's closure
  is the dataset's own code, lock and M; the stored app paths point at the build the app was made in.
- **Rows** give the seed id, the sample id and what the fixed image installs. They also give the
  PoC reading (measured, effect_seen, app_ran) and the harmless reading (measured, handled, errors,
  statuses or exit code). Then the verdict under the current rules: `pass`, `reject: effect`, or
  `reject: unavailable` with the reason and its kind.
- A summary counts verdicts, unavailable reasons and fixed runs from a commit.
- Obfuscated variants are not rechecked yet.
- A dry run without Docker on rebuild-2026-11-25/all-repack-35c01bab found 39 parents. With both
  spec folders, linuxfabrik (direct and transitive) gets 5.0.0 and templated_dictionary gets the fix
  commit; snorkel and terminal-controller have none.

## See also
- [[2026-12-10-fixed-run-harmless-input]] - the harmless input on the fixed version (part F)
- [[2026-12-10-unset-fixed-version]] - the 7 parents with no fixed version in the paper build
- [[2026-11-25-separate-stores]] - rej_cause and rej_blamed
