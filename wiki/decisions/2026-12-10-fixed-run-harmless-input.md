---
title: The fixed run also runs the harmless input; an app that fails it there gives no reading
type: decision
status: draft
sources: [../../src/vexds/verify/gate.py, ../../src/vexds/build/run.py, ../../src/vexds/verify/dyn.py, ../../src/vexds/verify/probes/rerun.py, ../../tests/unit/test_fixed_harmless.py]
updated: 2026-12-10
updated_by: claude (vex-ds-v4-ea)
---

Jawed, 2026-12-10 (relayed): the fixed-version run also runs the harmless input, in the
same fixed container. Without it a crash on the fixed version reads as a pass.

## Why

A test of linuxfabrik-lib CVE-2026-55426 at 5.0.0 (same consumer, same PoC) gave
`fixed_no_effect` measured, triggered (no effect), `effect_seen: false`, `app_ran: true`,
which is a pass. But the request handler had raised TypeError (5.0.0's `shell_exec` takes only argv
lists), and the PoC got `RemoteDisconnected`. `app_ran` only says the process started (the
runnable probe, `dyn._app_ran`). The harmless input (`poc.py --benign`) on 5.0.0 gave
`benign_handled` failed, errors `["TypeError"]`.

The fixed run's own unhandled errors are not the rule: many fixes block an attack by
raising, and that would turn a working fix into "the app failed".

## Rule (`gate.with_harmless`)

| harmless input on the fixed version (`benign_handled`) | PoC: no effect | PoC: effect |
|---|---|---|
| handled | pass | reject |
| measured, not handled | unavailable: "the app fails on the fixed version (harmless input)" | unavailable (same); reject since 2026-12-13 (H) |
| no reading (unmeasured, PoC without `--benign`, an older container) | pass, as before | reject, as before |

- Unavailable never rejected when this was decided; since 2026-12-13 it rejects ([[2026-12-13-no-fixed-reading-rejects]]). The build summary and `vexds report paper` count it under the
  kind "app fails on the fixed version" (`gate.unavailable_kind`).
- The harmless reading (measured, triggered, errors, statuses or exit code, reason) is kept in
  the fixed probe's `evidence["harmless"]`; when it makes the run unavailable, the PoC's own
  reading is kept as `evidence["poc_reading"]`.
- metrics.json keeps `fixed_run_reason`, `fixed_run_installed` and `fixed_run_harmless`
  (`run.fixed_run_record`), for the affected parent and for each of its obfuscated variants.
  Mutants still get no fixed run.

## How

The in-container driver (`gate.FIXED_DRIVER`) runs `v_dyn` with the fixed probe as before,
then V_dyn's own benign run (`dyn._benign_run(expect_affected=True)`, the catalogue's
`benign_run` probes), and prints `benign_handled` as `harmless`. No new probe. The container's
timeout covers the two runs.

## Observation

With the rule as given, a PoC whose effect fires on the fixed version while the app also fails
the harmless input there is unavailable, not rejected. No such case is known.

## Not verified

No Docker run on this branch: the driver's benign run in the fixed container, and linuxfabrik's
reading under the new rule, wait for `make test-slow` / a rebuild through the shared Docker lock.
The table above is unit-tested with the container stubbed (`tests/unit/test_fixed_harmless.py`).

## See also
- [[2026-12-10-unset-fixed-version]] - why linuxfabrik's fixed_version was left empty
- [[2026-12-10-fixed-commit]] - the fixed run from a fix commit
- [[2026-10-21-feature-off-expected-error]] - benign_handled and the 500s mutants send on purpose
