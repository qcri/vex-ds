---
title: Probe taxonomy - roles say which verdict they decide, families say what the probe looks at
type: decision
status: stable
sources: [../../src/vexds/verify/probes/base.py, ../../src/vexds/verify/probes/registry.py, ../../src/vexds/resources/probes.yaml, ../../src/vexds/verify/dyn.py, ../suggestions/vdyn-probes.md]
updated: 2026-10-27
updated_by: claude
---

Each V_dyn probe carries two labels. Until 2026-10-27 they overlapped: the **role** used purpose
words (`required`, `attribution`, `liveness`, `supporting`) for what is really "which verdict this
probe decides", and the **family** mixed CIAA words with those same purpose words. Decided by
Jawed on 2026-10-27 (#77): the role names only the verdict side, the family names only what the
probe looks at, and the two never share a word. Admissions do not move; only the strings change.

## 1. Roles: the verdict side, nothing else

| before | after | decides |
|---|---|---|
| `required` | `decides_both` | affected: must trigger; not_affected: must be measured and must not trigger |
| `attribution` | `decides_affected` | affected only: must trigger |
| `liveness` | `decides_not_affected` | not_affected only: must trigger |
| `supporting` | `recorded` | nothing |

**Why prefixed.** `affected` / `not_affected` alone are also the verdict labels: a detail string
`runnable=True(not_affected)` reads as if the run had been labelled not_affected;
`runnable=True(decides_not_affected)` cannot be misread.

**Why the old words had to go.** `benign_handled` asks a liveness question but decides the parent
through `attribution`, only because `attribution` was the name of "decides on the affected side";
`poc_delivered` looked like it belonged under attribution. The field stays called `role`;
renaming the key would touch every stored record for no gain.

**Unknown roles are refused.** `_probe_verdict` (`verify/dyn.py`) picks probes by their exact
role, so a probe with any other role fell out of both branches and the program passed without
those checks. Every role now goes through `probes/base.py::canonical_role`: an old name (a verdict
recorded before the rename) is read as the new one, anything else raises.

## 2. Families: what the probe looks at

| family | looks at | probes |
|---|---|---|
| witness | the attack's effect, in the attack run | `fs_region`, `ssrf_canary_hit` |
| control | the same effect in a control run (harmless input, fixed library), where it must be absent | `benign_no_effect`, `fixed_no_effect` |
| liveness | the program and the test: it started, the input arrived, a normal request was answered | `runnable`, `poc_delivered`, `benign_handled`, `benign_answer`, `feature_off_handled` |
| attribution | the path the effect took: through the real library, made by the app and not the PoC | `library_reach`, `poc_client` |
| justification | the mutation itself, which the mutant's VEX justification rests on: the library uninstalled, the feature-off raise on the attack's path, the sink still reached with the constant | `component_absent`, `feature_off_reached`, `benign_sink_args` |
| diagnostic | what the app did, to explain failures | `app_audit` |

The test for a new probe: what does `triggered` say about the run? An effect (witness / control),
the program or the test (liveness), the path (attribution), the mutation (justification), or
nothing decisive (diagnostic). `feature_off_handled` is liveness, not justification: it is
`benign_handled`'s rule for feature-off mutants.

**CIAA is dropped.** It came from the probe-menu draft ([[vdyn-probes]], after the MobileCyBench
probes), for choosing probes by CWE, which was postponed ([[2026-09-29-vdyn-rework]] §3 asks for a
catalogue and per-seed roles, not for CIAA). It fitted 4 of the 15 probes; the other 11 had been
given role words as families. Add a CIAA field again if CWE-based selection is ever built.

**Closed by tests, not by the loader.** `FAMILIES` in `probes/base.py`;
`tests/unit/test_vdyn_probes.py` checks every catalogue entry is in it and every family is used.
The loader does not refuse an unknown family: nothing branches on it, and a newer catalogue must
still load on older code, the same rule as an unknown `check:`.

## 3. Not changed

- **Probe names** (`benign_*`, `fixed_*`): the prefix repeats the run, which the catalogue's
  `benign_run:` / `fixed_run:` lists already say, but names are the most-used identifiers
  (registry constants, stored records, tests, #49). Revisit after #49.
- **Stored records** keep their old role and family strings. Nothing reads them back to decide
  (`replay` compares `v_dyn_ok`; the fixed run decides on measured/triggered,
  `gate.apply_fixed_reading`); the verdict is computed in one pass in the container.

## 4. Follow-ups

- `dyn._app_ran` computes `VDynResult.runnable` from the role (every probe deciding not_affected
  except delivery). Since #57 a feature-off mutant's `feature_off_reached` has that role, so its
  `runnable` also needs the attack to reach the raise; `build/run.py` reads the field to blame the
  app. It should read the `runnable` probe by name: its own commit, after this one.
- #49 point 1 (the benign status decides) is written on top of this, in the new names.

## See also
- [[vdyn-flow]] - §4 the verdict rule, §6 the registry
- [[2026-09-29-vdyn-rework]] - the probe menu
- [[vdyn-probes]] - the draft the CIAA families came from
