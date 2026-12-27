---
title: "V_stat gates a provided app as it gates a synthesized one"
type: decision
status: draft
sources: [../../src/vexds/spec/v2.py, ../../src/vexds/spec/models.py, ../../src/vexds/verify/gate.py, ../../src/vexds/verify/stat.py, ../../datasets/realworld-direct/spec/seeds/, ../../datasets/realworld-transitive/spec/seeds/, 2026-11-25-full-runs-and-vstat-rule.md]
updated: 2026-12-27
updated_by: claude (Cathrine, claude/vstat-hard-provided)
---

Replaces part 2 of [2026-11-25-full-runs-and-vstat-rule](2026-11-25-full-runs-and-vstat-rule.md), under which
V_stat gated every synthesized program and no provided one. Status `draft` until the real-world seeds are rebuilt.

## The rule

`v_stat.mode` is `hard` for every program, synthesized (`consumer: synthesized`) or provided
(`consumer: provided`): admission is V_spec ∧ V_stat ∧ V_dyn for both. The seed loader refuses a v2 seed that
sets `advisory` (`spec.v2.vstat_mode_for`). The legacy `VStatSpec` still accepts `advisory`, so stored
`seed.json` files of earlier builds load as built.

The 10 real-world seeds (`datasets/realworld-direct`, `datasets/realworld-transitive`) change from `advisory` to
`hard`. Nothing else changes in the gate, `blame`, the rejection causes or the reports: they all follow the mode.
A provided app that V_stat rejects is blamed on the app; it cannot be regenerated, so the seed stops with that
cause, as for a V_spec failure.

## Why

Jawed's rule for C3 (2026-12-24): the only difference between a real-world app and a synthetic one is that we
provide the app; every check after that is the same for both, with nothing optional or only recorded. The C3
audit (`raw/2026-12-27-c3-audit.md`, M1) found that V_stat was the main exception.

The 2026-11-25 reason was that hard mode dropped mostly real apps (35 of 47 drops). Part of that was a bug, not
the rule: for a provided transitive app V_stat saw only app.py and the folders beside it with an `__init__.py`,
so in 4 of the 7 real-world transitive seeds it read 1 file of 6 to 143 (C3 audit M2, fixed by #201, which this
change builds on). How many real apps hard mode still drops is not known until they are rebuilt.

## To do

- Rebuild the 10 real-world seeds with this rule (after #201) and record how many samples V_stat drops, and why.
- If an engine cannot follow a real app's path (a file-mediated sink, a framework source the engines do not
  model), that is a finding to record per sample, not a reason to make the check optional.
