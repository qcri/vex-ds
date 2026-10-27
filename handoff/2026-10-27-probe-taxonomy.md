---
topic: probe taxonomy (roles say which verdict they decide; families say what the probe looks at)
status: in-progress
owner: claude (for Jawed)
created: 2026-10-27
branch: claude/probe-taxonomy
---

## Goal
Issue #77. Rename the probe roles to the verdict side they decide, replace the probe
families with what each probe looks at, and fix the two bugs found while tracing. Lands
before #49 point 1, which changes `benign_answer`'s role (comment on #49, 2026-10-27).

## Decisions (Jawed, 2026-10-27)
- Roles: `required` -> `decides_both`, `attribution` -> `decides_affected`,
  `liveness` -> `decides_not_affected`, `supporting` -> `recorded`. Prefixed names
  because `affected`/`not_affected` are also the verdict labels: `runnable=True(not_affected)`
  would read as if the run were labelled not_affected. The field stays `role`.
- Families, a closed list checked when the catalogue loads; CIAA dropped:
  witness (`fs_region`, `ssrf_canary_hit`), control (`benign_no_effect`, `fixed_no_effect`),
  liveness (`runnable`, `poc_delivered`, `benign_handled`, `benign_answer`, `feature_off_handled`),
  attribution (`library_reach`, `poc_client`), justification (`component_absent`,
  `feature_off_reached`, `benign_sink_args`), diagnostic (`app_audit`).
- Probe names (`benign_*`, `fixed_*`) unchanged for now.
- Order: this PR, then the `_app_ran` fix, then #49.

## Plan (one PR, three commits)
1. Roles: constants in `verify/probes/base.py`; old names read as new, unknown role raises
   (`_probe_verdict` picks by exact string and fails open otherwise); references in
   `registry.py`, `dyn.py`; docstrings; `probes.yaml` header; tests.
2. Families: `probes.yaml` values; a `FAMILIES` list and the check in `load_catalogue`.
3. Wiki: decision page, `concepts/vdyn-flow.md`, log.
Then, own commit: `_app_ran` (`dyn.py`) reads the `runnable` probe by name instead of the
liveness role (since #57 a feature-off mutant's `runnable` also needs `feature_off_reached`;
`build/run.py:201` reads it to blame the app).

## Checks
Offline tests; `make test-slow` on fresh images (`dyn.py` runs inside the container);
parity on one or two seeds before/after: every probe keeps `ok`, `triggered`, `measured`.

## State (2026-10-27)
- Commits on `claude/probe-taxonomy`: 4a51553 roles, f5bd371 families, 99d2932 wiki,
  6f21675 `_app_ran`. NOT pushed yet (needs Jawed's OK on the PR text; reviewer to choose).
- Offline 1448 passed, 3 skipped. `make test-slow` fresh images: 1484 passed, 4 skipped.
- Parity done: pyyaml http fixture parent + VCNP, dead guard, VCCA, CNP mutants through the real
  gate on 01ab082 and on the branch, fresh images each: 5/5 admitted both; 65 probe readings,
  triggered/measured/ok/runnable identical, roles exactly per the mapping. Script and JSON in the
  session scratchpad (`parity_probes.py`, `parity-main.json`, `parity-branch.json`).
- Deviation from #77's text: families closed by unit tests, not by the loader (a newer
  catalogue must load on older code; nothing branches on a family). Say so in the PR.
- PR body drafted: scratchpad `pr-77-body.md`.
- Images: all `vexds*:*-v0-2-0` removed after the parity run (they held main's code).

## Gotchas
- Nothing reads a stored role or family back to decide: replay compares `v_dyn_ok`; the fixed
  run decides on measured/triggered (`gate.apply_fixed_reading`); the verdict is computed in
  one pass in the container. Stored records keep the old strings; they read as the new ones.
- `writer.py`'s `"role": poc_role(seed)` is the PoC's role (client/builder), not a probe role.
- `harvest/resolve.py`'s `"required"` is a function-parameter flag, not a probe role.

## Relevant files
`src/vexds/verify/probes/{base,registry,__init__}.py`, `src/vexds/verify/dyn.py`,
`src/vexds/resources/probes.yaml`, `wiki/concepts/vdyn-flow.md`,
`wiki/decisions/2026-09-29-vdyn-rework.md`, `wiki/suggestions/vdyn-probes.md`.
