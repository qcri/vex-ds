---
topic: harvester follow-ups from the #39, #40, #29 and #32 reviews
status: in-progress
owner: claude (with Cathrine)
created: 2026-10-14
branch: claude/harvester-followups-2
---

## Goal
The non-blocking points Jawed left on the approved harvester PRs. The first two matter for #24
(the seed CVEs' dates are taken from this harvester).

1. #40-1: a record with a package but nothing eligible yet (GHSA without CWE, OSV 404) is cached
   as `rejected_buildable` and stays so until `--no-cache` (`sources.py`).
2. #40-2: the v2 draft of an `incomplete` harvest writes `advisory.disclosed` plain (`emit_v2.py`).
3. #40 small: a GHSA alias's REJECTED state is ignored; vendor `io` matches `someone-else.io`;
   cache file names from ids (`../../x`); a docs line on `GITHUB_TOKEN`.
4. #39: a bare pick becomes its class with `--resolve` (`decode` -> `PyJWT.decode`, `facts.py`
   `fq_call_form`); write `<module>.name` when the module exports the name.
5. #29: stdlib path walk without `--resolve` (`pathlib.os.system` verified); a commit message line
   that is exactly `---`; a failed resolver probe labelled "not checked (no --resolve)".
6. #32: `--no-cache` does not bypass the resolve cache.

## Current state
Branch from main at bc66b6c (#41 merged). All six done, one commit each, with tests: 3dfc0cf (1, 2),
77cb7af (3), 3248330 (4), 55e448b (5), 9632517 (6). PR #43 opened 2026-10-14.

Jawed's review (2026-10-15, `6629b40`), answered 2026-10-15:
- Blocking: a bare method the resolver found only inside a class lost its class
  (`constructor.construct_python_object_apply`). The `_RESOLVE` probe now reports `via_class`, and
  `fq_call_form` keeps the qualname's class only then (f9e2f12). Checked with the real probe:
  PyYAML 6.0.3 -> `FullConstructor.construct_python_object_apply`, PyJWT 2.9.0 -> `jwt.decode`.
- `"resolver probe failed"` is one constant, `safealt.PROBE_FAILED` (8ba9f2d).
- Decision page: the daily refetch of a CVE with no GHSA is expected; the `via_class` rule.

## Next steps
- `make test-slow` on fresh images, push, answer Jawed on #43.
- Not here (from the #39 small list, unclaimed): `ndarray.tofile` -> `numpy.tofile`;
  `judge.py:81-86` falls back to SYNTH's resource without a harvester resource or base URL.
- #43 and #45 conflict in `harvest/emit_v2.py`; the second to merge rebases.

## Relevant wiki pages and files
- wiki/decisions/2026-09-29-seed-harvester.md
- src/vexds/harvest/
