---
title: Finding real one-hop transitive apps (P -> M -> vulnerable L)
type: suggestion
status: draft
sources: [2026-10-14-transitive-pilot-ply.md, ../raw/2026-10-12-transitive-pilot-ply/candidates_M.json, ../raw/2026-10-14-transitive-pilot-ply-reach/README.md]
updated: 2026-10-14
updated_by: claude
---

A proposal for issue #23: a way to find real applications P that reach a vulnerable library L only
through one intermediate package M. Jawed's bump-first discovery for #5 ([[real-app-method]]) finds
direct dependencies only, because the app's manifest never names a transitive L. Tried once, on ply
([[2026-10-14-transitive-pilot-ply]]): one case found, reachable, not exploitable by a remote
attacker.

## Method
| Step | What | Tool | Pilot (ply) |
|---|---|---|---|
| 1 L | an eligible CVE with a sink and an affected range | `vexds seed harvest`; for an unreviewed GHSA, OSV and the upstream repo | CVE-2025-56005, ply 3.2-3.11 |
| 2 M | packages on a vulnerable L whose **own** code calls L's sink | deps.dev `:dependencies` (DIRECT/INDIRECT per node), then GitHub code search for the sink and reading the call | 110 repos -> 8 callers -> abjad |
| 3 P | projects depending on M that never import L | GitHub code search in requirements / pyproject; deps.dev for apps on PyPI | 83 abjad dependents, 7 read -> peddie-hacks-2024 |
| 4 Ref | the commit where P's lock resolves L to a vulnerable version | the lock's history; `clone_at.sh` | the freeze at `1a99e9f` pins ply 3.11 |
| 5 SBOM | that L is transitive, from **installed** metadata | Syft on the installed env, deps.dev; Grype or OSV for the CVE | Syft: only abjad depends on ply |
| 6 Reach | from P's entry point through M to L's sink | py-reach on a live process, then every hop read ([[real-app-method]] step 3) | runtime trace only (no lab here) |
| 7 Record | the case as a v2 seed: `consumer: provided`, `transitive: true`, `reach_via: M` | schema v2 | not written yet |

## Lessons so far
- **Step 2 selects.** Most dependents of a vulnerable L never call the sink; requiring M's own code
  to call it cut 110 code-search hits to 8. About half the hits were vendored copies of L.
- **Vendored copies are invisible** to SBOMs and to deps.dev; they need code search.
- **A `pip freeze` hides the shape.** It pins M and L side by side; only installed metadata (or
  deps.dev) says L came through M.
- **Who controls the input decides the label** (as in [[real-app-method]]). In a library that uses a
  sink for its own cache (ply's `picklefile` in abjad), the request reaches the code but not the
  payload: a `vulnerable_code_cannot_be_controlled_by_adversary` case, useful in itself, but an
  `affected` transitive case needs an L whose sink takes M's caller's data (PyYAML next).
- **Check the CVE before the search.** ply's advisory is unreviewed (no range or fix in the GHSA)
  and disputed; OSV and the upstream history gave the range.

## Open
- py-reach for step 6 (lab only); whether a runtime trace is enough evidence where py-reach is
  unavailable.
- The v2 loader for `consumer: provided` (no owner; [[real-app-method]] "Open").
- Scale: one library tried; PyYAML 5.3.1 (149 indirect dependents) next.

## See also
- [[2026-10-14-transitive-pilot-ply]] - the pilot's evidence
- [[real-app-method]] - discovery to admitted sample for direct dependencies (#5)
- [[transitive-fixture-p-m-l]] - the synthetic P -> M -> L construction these cases would ground
