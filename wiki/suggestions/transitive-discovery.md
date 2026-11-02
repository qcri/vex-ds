---
title: Finding real one-hop transitive apps (P -> M -> vulnerable L)
type: suggestion
status: draft
sources: [../sources/2026-10-14-transitive-pilot-ply.md, ../sources/2026-10-15-transitive-pilot-pyyaml.md, ../sources/2026-10-15-transitive-pilot-torch.md, ../sources/2026-10-15-transitive-pilot-weasyprint.md, ../raw/2026-10-12-transitive-pilot-ply/candidates_M.json, ../raw/2026-10-14-transitive-pilot-ply-reach/README.md]
updated: 2026-10-18
updated_by: claude
---

A proposal for issue #23: a way to find real applications P that reach a vulnerable library L only
through one intermediate package M. Jawed's bump-first discovery for #5 ([[real-app-method]]) finds
direct dependencies only, because the app's manifest never names a transitive L. Tried on ply
([[2026-10-14-transitive-pilot-ply]]): one case found, reachable, not exploitable by a remote
attacker (VCCA). Then on PyYAML ([[2026-10-15-transitive-pilot-pyyaml]]): no `affected` case; one
real M for a VCNIEP case (whispers pins PyYAML 5.3.1 and only calls `safe_load`), no P found in its
2020-21 window. Then on torch through transformers ([[2026-10-15-transitive-pilot-torch]]): two
`affected` candidates from code reading, no PoC (live; both discarded on 10-21 under the stars bar, #23) and an IMAE one (LocalAI). Then on
fontTools through WeasyPrint ([[2026-10-15-transitive-pilot-weasyprint]]): no `affected` case, three
`not_affected` shapes. None has a PoC yet; Mohannad (2026-10-18): a case that cannot go through vex-ds
with a working PoC is dropped.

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
  `affected` transitive case needs an L whose sink takes M's caller's data (PyYAML tried: none found).
- **A metadata pin is a cheap M filter** (an M whose released requirements cap L in the vulnerable
  range forces it on every P), but most code-search hits are forks: deps.dev's per-version
  `:requirements` decides. deps.dev dependents count PyPI packages only, not GitHub apps.
- **The time window is the hard part.** L's vulnerable range, M's sink-calling versions and P's
  lock must overlap (PyYAML: 2019 to early 2021); GitHub code search only sees default branches now.
- **`affected` needs an app that lets its user choose M's input.** For ply and PyYAML the library
  loaded its own cache or configuration (real `not_affected` cases come easily); for torch the app
  lets its user pick the model transformers loads, and that gave the two `affected` candidates.
- **One M often gives both labels by version** (transformers 4.38-4.51 vs 4.52+, WeasyPrint 54.x vs
  55+), and L's optional dependencies matter (fontTools' XXE needs lxml in P).
- **A live `affected` case (a PoC fired) is a disclosure question first** (#23).
- **Check the CVE before the search.** ply's advisory is unreviewed (no range or fix in the GHSA)
  and disputed; OSV and the upstream history gave the range.

## Open
- py-reach for step 6 (lab only); whether a runtime trace is enough evidence where py-reach is
  unavailable.
- The v2 loader for `consumer: provided`: phase 2 of #46 (Cathrine has the loader, step 4).
- Whether real `not_affected` cases count without a firing PoC, given Mohannad's vex-ds rule.
- The two torch candidates were discarded on 10-21 under the stars bar (0 stars); nothing was sent. Not yet
  checked against the activity rule that replaced it.

## See also
- [[transitive-crawl]] - the systematic version of this method (agreed 2026-10-20)
- [[2026-10-14-transitive-pilot-ply]] - the pilot's evidence
- [[real-app-method]] - discovery to admitted sample for direct dependencies (#5)
- [[transitive-fixture-p-m-l]] - the synthetic P -> M -> L construction these cases would ground
