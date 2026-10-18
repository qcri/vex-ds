---
title: vexds build reads seed schema v2, direct seeds first; the legacy format goes at the end
type: decision
status: draft
sources: [../../handoff/2026-10-15-v2-migration.md, ../../src/vexds/spec/v2.py, ../../src/vexds/spec/models.py, ../../src/vexds/build/run.py]
updated: 2026-10-18
updated_by: claude
---

**Decision.** `vexds build` reads seed schema v2 (four files per seed) through an adapter that
turns a `SeedBundle` into the legacy `Seed` the pipeline already runs on. It moves in two
phases: **direct seeds first**, then **transitive seeds** once #37 decides their `app:` block.
The legacy one-file format, and `category` with it, are removed at the end of phase 2. Jawed's
plan on #46 (2026-10-15), agreed with Cathrine (#46, 2026-10-15); this page is step 0 of it.

**Why.** Today everything that runs reads the legacy format, while the harvester writes v2 (with
per-field provenance and `unverified`) and both formats are kept in step. One format, the one
the harvester writes, removes the double bookkeeping; the adapter keeps `build/` and `verify/`
unchanged while the seeds move, so a v2 build can be compared with a legacy build of the same
seed at the same commit.

## Steps and owners

Phase 1, direct seeds:

| Step | What | Owner | State (2026-10-18) |
|---|---|---|---|
| 0 | This page | Jawed | draft, for Cathrine's review |
| 1 | Merge #42, then #45 (rebased) | Cathrine merges | #42 answered (round 2), #45 approved |
| 2 | The mutation rework PR (`claude/mutation-transforms`) | Jawed | branch pushed; PR after #42 |
| 3 | v2 `mutation.yaml` `forms:` (a justification's form and its per-seed settings) | Jawed | done on `claude/v2-mutation-forms`, stacked on #45 |
| 4 | The v2 loader: adapter `SeedBundle -> Seed`, transitive and direct-provided seeds refused | Cathrine | field list posted on #46; starts after this page |
| 5 | Migrate the direct seeds (`datasets/paper10-direct`, the direct fixtures) | whoever is free (Cathrine offered) | after 4 |
| 6 | Remove `category` | Cathrine | after #45 |

Phase 2, transitive seeds: 7, answer #37 and give v2 the `app:` block and `reach_via`, then
migrate `datasets/paper10`; 8, delete the legacy format (the per-seed `mutations:` lists,
`emit_legacy.py`, `load_seed` as an entry point).

## The adapter (step 4)

Cathrine's field list on #46 (2026-10-15) is the specification: most fields map one to one;
the adapter derives three things:
- `mutations:` from `SeedBundle.justifications` and the profile, with `id = <abbrev>_<form>`
  (`vcniep_dead_guard`) so a v2 build's `mut-<id>` names match a legacy build's; the form and
  its settings come from `forms:` (step 3) when the seed gives them;
- `category` from the CWEs until step 6;
- `sink_recipe_provenance` from `synth.provenance["sink_recipe"]`.

Decided on her gaps:
- `synth.expected_port` becomes optional in `Seed`, and the four places that read it are
  guarded; no port is invented for a non-http seed.
- `v_stat.bandit_rule` becomes optional (v2 has `rule` only for bandit).
- Defaults differ between the formats (http path, content type, V_stat engine): the adapter
  copies what v2 says, so the seeds migrated in step 5 spell these out.
- `library.system_deps` is added to `Library` (v2 has it there; a synthesized direct seed had
  nowhere to put it).
- `cve.location.symbol`, read nowhere, is filled with the name part of `fq_call` until step 8.
- **A direct provided app** (`consumer: provided`, `transitive: false`, like the real-app work
  on MegaTTS3) **is refused in phase 1**, with the transitive seeds: #37 decides the `app:`
  shape for both.
- Gates: `SeedBundle.buildable` (unverified fields, disputed, no date, undecided profile) plus
  `library_reach_missing`, as for a legacy seed.

## The paper set

- **ply (CVE-2025-56005) is dropped from the paper set** (Jawed, 2026-10-18). CVE.org and NVD
  tag the CVE `disputed` (the record notes a third party asking for rejection), there is no
  fixed release, and the harvester now excludes a disputed CVE (#47). No special rule: a
  disputed CVE is not built. Its seeds leave `datasets/paper10` and `datasets/paper10-direct`,
  and the v2 reference fixture (`tests/fixtures/seeds_v2/ply-cve-2025-56005`) needs another CVE.

## Not decided here
- Who does step 5.
- Which CVE replaces ply as the v2 reference fixture.
- The phase-2 shape of `app:` and `reach_via` (#37).

## See also
- [[2026-10-05-schema-v2-alignment]], [[2026-10-05-mutation-profiles]] (`forms:`, the profile)
- `handoff/2026-10-15-v2-migration.md`, issue #46
