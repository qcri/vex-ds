---
title: vexds build reads seed schema v2, direct seeds first; the legacy format goes at the end
type: decision
status: draft
sources: [../../handoff/2026-10-15-v2-migration.md, ../../src/vexds/spec/v2.py, ../../src/vexds/spec/models.py, ../../src/vexds/build/run.py]
updated: 2026-10-26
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

| Step | What | Owner | State (2026-10-20) |
|---|---|---|---|
| 0 | This page | Jawed | Cathrine's review 2026-10-20: four edits, made |
| 1 | Merge #42, then #45 (rebased) | Cathrine merges | done: #42 and #45 merged 2026-10-20 (#47 too) |
| 2 | The mutation rework PR (`claude/mutation-transforms`) | Jawed | branch pushed; PR next, #42 is in |
| 3 | v2 `mutation.yaml` `forms:` (a justification's form and its per-seed settings) | Jawed | **dropped** (2026-10-26): every justification has one form now, and VCNP's per-seed data lives in `seed.yaml` (`sink.vulnerable_functions`, #57). `forms:` comes back only if a justification gets a second built form; `claude/v2-mutation-forms` is closed unmerged |
| 4 | The v2 loader: adapter `SeedBundle -> Seed`, transitive and direct-provided seeds refused | Cathrine | done: #58 merged 2026-10-22 (`load_seed` takes a v2 directory); follow-ups below |
| 5 | Migrate the direct seeds (`datasets/paper10-direct`, the direct fixtures) | whoever is free (Cathrine offered) | after 4. Carry over `sink.vulnerable_functions`; the jinja2 seeds (banks, ai-prompter, giskard-agents) get `skip: {vulnerable_code_not_present: "the flaw is a setting: removing it is the fix (fixed), decision 2026-10-25-vcnp-vulnerable-functions"}` |
| 6 | Remove `category` | Cathrine | after 4 and 5; first, both pyjwt seeds (direct and transitive, CWE-918) set `mutation_profile`, since they still get their profile from `category` (`legacy_category`) |

Phase 2, transitive seeds: 7, answer #37 and give v2 the `app:` block and `reach_via`, then
migrate `datasets/paper10`; 8, delete the legacy format (the per-seed `mutations:` lists,
`emit_legacy.py`, `load_seed` as an entry point).

## The adapter (step 4)

Cathrine's field list on #46 (2026-10-15) is the specification: most fields map one to one;
the adapter derives three things:
- `mutations:` from `SeedBundle.justifications` and the profile, with `id = <abbrev>_<form>`
  (`vcniep_dead_guard`) so a v2 build's `mut-<id>` names match a legacy build's; the form and
  its settings come from `forms:` (step 3) when the seed gives them;
- `category` from the profile (the inverse of `legacy_category`) until step 6, not from the CWEs:
  the two disagree on CWE-915, and mutate maps category back to the profile (#58);
- `sink_recipe_provenance` from `synth.provenance["sink_recipe"]`.

Decided on her gaps:
- `synth.expected_port` becomes optional in `Seed`, and the four places that read it are
  guarded; no port is invented for a non-http seed. **Not in #58:** those places are in #57's
  files, so until #57 merges a non-http v2 seed is refused with that reason.
- `v_stat.bandit_rule` becomes optional (v2 has `rule` only for bandit), **except for the bandit
  engine**, which still requires it in both formats (#58 review: `engine` defaults to bandit, so a
  legacy `v_stat: {}` would otherwise load with no rule).
- Defaults differ between the formats (http path, content type, V_stat engine): the adapter
  copies what v2 says, so the seeds migrated in step 5 spell these out.
- `library.system_deps` is added to `Library` (v2 has it there; a synthesized direct seed had
  nowhere to put it). **Not in #58** (the sandbox reads it in #57's files): a v2 seed with
  `system_deps` is refused until #57 merges.
- `cve.location.symbol`, read nowhere, is filled with the name part of `fq_call` until step 8.
- **A direct provided app** (`consumer: provided`, `transitive: false`, like the real-app work
  on MegaTTS3) **is refused in phase 1**, with the transitive seeds: #37 decides the `app:`
  shape for both.
- Gates: `SeedBundle.buildable` (unverified fields, disputed, no date, undecided profile) plus
  `library_reach_missing`, as for a legacy seed.
- `forms:` (step 3) is not read yet: the adapter takes the profile's first built form until step 3
  wires a seed's choice in (`form_for(profile, j, form=...)`).
- **A skipped justification's reason is not carried into the build.** A legacy seed's manifest
  lists `skipped: <reason>` (`build/run.py`); a v2 seed's `mutation.yaml` `skip:` keeps the reason,
  but the adapted `Seed` has no mutation for it and the build records nothing. Read it from
  `mutation.yaml`; carrying it into the manifest needs `run.py` (after #57).
- A v2 seed's single file passed where a seed is expected (`seed.yaml` instead of its directory)
  is refused with that hint, not with the legacy model's missing fields.

Follow-ups after #57 merges (#58 review), done 2026-10-26 (`claude/v2-loader-followups-2`):
`vexds build --seeds`/`--seeds-dir` take v2 seed directories and the help says so (`vexds run` is
the NAT runner and takes no seed); the port is optional, so a stdin/argv/file/env seed adapts
(`synth.expected_port` is required only for HTTP); V_stat records the engine's own rule
(`stat.rule_label`) instead of `bandit_rule`, which was null for semgrep/codeql seeds. All 28 seeds
in the repo load byte-identically before and after. Still open:
- `system_deps` for a synthesized seed: an apt layer in the per-CVE image, after #67 (its check
  helper).
- A declared skip's reason (`mutation.yaml` `skip:`) in the build's records: the per-mutation
  records feed the report's counts, so where it goes is a decision first.
- With the ply drop: the v2-vs-legacy test moves to monai.

## The paper set

- **ply (CVE-2025-56005) is dropped from the paper set** (Jawed, 2026-10-18). CVE.org and NVD
  tag the CVE `disputed` (the record notes a third party asking for rejection), there is no
  fixed release, and the harvester now excludes a disputed CVE (#47). No special rule: a
  disputed CVE is not built.
- **What dropping ply touches** (Cathrine, 2026-10-20): 35 files under `datasets/paper10*`, 4
  golden prompts and `MANIFEST.json`, the v2 reference fixture
  (`tests/fixtures/seeds_v2/ply-cve-2025-56005`), and three tests (`test_seed_v2_example`,
  `test_fixed_run`, `test_harvest`). Cathrine does it in one PR with the seed clean-up of #52
  (point 4), after this page merges. `paper/tables/` has nothing generated yet, so no paper
  number changes.
- **The replacement v2 reference fixture: monai** (CVE-2025-58757; Cathrine, 2026-10-20), once
  its #34 sink change (`pickle_operations`, `f9f81b0` on `claude/mutation-transforms`) lands with
  the mutation PR. CWE-502 decides its profile, and its fix (1.5.1) is advisory-named. Two
  things to know: 1.5.1 deletes `pickle_operations`, so monai's fixed run reads "unavailable";
  and a build needs a verified sink recipe (#54: 0 of 15 admitted on 2026-10-20 without one).
  The fixture is read offline, so neither blocks it. pyyaml would carry two exceptions
  (CWE-20 needs `mutation_profile`; the fixed run on 6.0.1, #52).

## Not decided here
- Who does step 5.
- The phase-2 shape of `app:` and `reach_via` (#37).

## See also
- [[2026-10-05-schema-v2-alignment]], [[2026-10-05-mutation-profiles]] (`forms:`, the profile)
- `handoff/2026-10-15-v2-migration.md`, issue #46
