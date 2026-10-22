---
topic: build from seed schema v2, then remove the legacy seed format
status: in-progress
owner: claude (with Jawed); step 4 and 6 Cathrine
created: 2026-10-15
branch: claude/v2-migration
issue: https://github.com/qcri/vex-ds/issues/46
---

## Goal
Tracked on #46.

`vexds build` reads seed schema v2 (four files per seed), the 20 dataset seeds are v2, and the
legacy one-file format (`spec/models.py` `Seed`) is gone, together with `category`. These are the
last two tasks of #12 ("implement the loader", "migrate the existing seeds") and the rest of
stage 2 of #16.

**Two phases (Jawed, 2026-10-15): direct seeds first, transitive later.**
- Phase 1, steps 0-6: v2 and the new mutations for **direct** seeds (`datasets/paper10-direct`,
  the direct fixtures). They need no `app:` block and no `reach_via`.
- Phase 2, steps 7-8: **transitive** seeds (`datasets/paper10`) once phase 1 is merged, starting
  with #37's questions. Until then the transitive seeds stay in the legacy format, so the legacy
  format itself is deleted only at the end of phase 2.

## Update, 2026-10-18
- Agreed on #46 (Cathrine, 2026-10-15): she takes step 4 (the loader, adapter option (a)) and step
  6 (removing `category`); step 3 is ours and **done** (`forms:` in v2 `mutation.yaml`,
  `claude/v2-mutation-forms`, stacked on #45); step 5 whoever is free. Her field-by-field list for
  the adapter is on #46.
- Step 0: `wiki/decisions/2026-10-18-v2-migration.md` (draft, for her review). It takes her field
  list as the specification and her gap fixes; direct provided apps are refused in phase 1
  (her point 8); **ply (CVE-2025-56005) is dropped from the paper set** (Jawed, 2026-10-18; tagged
  disputed on CVE.org and NVD, no fixed release).
- VCNP is now the dummy function (2026-10-18), not the patch flow: `forms:` carries
  `dummy_targets`. The VCNP components are on `claude/mutation-transforms` (`75ed497`).
- Open: who does step 5; which CVE replaces ply as the v2 reference fixture
  (`tests/fixtures/seeds_v2/ply-cve-2025-56005`); removing ply's seeds from `datasets/paper10*`.

## Current state (2026-10-15, main at `bc66b6c`)

Everything that runs reads the legacy format. v2 is only written and validated.

| | Legacy | v2 |
|---|---|---|
| Model | `spec/models.py` `Seed`, `load_seed` | `spec/v2.py` `SeedBundle.load` |
| Files | `seeds/<id>.yaml`, one per seed | `<id>/seed.yaml synth.yaml verification.yaml mutation.yaml` |
| Written by | hand, and the harvester (`harvest/emit_legacy.py`) | the harvester only (`harvest/emit_v2.py`) |
| Read by | `vexds build` (`build/run.py:676`), `vexds synth` (`build/synth_cmd.py:62`), `cli/__init__.py:73` | `vexds seed validate` only |
| Seeds | all 20: `datasets/paper10/spec/seeds/`, `datasets/paper10-direct/spec/seeds/`; `tests/fixtures/seeds/` | one reference: `tests/fixtures/seeds_v2/ply-cve-2025-56005/` |
| Which mutations | a `mutations:` list per seed (`id`, `target_justification`, optional `form`) | `mutation.yaml`: omitted = every built form of the profile, minus `skip` |
| Profile | `category` (required) + optional `mutation_profile`, then `legacy_category` in `mutation_profiles.yaml` | `mutation_profile`, else from `advisory.cwe` (PR #45) |
| Provenance | none per field | per field; `unverified` decides `buildable` |

Both formats dispatch mutations the same way, through `resources/mutation_profiles.yaml`
(`spec/profiles.py`, `build/mutate.py:1049` `_lookup_transform`).

In flight:
- PR #45 (Cathrine): v2 drops `category` for the mutation profile. It leaves legacy `Seed.category`
  until #42 merges.
- PR #42 (Jawed, code pass): touches the legacy `Seed` (seed format clean-up).
- The mutation rework (Jawed, `claude/mutation-transforms`, pushed `ff01362`, no PR yet): builds on
  #42. See the next section.
- PR #43 and PR #45 conflict in `harvest/emit_v2.py`; the second to merge rebases.

## The mutation rework is part of this

The rework on `claude/mutation-transforms` (#16, #38; pages `wiki/concepts/mutations.md` and
`mutation-*.md` on that branch) changes what a seed must say about mutations.

| Form | What it needs | Where that lives | v2 change needed |
|---|---|---|---|
| CNP `uninstall_from_image` (built on the branch) | a second image without the library | the build | none: once its status is `built`, v2 seeds get CNP by default |
| VCNIEP `dead_guard` (built) | the sink location | `seed.yaml` `sink` | none |
| VCCA `constant_arg` (built: the parent's harmless-input value) | the value the parent's benign run passed to the sink | captured at build time (D5 probe), not a seed field | none |
| IMAE `check_before_call` (planned, waits for Mohannad on #16) | a check pattern per CWE + values from the benign request | `resources/xi_cwe.yaml` + build time | none in the seed; `xi_cwe.yaml` grows |
| VCNP `dummy_function` (planned; a test, Jawed 2026-10-18) | **per seed, the functions the CVE's upstream fix changes** (file, function, the error the dummy raises), read once from the fix diff and checked by a person | **the seed's v2 `mutation.yaml`** (Jawed, 2026-10-18) | **yes**: `MutationFile` has only `justifications` and `skip` |

VCNP is the **dummy function** (Jawed, 2026-10-18, a test; `wiki/concepts/mutation-vcnp.md` on
`claude/mutation-transforms`, "Current: the dummy function"). It replaced the patch flow of
2026-10-14/15: every function the CVE's upstream fix changes becomes, in the mutant's image, a
dummy that raises the library's own error. No upstream fix, no VCNP for now (ply, snorkel,
terminal-controller). So:
- v2 `mutation.yaml` gets a per-justification block, the form plus its settings. For VCNP:
  ```yaml
  - target_justification: vulnerable_code_not_present
    form: dummy_function
    dummy_targets:                      # from the utcp-cli 1.1.2 fix
      - file: utcp_cli/cli_communication_protocol.py
        function: CliCommunicationProtocol._substitute_utcp_args
        raises: RuntimeError
  ```
- "Omitted = every built form" then needs one more rule: a form that needs per-seed data
  (`dummy_targets`) is skipped, with that reason, when the seed has none.
- The adapter in step 4 maps that block onto `MutationSpec` (`form`, plus its settings).
- The legacy seeds' `mutations:` entries for retired forms (e.g. pyyaml's `vcnp_remove_yaml_load`,
  the swap) are already skipped on main. Migration drops them, since v2 derives the list.

## Next steps (proposed order; each can be its own PR)

0. **Decision page** in `wiki/decisions/`: build reads v2 and the legacy format goes
   (AGENTS.md: no code move without one), including the two phases. Settle who owns 3, 4 and 5.
1. **Merge #42, then #45.**
2. **Open and merge the mutation rework PR** (`claude/mutation-transforms`: CNP, VCCA benign value,
   dead guard fixes). VCNP and IMAE follow once Mohannad answers on #16.
3. **v2 `mutation.yaml`:** the per-justification block (form + settings; VCNP's `dummy_targets`,
   above) and the "needs per-seed data" rule. Also move the harvester's IMAE `skip` check into
   `SeedBundle.justifications` (#45 review). The VCNP transformer, its two probes and V_spec are
   built and unit-tested first on `claude/mutation-transforms`; running VCNP end to end needs
   step 4.
4. **A v2 loader for `vexds build`.**
   - First, list every `Seed` field that `build/`, `verify/` and `sandbox/` read and that v2 has no
     field for. Known so far, from `wiki/decisions/2026-10-05-schema-v2-alignment.md`
     ("Not done here"):
     - per-seed ports and paths in `app.launch` (paper seeds: 8200-8236 and `/parse`; harvester:
       8000 and `/`);
     - one provenance shape (P11);
     - `library_reach_function`: Cathrine on #12 (2026-10-14) would keep a seed without it valid
       but not buildable.
   - Then choose how build gets a v2 seed:
     - (a) an adapter `SeedBundle -> Seed`, so `run.py` and `verify/` do not change; the
       `mutations:` list is made from `SeedBundle.justifications` (one entry per justification,
       its form and settings from the step-3 block if there is one, else the profile's first built form);
     - (b) build reads `SeedBundle` directly.
     - (a) is smaller and lets both formats run side by side while the seeds move.
   - `vexds build --seeds` / `--seeds-dir` take v2 seed directories as well as `.yaml` files (legacy).
   - Phase 1 only: a v2 seed with `synth.transitive: true` is refused with a message pointing to
     phase 2 (#37); transitive seeds keep building from their legacy files.
5. **Migrate the direct seeds.** Re-harvest the 10 CVEs of `datasets/paper10-direct` as v2, then
   set by hand what the harvester cannot know. From #45: the profile for pyjwt (CWE-918), pyyaml
   (CWE-20 only) and terminal-controller (CWE-77); ai-prompter has no advisory naming its package.
   Then the direct seeds in `tests/fixtures/seeds/`. Check that a v2 build gives the same samples
   as the legacy build of the same seed at the same commit (#12). Not against the old dataset:
   the mutation rework changes the samples on purpose.
6. **Remove `category`**, once 4 and 5 are merged. This can go in phase 1, from the legacy
   transitive seeds too (set `mutation_profile` on the transitive pyjwt seed first, see Gotchas):
     - `spec/models.py` and the seed files;
     - the `build/run.py` metrics (`"category"` in `metrics.json`, the log line);
     - `verify/boundary.py` `CATEGORY_BY_CWE`;
     - the RQ1 report grouping (`evaluate/metrics/rq1.py`);
     - `harvest/classify.py`'s category;
     - `legacy_category:` in `mutation_profiles.yaml`;
     - delete `resources/cwe_categories.yaml`.

Phase 2 (transitive), after phase 1 is merged:

7. **Transitive seeds in v2.** Answer #37's three questions (the framework and its version in the
   lock; what `reach_via` holds before the wrapper exists; resolving the pins at harvest time),
   then give v2 the `app:` block and `reach_via`, have the harvester write them (#37), and migrate
   `datasets/paper10` and the transitive fixtures the same way as step 5.
8. **Delete the legacy format**, once 7 is merged:
   - the per-seed `mutations:` lists;
   - `harvest/emit_legacy.py` and `vexds harvest --format legacy|both`;
   - `load_seed` as an entry point (or keep `Seed` only as the adapter's internal target);
   - later: the code of the retired forms (`_apply_remove`, `_apply_component_absent`) once no
     profile names them.

`make test-slow` on fresh images after each code step.

## Gotchas / do not repeat
- **`resources/xi_cwe.yaml` stays.** It is not legacy. `insert_sanitizer` (`build/mutate.py:711`),
  V_spec's IMAE check (`verify/spec.py:443, 758`) and the harvester's IMAE `skip`
  (`harvest/emit_v2.py:45`) read it. The planned IMAE form `check_before_call` adds a `pattern`
  per CWE to it (WIP on our side). Only `resources/cwe_categories.yaml` goes.
- **pyjwt still gets its profile from `category`.** Its CWE-918 is `per_seed` and neither pyjwt
  seed (direct, transitive) sets `mutation_profile`, so `legacy_category` gives
  `sanitizable_input`. Set `mutation_profile` (a decision: CWE-918 is sanitizable only when the
  legitimate hosts are a fixed set) before removing `category` or `legacy_category`. Every other
  paper seed gets its profile from its CWEs or already sets `mutation_profile` (CWE-94 seeds).
- A profile set by hand in a v2 seed does not get the harvester's IMAE `skip` (#45 review). Moving
  that check into `SeedBundle.justifications` fixes it for migrated seeds too.
- `vexds build` refuses an existing `--out`. Compare rebuilds in a fresh directory.

## Relevant wiki pages and files
- `wiki/decisions/2026-10-05-schema-v2-alignment.md`: the v2 format and what it still lacks
- `wiki/decisions/2026-10-05-mutation-profiles.md`: section "Stage 2 (not done)"
- `wiki/decisions/2026-09-29-seed-harvester.md`: why the harvester writes both formats
- `src/vexds/spec/models.py`, `src/vexds/spec/v2.py`, `src/vexds/spec/profiles.py`
- `src/vexds/build/run.py`, `src/vexds/build/mutate.py`, `src/vexds/harvest/emit_*.py`
- On `claude/mutation-transforms`: `wiki/concepts/mutations.md` (decisions D1-D9),
  `wiki/concepts/mutation-vcnp.md` ("Current: the dummy function"; the patch flow and the strip are history),
  `handoff/2026-10-12-mutation-transforms.md`
- Issues #12 (schema), #16 (mutation rework), #37 (transitive `app:` block); PRs #42, #43, #45
