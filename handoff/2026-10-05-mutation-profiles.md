---
topic: mutation profiles: CWE -> profile -> valid mutations (#16)
status: in-progress
owner: claude (with Cathrine)
created: 2026-10-05
branch: claude/mutation-profiles
---

## Goal
Issue #16: replace `category` (`taint_style` / `deserialization`) by named mutation profiles. A
CWE maps to a profile; a profile says, for each of the five justifications, which transformer
applies or why none does. File format: Jawed's comment on #16 (2026-10-05), from Cathrine's
proposal there (2026-10-01). Jawed asked Cathrine to start this on a new branch (2026-10-05).

## Current state (what is done, what is verified)
- Branch created from `main` at 05e1120 (after PR #27). Pushed; no PR yet.
- **Stage 1 done (e1842d1):** `resources/mutation_profiles.yaml` (Jawed's format),
  `spec/profiles.py` (loader and checks), and `build/mutate.py` dispatching through it. No
  behaviour change: `tests/unit/test_mutation_profiles.py` checks that each of the 25 seed files
  gets the transformers its `category` gave. `make test-slow` on fresh images: 228 passed.
- **Stripped-library experiment done:** `wiki/suggestions/literal-vcnp-stripped-library.md`, raw
  script and output in `wiki/raw/2026-10-05-vcnp-strip-experiment/`. Removing PyYAML's vulnerable
  constructor and its registration stops the CVE's exploit and keeps the library working.
- **Finding to raise with Jawed and Mohannad:** the paper's PyYAML sample
  (`yaml.load(body, Loader=yaml.Loader)` + `python/object/apply`) also fires on the fixed 6.0.1,
  so it does not exercise CVE-2020-14343 (which is `FullLoader` + `python/object/new`). Only
  PyYAML was checked; the other nine seeds were not.
- Wiki: `decisions/2026-10-05-mutation-profiles.md`, the suggestion page, index and log.

## Next steps
- Open the PR for stage 1 (show Cathrine the draft first). It touches `build/mutate.py` only in
  the registry block and `_lookup_transform`.
- Stage 2 (after `claude/synth-targets` and the #13 split are merged): remove `category` from the
  seed models, the 25 seed files, `build/run.py`, `verify/boundary.py`, the RQ1 report, schema v2
  and the harvester; delete `resources/cwe_categories.yaml`.
- Decide with the team: CWE-94 / CWE-1336 (template injection) profile; whether to adopt the
  literal VCNP and relabel today's safe-swap samples; whether to run the fixed-version check on
  the other nine paper seeds now.
- Update #16's text: remove its "SYNTH prompts" task (the P15 guard), and point to the profile file.

## Gotchas / do not repeat
- Guard from the alignment review (P15): **no change to SYNTH's prompts.** Do not touch
  `build/synth.py`, `build/synth_transitive.py` or (after his merge) `build/prompt.py` and
  `tests/fixtures/golden_prompts/`.
- `build/mutate.py` is also the target of Jawed's #13 split and of a new mutator from his
  real-app work (F08). Keep the edit there to the registry block and `_lookup_transform`.
- `spec/v2.py` imports `_REGISTRY` from `build/mutate.py`: keep that name importable.

## Relevant wiki pages and files
- Issue #16 and its comments; `handoff/2026-10-01-align-with-cathrine.md` P15 (branch
  `claude/align-with-cathrine`).
- `src/vexds/build/mutate.py`, `src/vexds/resources/cwe_categories.yaml`, `xi_cwe.yaml`
