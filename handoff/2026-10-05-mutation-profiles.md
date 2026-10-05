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
- Branch created from `main` at 05e1120 (after PR #27).

## Next steps
- Stage 1 (this branch): `resources/mutation_profiles.yaml`, a loader that checks it, and the
  mutation dispatch reading it. No behaviour change: a test proves every seed gets the same
  transformers as with `category`.
- Stage 2 (later, after `claude/synth-targets` and the #13 split are merged): remove `category`
  from the seed models, the 25 seed files, `build/run.py`, `verify/boundary.py`, the RQ1 report,
  schema v2 and the harvester.
- A proposal page for a literal `vulnerable_code_not_present` in Python (the vulnerable code
  removed from the installed library), with a small PyYAML experiment.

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
