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
- Branch from `main` at 05e1120 (after PR #27). Pushed (cac480a). **No PR yet.**
- **Stage 1 done (e1842d1):** `resources/mutation_profiles.yaml` (Jawed's format from #16),
  `spec/profiles.py` (loader and checks), and `build/mutate.py` dispatching through it. No
  behaviour change: `tests/unit/test_mutation_profiles.py` checks that each of the 25 seed files
  gets the transformers its `category` gave. `make test-slow` on fresh images: 228 passed.
- **Stripped-library experiment done:** `wiki/suggestions/literal-vcnp-stripped-library.md`, raw
  script and output in `wiki/raw/2026-10-05-vcnp-strip-experiment/`. Removing PyYAML's vulnerable
  constructor and its registration stops the CVE's exploit and keeps the library working;
  removing function definitions alone breaks import. A proposal, not a decision.
- **Fixed-version check of all ten `paper10-direct` affected samples done:**
  `wiki/sources/2026-10-05-fixed-version-check.md`, raw script and output in
  `wiki/raw/2026-10-05-fixed-version-check/`. Each sample's own app and PoC, re-run with only the
  library pin changed:
  - stop firing on the fixed release (good): banks, giskard-agents, ai-prompter (0.4.0);
  - **still fire, clearly wrong:** PyYAML (the app uses `Loader=yaml.Loader`, unsafe by design;
    the CVE is `FullLoader`), utcp-cli (the app never calls the library; it re-implements the
    shell call);
  - **still fire, not explained:** PyJWT (2.13.0 and 2.15.1), monai (1.5.1);
  - no conclusion: terminal-controller (no fix named anywhere); not testable: ply, snorkel (no
    later release).
  Exploratory script, not a `vexds` command: none of it may go into the paper as is.
  **Cathrine has not told Jawed or Mohannad yet.**
- Wiki: `decisions/2026-10-05-mutation-profiles.md`, the suggestion page, the source page, index
  and log.

## Next steps
- **Tell Jawed and Mohannad about the fixed-version results** (draft the message for Cathrine).
  Optionally first examine PyJWT and monai: read each fix commit and see whether the seed's
  function is the one it changes.
- Open the PR for stage 1 (show Cathrine the description first). It touches `build/mutate.py`
  only in the registry block and `_lookup_transform`.
- Stage 2 (after `claude/synth-targets` and the #13 split are merged): remove `category` from the
  seed models, the 25 seed files, `build/run.py`, `verify/boundary.py`, the RQ1 report, schema v2
  and the harvester; delete `resources/cwe_categories.yaml`.
- Decide with the team: the CWE-94 / CWE-1336 (template injection) profile; whether to adopt the
  literal VCNP and relabel today's safe-swap samples; running the same check on the transitive
  dataset (`datasets/paper10`); turning the check into a `vexds` command (it is P6's
  fixed-version check, which Jawed agreed to add).
- Update #16's text: remove its "SYNTH prompts" task (the P15 guard), point to the profile file.
- Mohannad's paper ("Demystifying LLM Supply C…", full title not yet known): run its CVE list
  through `vexds seed harvest` and report how many are PyPI, their profile, and how many are
  eligible. Not started.

## All of Cathrine's open work on 2026-10-05

| Branch | PR | State | Handoff (on that branch) |
|---|---|---|---|
| `claude/seed-harvester` | #27 **merged** 2026-10-05 | done; follow-ups are issue #30 | `2026-09-29-seed-harvester.md` (on `main`; archive once #30 and the recipe work have their own handoffs) |
| `claude/resolve-sandbox` | #32, base `main`, mergeable | #28 done; waits for review | `2026-10-04-resolve-sandbox.md` |
| `claude/issue-migration` | #31, base `main`, mergeable | docs only; waits for review | archived in the PR |
| `claude/cwe-labels` | #26, base `main`, mergeable | rebased 2026-10-05; needs one more rebase after Jawed's synth PR (the prompt line moves to his `build/prompt.py`) | `2026-10-01-cwe-labels.md` |
| `claude/safe-alternatives` | #29, base `main`, mergeable | rebased 2026-10-05; merges after Jawed's synth PR | `2026-10-01-safe-alternatives.md` |
| `claude/v2-align` | none (held) | schema v2 alignment (P4, P5, P7, P8) and the harvester's own Sonnet deployment (P12); rebased on `main`; PR after Jawed's synth PR | `2026-10-05-v2-align.md`, which also has the P1-P18 table and Jawed's merge flow |
| `claude/mutation-profiles` | none yet | this file | this file |

Local only: `backup/cwe-labels-before-rebase`, `backup/safe-alternatives-before-rebase`,
`backup/v2-align-before-rebase` (pre-rebase states; delete once the PRs are checked), and
`claude/exploit-kinds` (abandoned; delete after #26 merges).

`.env` (git-ignored) now has the harvester's own deployment: `VEXDS_RECON_FOUNDRY_RESOURCE`,
`VEXDS_RECON_FOUNDRY_API_KEY`, `VEXDS_RECON_MODEL=claude-sonnet-4-6-cyberxpert`. The code that
reads them is only on `claude/v2-align`.

Waiting on Jawed: review of #26, #29, #31, #32; his transitive live run (3 seeds); his
synth-targets PR; his PR #24 (now conflicting with `main`); a meeting on P15's order with the
#13 split. Waiting on Mohannad: the template-injection profile on #16.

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

## Update, 2026-10-11

- Rebased onto `main` after #33 (backup, local only: `backup/mutation-profiles-before-rebase`).
- Agreed on #16 today: the justification definitions (Jawed's table; IMAE none for
  `unsafe_parser`, Jawed looking for a bypass-proof check) and Mohannad's CWE mapping.
- Done here: `wiki/decisions/2026-10-11-justification-definitions.md`; the mapping in
  `mutation_profiles.yaml` (1336 and 502 -> unsafe_parser; 915, 23, 35, 79, 90 ->
  sanitizable_input; 77, 91, 94, 918 -> per_seed); `Seed.mutation_profile` (optional) used by the
  dispatch. No built sample changes: per-seed CWEs fall back to `category` until stage 2.
- **Not done, needs the team:** the relabel (safe-API swap -> VCNIEP) touches V_spec, the writer's
  witness rule, the re-labelers and the seed files; and the VCNP strip transformer. Proposed as an
  issue (draft shown to Cathrine 2026-10-11).
- Waiting on Mohannad: CWE-94 vs CWE-1336 for the three template-injection seeds (#16, #10). If the
  seeds switch to 1336, they need no `mutation_profile`.
