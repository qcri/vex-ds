---
title: Paper-10 transitive rerun with LLM synthesis (v4, Opus 4.6)
type: source
status: stable
sources: [../../datasets/paper10/build.log, ../../datasets/paper10/rq1_metrics.json, ../../datasets/paper10/vexds.db]
updated: 2026-09-28
updated_by: claude
---

First full build on the v4 `src/vexds` layout: the 10 transitive seeds of the paper, with
the apps generated fresh by the pipeline. Build and DB only (no relabel, no NAT).
**It ran to completion with no crash, but produced 84 samples versus the paper's 117.**

## How it was run

- Spec (committed with the dataset): `datasets/paper10/spec/seeds/` holds the 10 `*_transitive.yaml` seeds
  from v3 `seeds/`; `spec/locks/<cve>/requirements.lock` holds their pinned dependency closures
  (from v3 `apps/transitive/<cve>/`, identical to the lockfiles the paper's run used). No app code.
- `vexds build --seeds-dir datasets/paper10/spec/seeds --synthesize --out datasets/paper10`
- Synth backend: Claude `claude-opus-4-6` via Azure AI Foundry (`ANTHROPIC_FOUNDRY_*`,
  `VEXDS_ANTHROPIC_MODEL`). Retry budget 5. Images `*-v0-2-0`.
- Wall time 100 min; synth cost **$0.72** (25.5k prompt / 23.7k completion tokens at the
  Opus 4.6 list price, $5/$25 per million tokens). `rq1_metrics.json` records $2.16 because
  the build priced tokens at the old $15/$75 placeholder (`cost_rate` in that file);
  the default is now $5/$25 (see [[2026-09-27-src-layout]], follow-up fixes).

## Result per seed

| Seed | Samples | Paper | Outcome |
|---|---|---|---|
| ai-prompter | 12 | 12 | clean |
| giskard-agents | 12 | 12 | clean |
| monai | 12 | 12 | clean |
| pyjwt | 12 | 12 | clean |
| pyyaml | 12 | 12 | clean |
| snorkel | 12 | 12 | clean |
| terminal-controller | 9 | 12 | VCNP mutation skipped |
| utcp-cli | 3 | 12 | all 3 mutations skipped |
| banks | 0 | 12 | image build fails |
| ply | 0 | 9 | 5/5 synth attempts rejected |
| **total** | **84** | **117** | |

Every mutation that was applied was admitted (Y_mut = 1.0), every obfuscation preserved its
label (Y_obf = 1.0), and there were no `under_investigation` disagreements. Y_synth = 0.44
(18 attempts for 8 admitted seeds).

## Failure causes

- **banks: environment.** Its lockfile pins `litellm==1.51.1`, which PyPI no longer serves
  (JSON API: Not Found). The closure image cannot be built, so no attempt reached verification.
  Fails the same way every time. Options: bump litellm (changes the paper's environment), or
  recover the 1.51.1 wheel from v3's cached `vexds-cve:app_banks_*_py3_11` image.
- **ply: rejected by the gate.** Each generated closure built and ran, but was not admitted.
  Which role (V_spec / V_stat / V_dyn) rejects it was not diagnosed yet.
- **utcp-cli: LLM variance.** The generated wrapper calls the library in a shape the mutators do
  not match: "no call_tool call sites found in wrapper tool_gateway/__init__.py". The paper's
  closure for this seed yielded all 3 mutants.
- **terminal-controller: seed or code drift.** VCNP was skipped because the seed declares no
  `location.safe_alternatives`, which VCNP requires. The paper's July run did produce this
  mutant, so the seed or the mutation code changed in v3 after the paper. Check before
  comparing numbers with the paper.

## Mutation coverage of this run

Only VCNP, VCNIEP and VCCNBCA ran: the 10 seeds declare exactly those three. IMAE and CNP are
implemented (v3 commit 089b15e, carried into v4 `build/mutate.py`) but no seed declares them.
Known limits from `raw/v3-docs/NOTE-new-mutations-status.md`: IMAE applies to 1 of 10 seeds by
design (it refuses when the mitigation collapses into VCNP); CNP must not ship until V_dyn gets a
per-mutant image, because the shared per-seed image still contains the library.

## Where it is

Committed to the repo (a `.gitignore` exception; the Foundry hostname in `build.log` is redacted): `datasets/paper10/` with `vexds.db`, `rq1_metrics.json`,
`build.log`, and one folder per seed in the lineage layout of [[2026-09-28-dataset-layout]]
(`synth/code/` = the generated closure, one `<lineage>/sample.json` per sample). Built in
the 0.2 layout (`_app/`, `vexds-*.json`, `programs/`) and converted with `vexds migrate-layout`
on 2026-09-28; banks' and ply's last rejected attempt is now `rejected/attempt-4/`.

## See also
- [[2026-09-27-src-layout]]
- [[mutation-coverage]] - worth a concept page: which justification each mutator covers and its limits
