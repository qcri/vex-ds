---
title: Paper-10 direct-import rerun with LLM synthesis (v4, Opus 4.6)
type: source
status: stable
sources: [../../datasets/paper10-direct/build.log, ../../datasets/paper10-direct/rq1_metrics.json, ../../datasets/paper10-direct/vexds.db]
updated: 2026-09-28
updated_by: claude
---

The direct-import counterpart of [[2026-09-27-paper10-synth-rerun]]: the 10 paper CVEs built from
their non-transitive seeds (the app calls the vulnerable library itself, no wrapper). Build and
DB only. **Ran cleanly: 112 samples, 108 admitted, 4 disagreements, no crash.**

## How it was run

- Spec: `datasets/paper10-direct/spec/seeds/` holds the 10 direct seeds from v3 `seeds/` (no `app:`
  block, no lockfile: the sandbox installs the pinned library and pip resolves its dependencies).
- `vexds build --seeds-dir datasets/paper10-direct/spec/seeds --out datasets/paper10-direct`
  (direct seeds always synthesize a single-file `app.py`).
- Claude `claude-opus-4-6` via Azure AI Foundry. 44 min wall time, synth cost **$0.21**
  (9.1k prompt / 6.4k completion tokens at $5/$25 per million). `rq1_metrics.json` records
  $0.62, priced at the old $15/$75 placeholder.

## Result per seed

| Seed | Samples | Note |
|---|---|---|
| giskard-agents, monai, ply, pyyaml, snorkel, terminal-controller, utcp-cli | 12 each | clean |
| ai-prompter, banks | 8 each | clean; only `rename_locals` applies (no `alias_imports`) |
| pyjwt | 12 | 8 admitted + 4 `under_investigation` |
| **total** | **112** | 108 admitted |

Y_synth 1.0 (10 attempts), Y_mut 1.0 (30 applied), Y_obf 0.94, disagreement rate d = 3.6%.

## The pyjwt disagreements

All 4 are `alias_imports` variants (of the affected sample and of each of the 3 mutants). V_spec
and V_stat pass, V_dyn fails in every case, i.e. the aliased program does not behave like its
parent. Most likely the aliasing breaks the pyjwt app at runtime; the obfuscation check correctly
refused to inherit the label. Not yet inspected in detail.

## Compared with the transitive run

- banks and ply build here (0 samples in the transitive run): banks' dead `litellm==1.51.1` pin
  only exists in the transitive lockfile; ply's rejections were specific to the P->M->L shape.
- terminal-controller gets its VCNP mutant here, so the *transitive* seed file is missing
  `location.safe_alternatives`. The mutation code is fine.
- utcp-cli gets all 3 mutants, confirming the transitive skips came from the generated wrapper's shape.

## See also
- [[2026-09-27-paper10-synth-rerun]]
