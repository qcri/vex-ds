---
title: Safe alternatives read from each seed's fix (RESCUE experiment, then --safe-alt) on the 10 paper CVEs
type: source
status: stable
sources: [../../src/vexds/harvest/safealt.py, ../../src/vexds/harvest/fixcommit.py, ../../datasets/paper10-direct/spec/seeds/]
updated: 2026-10-01
updated_by: claude
---

Issue #18 asks for a free-text safe-alternative note written by an LLM. Mohannad pointed at
RESCUE (Shi & Zhang, ICLR'26, arXiv 2510.18204), which builds per-CWE `security_guidelines` by
having GPT-4o recursively summarise vulnerable/fixed code pairs grouped by CWE. **Two runs on the
10 paper CVEs show the useful knowledge is each library's own fix, so the harvester extracts it
per seed (`vexds seed harvest --safe-alt`), not per CWE.** Model: Opus 4.6 on Foundry (the only
deployment; the same as SYNTH, so schema v2's model separation is not met).

## Fix diffs available

5 of 10 CVEs have one: pyyaml and monai (fix commits; monai also a PR), banks (PR),
giskard-agents (OSV commit range, 0.3.3..1.0.2b1, wide), utcp-cli (only the diff between the
1.1.1 and 1.1.2 PyPI releases). ply, snorkel and terminal-controller have no fixed version;
ai-prompter has no public advisory data; pyjwt's PR touches no source files.

## Run 1: RESCUE's method (per CWE)

RESCUE's extraction prompt (Appendix D.1.1) on the pooled fix diffs of each CWE; about 7.9k
input and 0.5k output tokens. It recovered library-specific fixes (`torch.load(...,
weights_only=True)`, banks' `as_template` opt-in, `SandboxedEnvironment`, `shlex.quote`) but
pooling merged unrelated libraries into one list, and wide diffs added noise (a ReDoS item from
giskard's commit range). Posted on #18 on 2026-10-01.

## Run 2: `--judge --safe-alt` (per seed)

One call per seed with its own fix; callables kept only when checked to exist. About 11.3k
input and 0.9k output tokens.

| CVE | Fix | Result | Seed `safe_alternatives` |
|---|---|---|---|
| pyyaml | commit | `yaml.safe_load`, `yaml.safe_load_all` (checked) | `yaml.safe_load` (match) |
| monai | commit + PR | note: the fix is `torch.load(..., weights_only=True)`; no MONAI safe function | `json.load` (a guess) |
| utcp-cli | release diff | note: fixed inside the same API in 1.1.2; upgrade, no separate call | `shlex.quote` |
| giskard-agents | OSV range | note: new `as_template=False` default on `ChatWorkflow.chat`; upgrade | `SandboxedEnvironment` |
| banks | PR | note: `Prompt` now uses `SandboxedEnvironment` internally; upgrade to >= 2.4.2 | `SandboxedEnvironment` |
| other 5 | none | per-CWE default kept | |

## Findings

- **Most real fixes have no drop-in function.** 4 of 5 fixes patch the library in place or add
  a flag; only PyYAML has a true drop-in. The VCNP mutation assumes one exists. For most real
  CVEs the honest safe alternative is upgrading to the fixed version, which is the `fixed`
  status (a version bump) that nothing in the pipeline produces (see [[mutation-coverage]], #8).
- **The note can catch a wrong c.api.** For monai it said the judge's pick (`list_data_collate`)
  "is not itself changed in the diff; the actual vulnerability is in internal uses of
  `torch.load`". A check like this fits the critic in #17.
- Coverage is the limit: unfixed CVEs have no diff to read.

## See also
- [[2026-09-29-seed-harvester]]
- [[2026-09-29-paper10-harvest]]
