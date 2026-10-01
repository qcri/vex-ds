---
title: Harvesting the 10 paper CVEs, compared with their hand-written seeds
type: source
status: stable
sources: [../../src/vexds/harvest/, ../../datasets/paper10-direct/spec/seeds/]
updated: 2026-09-29
updated_by: claude
---

`vexds seed harvest` run on the 10 CVEs of `datasets/paper10-direct/spec/seeds/`, and each
harvested fact compared with the hand-written seed. **Package, version, CWE and disclosure
date are mostly right; the c.api pick is the weak part (3/10 exact).** Output was written to
`results/harvest-paper10/` (not committed). 50 s for the 10, all network.

## Per field

| Field | Result | Notes |
|---|---|---|
| package | 9/10 | ai-prompter's id is Aikido's (`AIKIDO-2026-10478`, issue #10); no public database has it |
| version | 8/10 | monai: harvest 1.5.0 (OSV's newest listed affected), seed 1.4.0 |
| CWE | as the advisories list them | the 4 mismatches are the seeds' deliberate substitutions (issue #10): banks and giskard CWE-1336 -> 94, terminal-controller 77 -> 78, PyYAML 20 -> 20+502 |
| class | 6/10 | the 4 misses are those same CWEs, which map to no class |
| disclosure date | 9/9 found | 4 earlier than NVD's date: banks 18 days (GitHub advisory), giskard 4 days, MONAI 1 day (CVE.org); the rest equal NVD |
| c.api | 3/10 exact, 6/10 in the top 3 by last name segment | see below |
| legacy draft | 10/10 validate | placeholders keep incomplete drafts loadable |
| v2 draft | 5 valid, 5 invalid | invalid: the 4 unmapped CWEs, and ai-prompter (nothing found) |

## c.api

| CVE | Harvest | Seed |
|---|---|---|
| PyYAML | `yaml.load` | `yaml.load` |
| terminal-controller | `execute_command` | `execute_command` |
| giskard-agents | `ChatWorkflow.chat` | `ChatWorkflow.chat` |
| snorkel | `BaseLabeler.load` | `LabelModel.load` (the subclass) |
| ply | `pickle.loads` (raw sink, no fix commit to re-anchor on) | `yacc.yacc` |
| monai | `subfiles` | `algo_from_pickle` |
| utcp-cli | `match.group` | `asyncio.create_subprocess_exec` |
| banks | `Environment` | `Prompt.text` |
| PyJWT | `CMHT.tech` (prose noise) | `PyJWKClient` |
| ai-prompter | none | `Prompter.render` |

This matches the deterministic rankers' accuracy measured on 38 seeds in issue #7 (baseline
23.7%, improved 31.6% top-1). The same issue measured an LLM judge given the resolved
signatures at 52.6%. (This table is the baseline, before `--resolve` and `--judge`; see below.)

## With `--resolve` and `--judge` (2026-09-29 and 2026-10-01)

- `--resolve` (grounding in the installed package): exact top-1 still 3/10, but the junk picks
  became real public APIs: banks `Prompt`, PyJWT `PyJWS.decode`, utcp-cli `CliCallTemplate.json`.
- `--judge` (Opus 4.6 on Foundry; the same model as SYNTH, which schema v2's separation rule
  does not allow): exact top-1 2/10, but most picks are the right function or class in another
  form: PyYAML `full_load` (seed `yaml.load`; the advisory names `full_load`), ply `yacc`
  (`yacc.yacc`), PyJWT `PyJWKClient.get_signing_key_from_jwt` (`PyJWKClient`), banks `Prompt`
  (`Prompt.text`), snorkel `BaseLabeler.load` (`LabelModel.load`). Real misses: monai
  (`list_data_collate` vs `algo_from_pickle`) and utcp-cli (`CliCallTemplate.json` vs
  `asyncio.create_subprocess_exec`). About 7.2k input and 0.7k output tokens for all 10.
- So exact match understates it; a fair score needs an agreed rule for what counts as the same
  c.api (class vs method, alias vs full path).

## Other observations

- The PyJWT seed's header says "no assigned public CVE" for CVE-2026-48522. The id now has
  NVD, CVE.org and GitHub records (published 2026-05-28), so that comment is out of date.
- The harvest names terminal-controller's package `terminal-controller`, like the seed; the
  earlier run's `terminal-controller-mcp` came from the CPE product and is fixed.

## See also
- [[2026-09-29-seed-harvester]]
- [[2026-09-28-paper10-direct-rerun]]
