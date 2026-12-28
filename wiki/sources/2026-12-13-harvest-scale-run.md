---
title: Harvest scale test 2026-12-13 (100 accepted CVEs, built unreviewed through SYNTH and V)
type: source
status: stable
sources: [../raw/2026-12-13-harvest-scale/README.md, ../raw/2026-12-13-harvest-scale/pages/harvest-scale-review.html, ../raw/2026-12-13-harvest-scale/summary/HARVEST-SUMMARY.md]
updated: 2026-12-17
updated_by: claude (session 9522fd35) for Jawed
---

We ran the full harvester until 20, 50 and 100 CVEs were accepted, then built the accepted seeds **as harvested,
without review** (option A) through SYNTH, V, MUT and OBF. Harvesting is cheap: 103 accepted CVEs out of 190
harvested, 5.4 h, $7.41 of LLM. Yield is very low: **4 CVEs admitted, 51 samples, $89.48 of SYNTH**. The cause is
the seeds, not V. Of the 32 checkable CVEs never admitted at steps 20 + 50, 27 name a wrong sink or a wrong
witness, and they took 77% of the 747 rejected PoC attempts. V admitted nothing wrongly.

## Setup

- Harvester: `vexds seed harvest --format v2 --judge --recipe --transitive`, PR #183 at f5244de0, judge model
  claude-opus-4-6 (Foundry), cold caches.
- CVE list: OSV PyPI advisories, CVE year 2025 or later, one CVE per package, random order
  (`random.Random(20261213)`); `summary/selection-LIST.md`.
- Accepted = disposition eligible + a valid v2 seed. CWEs with no V_dyn witness (79, 89, 90, 91, 915) were
  accepted by the harvester but not built (`summary/CWE-SCOPE.md`).
- Build: each seed as two copies (direct, transitive), `--synthesize`, up to 15 SYNTH tries per copy, local
  image tag `-v0-2-0-hs`.
- Option A (`prepare_seeds.py`): the harvested LLM fields were marked verified without review. The [human]
  fields `sink.vulnerable_functions` and `sink.harmful_calls` are empty in every harvested seed: the harvester
  never fills them, so VCNP and the VCCA reach check could not run.

## Results

| Step | CVEs added | Copies run | SYNTH attempts | SYNTH cost | Build time | Admitted |
|---|---|---|---|---|---|---|
| 20 | 22 | 32 | 272 | $14.83 | 7 h 53 m | fpdf2 (SSRF), gitpython (path traversal); 38 samples |
| 50 | 33 | 48 | 487 | $28.31 | 13 h 38 m | none |
| 100 | 48 | 78 | 819 | $46.34 | 22 h 23 m | pypickle (CWE-502), sqlparse (CWE-94); 13 samples |

Steps 20 + 50 (55 accepted CVEs): 39 could be checked; 2 admitted, 5 fired the effect also on the fixed release
(the app or seed made the effect whatever the version; the harmless input crashed in none of them), 32 never
admitted. Root cause of the 32, one per CVE, from the agents' reports (`pages/harvest-scale-review.html`, appendix A):

| Root cause | CVEs | Rejected attempts |
|---|---|---|
| Wrong sink (the named function cannot make the effect, or is not where the CVE is) | 20 | 451 |
| Wrong witness (mostly read bugs judged by a file-write witness) | 7 | 126 |
| App can't host the CVE (setup, input channel or precondition missing) | 4 | 71 |
| Environment (needs network) | 1 | 30 |

The 16-seed audit (`seed-sink-investigation-2026-12-16/out/gA.md`, `gB.md`) shows why: the sink ranker
(`harvest/capi.py`) favours public names found in the advisory or patch text and never asks whether calling the
symbol performs the effect; the witness comes from the CWE number alone (`harvest/facts.py:125`). Examples:
mlflow names an exception class, termux-sync and datamodel-code-generator name `pathlib.Path`, nbconvert names
an abstract no-op. airflow-providers-google pins an affected version that already has the fix.

**V false negatives** that blocked an observed effect: 4 CVEs, 19 attempts (V_spec receivers from a factory or
subclass; poc_client rejecting a PoC that staged input). Step 100 (819 attempts) has not been investigated.

## Follow-up

- Redesign of how the harvester fills the chain (entry point, root cause, sink, effect):
  [[harvester-chain-redesign]] (a proposal).
- The existing `vexds seed vulnerable-functions` tool proposed the exact root cause for 11 of the 16 audited
  seeds (`harvester-rethink-2026-12-16/out/vulnfuncs.md`); today's `fq_call` matched it for 3.
- Harvester bugs: issue #184.

## Data

The run outputs are in `harvest-scale-2026-12-13-builds.tar.gz` (3.4 MB), attached to a draft GitHub release of
this repo: the three builds (`build20`, `build50only`, `build100only`, each with `vexds.db` and one folder per
seed copy holding its verdicts and samples), the seed copies that were built, the harvest outputs (`runs/`), the
accepted lists, build logs and per-call LLM logs. The Foundry endpoint host is replaced by `FOUNDRY-RESOURCE`.
`verdict.evidence.v_dyn.side_effect_observed` tells "the effect fired" apart from "it never fired".

## See also
- [[harvester-chain-redesign]]
- [[vulnerable-functions-from-fix]]
