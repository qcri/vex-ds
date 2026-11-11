# Synthetic freeze run, November 2026

The synthetic part of the freeze: 24 seeds (17 direct from `datasets/paper10-direct/spec`, 7 transitive from
`datasets/paper10/spec`), built on e837df6 (#124 merged with main 0c008f7). The 8 real apps are not here; they run after
#124 and #125 merge. Committed on request (Jawed, 2026-11-11). Decisions taken during the run: `.claude/FREEZE-DECISIONS.md`
(local), summarised below.

## Provenance

From `RUN.txt`: run_commit e837df62e3129fa1884d51a668ed31e6521b4f57, run_tree cd05973586379feaca7254753f81b35a1ff7027b,
dirty_files 0, fresh Docker images. synthetic-direct 2026-11-10 21:46 to 2026-11-11 00:55 (exit 0); synthetic-transitive
00:55 to 02:23 (exit 0). If `git diff e837df6 <freeze tag> -- src/ configs/ pyproject.toml datasets/paper10/spec
datasets/paper10-direct/spec` is empty, these outputs are the freeze's synthetic results; otherwise this part is rerun.

## Summary

| part | seeds | admitted | samples | disagreements | Y_synth | Y_mut | Y_obf | SYNTH cost |
|---|---|---|---|---|---|---|---|---|
| synthetic-direct | 17 | 15 | 180 | 0 | 0.4054 | 1.0 | 1.0 | $1.65 |
| synthetic-transitive | 7 | 7 | 96 | 1 | 0.875 | 0.963 | 1.0 | $0.33 |

## Table 5 (`vexds report rq1`)

```
Table 5 — dataset datasets/freeze-2026-11/synthetic-direct  (N=180 samples)

status / justification                                deser.   taint   total
----------------------------------------------------------------------------
affected                                                   5      10      15
  component_not_present                                    4       9      13
  vulnerable_code_not_present                              5       9      14
  vulnerable_code_not_in_execute_path                      5      10      15
  vulnerable_code_cannot_be_controlled_by_adversary        5       7      12
  inline_mitigations_already_exist                         0       0       0
held_out                                                  33      78     111
----------------------------------------------------------------------------
D_disagree (under_investigation)                                           0

abstract:  N=180  j=4  d=0.0%  kappa=<pending re-labeler>
```

```
Table 5 — dataset datasets/freeze-2026-11/synthetic-transitive  (N=96 samples)

status / justification                                deser.   taint   total
----------------------------------------------------------------------------
affected                                                   3       4       7
  component_not_present                                    3       4       7
  vulnerable_code_not_present                              3       3       6
  vulnerable_code_not_in_execute_path                      3       4       7
  vulnerable_code_cannot_be_controlled_by_adversary        2       4       6
  inline_mitigations_already_exist                         0       0       0
held_out                                                  26      36      62
----------------------------------------------------------------------------
D_disagree (under_investigation)                                           1

abstract:  N=96  j=4  d=1.04%  kappa=<pending re-labeler>
```

**Known issue in the category columns.** `vexds report rq1` takes the category from the CWE (`_category_from_sample`, CWE-502/915 = deserialization), not from the seed. banks (CWE-94, 12 + 12 samples) and flask-reuploaded (9) are deserialization in their seeds and `metrics.json` but are counted under taint_style above. Row totals and the sample ids are right; the category split is regenerated after the report fix.

## Per seed

From each seed's `metrics.json`. A mutant cell is `yes` (admitted), `rejected` (built, then rejected by verification),
`refused` (the build could not apply the form; reason in `metrics.json`) or `skip` (the seed's `mutation.yaml` skips it).
IMAE (`inline_mitigations_already_exist`) is never built for these profiles. Paper numbers come from `vexds report`, not
from this table.

### synthetic-direct

| seed | samples | affected | not_affected | CNP | VCNP | VCNIEP | VCCA | obf (preserved/tried) | disagree | fixed run |
|---|---|---|---|---|---|---|---|---|---|---|
| banks-cve-2026-44209 | 12 | 1 | 3 | yes | skip | yes | yes | 8/8 | 0 | clean |
| copier-cve-2025-55214 | 12 | 1 | 3 | yes | yes | yes | refused | 8/8 | 0 | clean |
| dulwich-cve-2026-42563 | 15 | 1 | 4 | yes | yes | yes | yes | 10/10 | 0 | clean |
| flask-reuploaded-cve-2026-27641 | 9 | 1 | 2 | refused | yes | yes | refused | 6/6 | 0 | clean |
| linuxfabrik-lib-cve-2026-55426 | 10 | 1 | 4 | yes | yes | yes | yes | 5/5 | 0 | unavailable |
| monai-cve-2025-58757 | 10 | 1 | 4 | yes | yes | yes | yes | 5/5 | 0 | clean |
| numexpr-cve-2023-39631 (no sample) | 0 | 0 | 0 | - | - | - | - | 0/0 | 0 | - |
| owlmixin-cve-2017-16618 | 10 | 1 | 4 | yes | yes | yes | yes | 5/5 | 0 | clean |
| pyjwt-cve-2026-48522 | 14 | 1 | 4 | yes | yes | yes | yes | 9/9 | 0 | clean |
| pyyaml-cve-2017-18342 (no sample) | 0 | 0 | 0 | - | - | - | - | 0/0 | 0 | fires |
| pyyaml-cve-2020-14343 | 14 | 1 | 4 | yes | yes | yes | yes | 9/9 | 0 | clean |
| redshift-connector-cve-2026-8838 | 10 | 1 | 4 | yes | yes | yes | yes | 5/5 | 0 | clean |
| snorkel-cve-2026-31223 | 15 | 1 | 4 | yes | yes | yes | yes | 10/10 | 0 | unavailable |
| templated_dictionary-cve-2023-6395 | 11 | 1 | 3 | yes | yes | yes | refused | 7/7 | 0 | unavailable |
| terminal-controller-cve-2025-61492 | 15 | 1 | 4 | yes | yes | yes | yes | 10/10 | 0 | unavailable |
| transmute-core-cve-2023-47204 | 8 | 1 | 3 | refused | yes | yes | yes | 4/4 | 0 | clean |
| utcp-cli-cve-2026-45369 | 15 | 1 | 4 | yes | yes | yes | yes | 10/10 | 0 | clean |
| **total** | **180** | **15** | **54** | | | | | **111/111** | **0** | |

### synthetic-transitive

| seed | samples | affected | not_affected | CNP | VCNP | VCNIEP | VCCA | obf (preserved/tried) | disagree | fixed run |
|---|---|---|---|---|---|---|---|---|---|---|
| banks-cve-2026-44209-transitive | 12 | 1 | 3 | yes | skip | yes | yes | 8/8 | 0 | clean |
| monai-cve-2025-58757-transitive | 14 | 1 | 4 | yes | yes | yes | yes | 9/9 | 0 | clean |
| pyjwt-cve-2026-48522-transitive | 14 | 1 | 4 | yes | yes | yes | yes | 9/9 | 0 | clean |
| pyyaml-cve-2020-14343-transitive | 14 | 1 | 4 | yes | yes | yes | yes | 9/9 | 0 | clean |
| snorkel-cve-2026-31223-transitive | 13 | 1 | 3 | yes | yes | yes | rejected | 8/8 | 1 | unavailable |
| terminal-controller-cve-2025-61492-transitive | 14 | 1 | 4 | yes | yes | yes | yes | 9/9 | 0 | unavailable |
| utcp-cli-cve-2026-45369-transitive | 15 | 1 | 4 | yes | yes | yes | yes | 10/10 | 0 | clean |
| **total** | **96** | **7** | **26** | | | | | **62/62** | **1** | |

## Notes

- **pyyaml-cve-2017-18342, no sample.** The fixed run (5.1) also fires: the seed's LLM recipe calls
  `yaml.load(INPUT, Loader=yaml.Loader)`, unsafe on every version, so the rejection is right. The recipe fix is a seed
  change after the freeze.
- **numexpr-cve-2023-39631, no sample.** SYNTH failed after 15 attempts (5 apps x 3 PoCs): every attempt passed V_spec and
  V_stat and reached the library, but no PoC produced the file effect. Counted as a SYNTH failure under the same budget as
  every seed.
- **snorkel-cve-2026-31223-transitive, VCCA rejected (the one disagreement).** `sink_args_constant` (#124) sees
  `LabelModel.load` take a different `mkdtemp()` path in the two runs, though the file content is the same. A false
  refusal, never a wrong admission; follow-up in #126 (item 8).
- **Fixed run `unavailable`** on linuxfabrik and templated_dictionary (no `fixed_version`, as the #120 review set), and on
  snorkel and terminal-controller.
- The logs name the Azure AI Foundry resource; it is replaced by `<foundry-resource>` here. `FROZEN.json`'s `dataset` is
  made repo-relative. Nothing else is changed from the run's output.
