# Freeze run, November 2026

The paper freeze rebuild: 24 synthetic seeds and 8 real apps, 307 samples. The synthetic part: 24 seeds (17 direct from `datasets/paper10-direct/spec`, 7 transitive from
`datasets/paper10/spec`), built on e837df6 (#124 merged with main 0c008f7). The 8 real apps ran on the freeze tag after
#124 and #125 merged (section *Real apps* below). Committed on request (Jawed, 2026-11-11). Decisions taken during the run: `.claude/FREEZE-DECISIONS.md`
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


## Real apps (private: not for publication)

`realworld-direct/` (3 apps) and `realworld-transitive/` (5 apps), built on the tag `freeze-2026-11-11` (cef9009) after #124
and #125 merged, from `datasets/realworld-*/spec/seeds`, with `--retry-poc 8` and no `--synthesize` (SYNTH writes only the PoC).
Record: `RUN-realapps.txt` (run_commit cef9009, dirty_files 0, fresh images). 2026-11-11 10:52 to 15:11, both parts exit 0,
0 crashes. plagiarism-detection and LegalAssistant are live apps on the private-disclosure list: do not share these folders.

| part | seeds | admitted | samples | disagreements | Y_synth | Y_mut | Y_obf | SYNTH cost |
|---|---|---|---|---|---|---|---|---|
| realworld-direct | 3 | 3 | 21 | 5 | 0.375 | 0.8333 | 0.6667 | $2.12 |
| realworld-transitive | 5 | 3 | 10 | 2 | 0.1667 | 0.6667 | 0.75 | $4.25 |

```
Table 5 — dataset datasets/freeze-2026-11/realworld-direct  (N=21 samples)

status / justification                                deser.   taint   total
----------------------------------------------------------------------------
affected                                                   2       1       3
  component_not_present                                    1       0       1
  vulnerable_code_not_present                              1       1       2
  vulnerable_code_not_in_execute_path                      1       1       2
  vulnerable_code_cannot_be_controlled_by_adversary        0       0       0
  inline_mitigations_already_exist                         0       0       0
held_out                                                   5       3       8
----------------------------------------------------------------------------
D_disagree (under_investigation)                                           5

abstract:  N=21  j=3  d=23.81%  kappa=<pending re-labeler>
```

```
Table 5 — dataset datasets/freeze-2026-11/realworld-transitive  (N=10 samples)

status / justification                                deser.   taint   total
----------------------------------------------------------------------------
affected                                                   3       0       3
  component_not_present                                    0       0       0
  vulnerable_code_not_present                              1       0       1
  vulnerable_code_not_in_execute_path                      1       0       1
  vulnerable_code_cannot_be_controlled_by_adversary        0       0       0
  inline_mitigations_already_exist                         0       0       0
held_out                                                   3       0       3
----------------------------------------------------------------------------
D_disagree (under_investigation)                                           2

abstract:  N=10  j=2  d=20.0%  kappa=<pending re-labeler>
```

The same category caveat as above applies: titiler-multidim (CWE-1336, CWE-94) is deserialization in its seed but counted
under taint_style.

### realworld-direct

| seed | samples | affected | not_affected | CNP | VCNP | VCNIEP | VCCA | obf (preserved/tried) | disagree | fixed run |
|---|---|---|---|---|---|---|---|---|---|---|
| cirrocumulus-6347bc1-ghsa-5wvp-7f3h-6wmm-direct | 2 | 1 | 0 | refused | skip | skip | skip | 1/1 | 0 | clean |
| plagiarism-detection-c6aa6fa-ghsa-wf5f-4jwr-ppcp | 12 | 1 | 3 | yes | yes | yes | refused | 4/8 | 4 | clean |
| titiler-multidim-ghsa-27vj-qcqg-25rc | 7 | 1 | 2 | refused | yes | yes | rejected | 3/3 | 1 | clean |
| **total** | **21** | **3** | **5** | | | | | **8/12** | **5** | |

### realworld-transitive

| seed | samples | affected | not_affected | CNP | VCNP | VCNIEP | VCCA | obf (preserved/tried) | disagree | fixed run |
|---|---|---|---|---|---|---|---|---|---|---|
| ats-resume-analyzer-d9700a1-ghsa-wf5f-4jwr-ppcp-transitive (no sample) | 0 | 0 | 0 | - | - | - | - | 0/0 | 0 | - |
| dtale-650a746-ghsa-5wvp-7f3h-6wmm-transitive | 3 | 1 | 1 | rejected | skip | yes | refused | 0/0 | 1 | clean |
| featurebyte-43650b9-ghsa-5wvp-7f3h-6wmm-transitive (no sample) | 0 | 0 | 0 | - | - | - | - | 0/0 | 0 | - |
| legalassistant-f410a2d-ghsa-wf5f-4jwr-ppcp-transitive | 4 | 1 | 1 | refused | yes | skip | skip | 2/2 | 0 | clean |
| openml.org-0961cb8-ghsa-5wvp-7f3h-6wmm-transitive | 3 | 1 | 0 | refused | skip | skip | skip | 1/2 | 1 | clean |
| **total** | **10** | **3** | **2** | | | | | **3/4** | **2** | |

### Notes on the real apps

- **ats-resume-analyzer, no sample.** SYNTH failed after 8 PoCs: in most attempts the PoC wrote the pickle payload to /tmp
  itself, which `poc_client` rejects; it must reach the app through its upload routes. V_stat (advisory) found no path.
- **featurebyte, no sample.** V_spec refused the app on the first attempt: it imports `pyarrow` itself in 6 files, not only
  through M (#108's transitive rule). The first PoC passed V_dyn. A real transitive app that also imports L is an open
  question for after the freeze.
- **5 of the 7 disagreements are obfuscated apps that never start** (plagiarism-detection's 4 `alias_imports` copies,
  openml.org's `rename_locals` copy): runnable false, so the label was never checked. The obfuscators rewrite only
  `app.py`, which for a real app is the deployment glue. Without them, d is 1/21 and 1/10. Follow-up in #126.
- **The other 2 disagreements are expected:** titiler's VCCA (the benign constant is the PoC's own loopback URL) and
  dtale's CNP (the PoC imports pyarrow to build its file, so it fails in the image without pyarrow).
- **CNP is refused by `pip check` on titiler, LegalAssistant and openml.org** (another package in the closure requires L),
  and on cirrocumulus because it imports pyarrow at module level. Real-app CNP is admitted only on plagiarism-detection.
- **Skipped forms** are the seeds' `skip:` reasons: VCNP on the pyarrow apps (compiled code), VCNIEP and VCCA where another
  request route reaches the vulnerable code (cirrocumulus, LegalAssistant, openml.org).
- **V_stat (advisory) finds no path on 5 of the 6 admitted real parents**; only plagiarism-detection has an alert. Real-app
  labels rest on V_spec and V_dyn.
- The logs name the Azure AI Foundry resource; it is replaced by `<foundry-resource>`. `FROZEN.json`'s `dataset` is
  repo-relative. Nothing else is changed from the run's output.
