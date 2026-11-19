# Transitive build of 8 direct-only seeds (apart from the freeze)

Seeds from `vexds seed transitive` (branch `vex-ds-v4-07/seed-transitive`, run_commit ad160338, dirty_files 0,
fresh images). NOT the freeze tag (freeze-2026-11-11 = cef90099); these numbers are reported apart from the freeze.
`make test-slow` first: 2244 passed, 5 skipped. Build 2026-11-11 15:17 to 16:34, exit 0, `--synthesize --retry-app 5
--retry-poc 3`. The wrapper M is named before the app (name loop, PyPI check per try).

## Summary

| part | seeds | admitted | samples | disagreements | Y_synth | Y_mut | Y_obf | SYNTH cost | naming cost |
|---|---|---|---|---|---|---|---|---|---|
| transitive-from-direct | 8 | 6 (+2 crashed after admission) | 82 | 1 | 0.6 | 0.9583 | 1.0 | $0.42 | $0.011 (6 seeds) |

## Per seed

| seed | samples | affected | not_affected | CNP | VCNP | VCNIEP | VCCA | obf (preserved/tried) | disagree | fixed run | SYNTH cost | M (reach_via) | names refused |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| copier-cve-2025-55214-transitive | 12 | 1 | 3 | yes | yes | yes | rejected | 7/7 | 1 | clean | $0.090 | template_runner.apply_template | - |
| dulwich-cve-2026-42563-transitive | 14 | 1 | 4 | yes | yes | yes | yes | 9/9 | 0 | clean | $0.038 | merge_handler.run_merge_driver | - |
| flask-reuploaded-cve-2026-27641-transitive | 14 | 1 | 4 | yes | yes | yes | yes | 9/9 | 0 | clean | $0.137 | file_uploader.save_upload | - |
| linuxfabrik-lib-cve-2026-55426-transitive (crashed) | 0 | 0 | 0 | - | - | - | - | 0/0 | 0 | unavailable | (not recorded) | shell_bridge.run_shell_command | command_runner.execute_command: a project on PyPI |
| owlmixin-cve-2017-16618-transitive | 14 | 1 | 4 | yes | yes | yes | yes | 9/9 | 0 | clean | $0.032 | yaml_ingest.parse_raw_input | - |
| redshift-connector-cve-2026-8838-transitive (crashed) | 0 | 0 | 0 | - | - | - | - | 0/0 | 0 | clean | (not recorded) | vector_loader.parse_vector_input | - |
| templated_dictionary-cve-2023-6395-transitive | 14 | 1 | 4 | yes | yes | yes | yes | 9/9 | 0 | unavailable | $0.083 | template_loader.load_template | - |
| transmute-core-cve-2023-47204-transitive | 14 | 1 | 4 | yes | yes | yes | yes | 9/9 | 0 | clean | $0.037 | payload_deserializer.deserialize_input | - |
| **total** | **82** | **6** | **23** | | | | | **52/52** | **1** | | **$0.42** | | |

## Table 5 (`vexds report rq1 --dataset run1`)

```
status / justification                                deser.   taint   total
----------------------------------------------------------------------------
affected                                                   2       4       6
  component_not_present                                    2       4       6
  vulnerable_code_not_present                              2       4       6
  vulnerable_code_not_in_execute_path                      2       4       6
  vulnerable_code_cannot_be_controlled_by_adversary        2       3       5
  inline_mitigations_already_exist                         0       0       0
held_out                                                  18      34      52
----------------------------------------------------------------------------
D_disagree (under_investigation)                                           1

abstract:  N=82  j=4  d=1.22%  kappa=<pending re-labeler>
```
(The category columns carry the same known CWE-based split issue as the freeze README.)

## Notes

- **linuxfabrik, redshift: crashed after admission** (attempt 0 admitted, both), in `_write_closure_manifests` ->
  `manifests.uv_lock`: `requires-python = "==3.11.*"` (manifests.py:158) while the frozen soupsieve==4.1 (via
  beautifulsoup4==4.15.0) needs Python>=3.11.5, so uv cannot solve the 3.11.0-3.11.4 split. Code on main and on the
  freeze tag, not changed by this branch; the freeze's 7 transitive seeds had no such package in their closures.
  `synth/` and `shared/` are kept, so a rebuild with `--reuse-app` reuses the app and the M name.
- **copier VCCA rejected (the one disagreement).** `sink_args_constant` sees `run_copy` take different
  `tempfile.mkdtemp()` paths in the two runs. Same false refusal as the freeze's snorkel-transitive (#126 item 8).
- **Name loop:** 8 of 8 named; 7 on the first try, linuxfabrik on the second (`command_runner` is on PyPI).
- pyyaml-2017 and numexpr left out (their direct seeds have no sample in the freeze).
