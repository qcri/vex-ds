| run | seed | cve | topology | admitted | n_attempts | mutants | samples | fixed_run | wall_s | cost_usd | mutants_detail |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 10-28 paper direct | banks-cve-2026-44209 | CVE-2026-44209 | direct | True | 1 | 3/3 | 12 | clean | 776.581 | 0.048 | vcniep_dead_guard=ok; vccnbca_constant_arg=ok; cnp_uninstall_from_image=ok |
| 10-28 paper direct | giskard-agents-cve-2026-34172 | CVE-2026-34172 | direct | False | 9 | - | 0 |  | 564.061 | 0.338 |  |
| 10-28 paper direct | pyjwt-cve-2026-48522 | CVE-2026-48522 | direct | False | 1 | - | 0 | fires | 121.038 | 0.047 |  |
| 10-28 paper direct | pyyaml-cve-2020-14343 | CVE-2020-14343 | direct | True | 13 | 4/4 | 14 | clean | 1072.326 | 0.322 | vcnp_dummy_function=ok; vcniep_dead_guard=ok; vccnbca_constant_arg=ok; cnp_uninstall_from_image=ok |
| 10-28 paper direct | terminal-controller-cve-2025-61492 | CVE-2025-61492 | direct | True | 1 | 4/4 | 15 | unavailable | 726.471 | 0.026 | vcnp_dummy_function=ok; vcniep_dead_guard=ok; vccnbca_constant_arg=ok; cnp_uninstall_from_image=ok |
| 10-28 paper direct | utcp-cli-cve-2026-45369 | CVE-2026-45369 | direct | True | 1 | 4/4 | 15 | clean | 598.88 | 0.034 | vcnp_dummy_function=ok; vcniep_dead_guard=ok; vccnbca_constant_arg=ok; cnp_uninstall_from_image=ok |
| 10-28 paper direct rerun | giskard-agents-cve-2026-34172 | CVE-2026-34172 | direct | False | 13 | - | 0 |  | 706.241 | 0.537 |  |
| 10-28 paper direct rerun | monai-cve-2025-58757 | CVE-2025-58757 | direct | True | 1 | 4/4 | 10 | clean | 496.822 | 0.038 | vcnp_dummy_function=ok; vcniep_dead_guard=ok; vccnbca_constant_arg=ok; cnp_uninstall_from_image=ok |
| 10-28 paper direct rerun | snorkel-cve-2026-31223 | CVE-2026-31223 | direct | True | 1 | 4/4 | 15 | unavailable | 665.321 | 0.038 | vcnp_dummy_function=ok; vcniep_dead_guard=ok; vccnbca_constant_arg=ok; cnp_uninstall_from_image=ok |
| 10-28 STALE IMAGE (discarded) | banks-cve-2026-44209 | CVE-2026-44209 | direct | True | 1 | 3/3 | 12 | clean | 505.472 | 0.032 | vcniep_dead_guard=ok; vccnbca_constant_arg=ok; cnp_uninstall_from_image=ok |
| 10-28 STALE IMAGE (discarded) | giskard-agents-cve-2026-34172 | CVE-2026-34172 | direct | False | 7 | - | 0 |  | 449.628 | 0.269 |  |
| 10-28 paper transitive | banks-cve-2026-44209-transitive | CVE-2026-44209 | transitive | False | 5 | - | 0 |  | 109.349 | 0.078 |  |
| 10-28 paper transitive | giskard-agents-cve-2026-34172-transitive | CVE-2026-34172 | transitive | False | 15 | - | 0 |  | 1570.326 | 0.516 |  |
| 10-28 paper transitive | monai-cve-2025-58757-transitive | CVE-2025-58757 | transitive | True | 4 | 1/3 | 6 | unavailable | 975.66 | 0.138 | vcnp_remove_algo_from_pickle=vulnerable_code_not_present (dummy_function) is built for direct seeds; vcniep_dead_guard=ok; vccnbca_constant_arg=vulnerable_code_cannot_be_controlled_by_adversary: the sink takes a fi |
| 10-28 paper transitive | pyjwt-cve-2026-48522-transitive | CVE-2026-48522 | transitive | True | 1 | 2/3 | 9 | unavailable | 857.497 | 0.039 | vcnp_parse_not_fetch=vulnerable_code_not_present (dummy_function) is built for direct seeds; vcniep_dead_guard=ok; vccnbca_constant_arg=ok |
| 10-28 paper transitive | pyyaml-cve-2020-14343-transitive | CVE-2020-14343 | transitive | True | 4 | 2/3 | 9 | unavailable | 1136.094 | 0.126 | vcnp_remove_yaml_load=vulnerable_code_not_present (dummy_function) is built for direct seeds; vcniep_dead_guard=ok; vccnbca_constant_arg=ok |
| 10-28 paper transitive | snorkel-cve-2026-31223-transitive | CVE-2026-31223 | transitive | True | 1 | 1/3 | 6 | unavailable | 603.143 | 0.042 | vcnp_remove_label_model_load=vulnerable_code_not_present (dummy_function) is built for direct seeds; vcniep_dead_guard=ok; vccnbca_constant_arg=vulnerable_code_cannot_be_controlled_by_adversary: the sink takes a fi |
| 10-28 paper transitive | terminal-controller-cve-2025-61492-transitive | CVE-2025-61492 | transitive | False | 15 | - | 0 |  | 1426.415 | 0.299 |  |
| 10-28 paper transitive | utcp-cli-cve-2026-45369-transitive | CVE-2026-45369 | transitive | False | 15 | - | 0 |  | 1530.4 | 0.561 |  |
| 10-28 transitive, async rule | terminal-controller-cve-2025-61492-transitive | CVE-2025-61492 | transitive | True | 1 | 2/3 | 9 | unavailable | 878.585 | 0.028 | vcnp_remove_execute_command=vulnerable_code_not_present (dummy_function) is built for direct seeds; vcniep_dead_guard=ok; vccnbca_constant_arg=ok |
| 10-28 transitive, async rule | utcp-cli-cve-2026-45369-transitive | CVE-2026-45369 | transitive | True | 1 | 0/3 | 5 | unavailable | 484.083 | 0.039 | vcnp_remove_shell_exec=vulnerable_code_not_present (dummy_function) is built for direct seeds; vcniep_dead_guard=rejected; vccnbca_constant_arg=rejected |
| 10-28 transitive rerun | banks-cve-2026-44209-transitive | CVE-2026-44209 | transitive | True | 1 | 1/3 | 6 | unavailable | 606.308 | 0.043 | vcnp_remove_prompt_text=vulnerable_code_not_present (dummy_function) is built for direct seeds; vcniep_dead_guard=ok; vccnbca_constant_arg=vulnerable_code_cannot_be_controlled_by_adversary: the parent's benign |
| 10-29 monai transitive, right sink (srv038) | monai-cve-2025-58757-transitive | CVE-2025-58757 | transitive | True | 1 | 0/3 | 3 | clean | 504.256 | 0.035 | vcnp_remove_pickle_operations=vulnerable_code_not_present (dummy_function) is built for direct seeds; vcniep_dead_guard=mutation vcniep_dead_guard inapplicable: no utils.pickle_operations ca; vccnbca_constant_arg=vulnerable_code_cannot_be_controlled_by_adversary inapplicable: no arg |
| 10-29 snorkel transitive, content rule (srv038) | snorkel-cve-2026-31223-transitive | CVE-2026-31223 | transitive | True | 1 | 1/3 | 6 | unavailable | 603.131 | 0.047 | vcnp_remove_label_model_load=vulnerable_code_not_present (dummy_function) is built for direct seeds; vcniep_dead_guard=ok; vccnbca_constant_arg=vulnerable_code_cannot_be_controlled_by_adversary: the sink takes a fi |
| 10-29 exp: #83 retry feedback | curl_cffi-cve-2026-33752 | CVE-2026-33752 | direct | False | 5 | - | 0 |  | 681.291 | 0.135 |  |
| 10-29 exp: #83 retry feedback | gitpython-cve-2022-24439 | CVE-2022-24439 | direct | False | 5 | - | 0 |  | 904.537 | 0.177 |  |
| 10-29 exp: #83 retry feedback | redshift-connector-cve-2026-8838 | CVE-2026-8838 | direct | False | 5 | - | 0 |  | 736.52 | 0.213 |  |
| 10-29 exp: #83 retry feedback | datamodel-code-generator-cve-2026-54654 | CVE-2026-54654 | direct | False | 15 | - | 0 |  | 1629.844 | 0.575 |  |
| 10-29 exp: #83 retry feedback | numexpr-cve-2023-39631 | CVE-2023-39631 | direct | True | 3 | 3/4 | 13 | clean | 1639.03 | 0.123 | vcnp_dummy_function=ok; vcniep_dead_guard=ok; vccnbca_constant_arg=ok; cnp_uninstall_from_image=rejected |
| 10-29 exp: #83 retry feedback | pydash-cve-2023-26145 | CVE-2023-26145 | direct | False | 15 | - | 0 |  | 728.942 | 0.594 |  |
| 10-29 exp: #83 retry feedback | redshift-connector-cve-2026-8838 | CVE-2026-8838 | direct | False | 5 | - | 0 |  | 568.817 | 0.2 |  |
| 10-28 new 2026 CVEs from harvester | gradio-cve-2026-28416 | CVE-2026-28416 | direct | False | 5 | - | 0 |  | 546.902 | 0.215 |  |
| 10-28 new 2026 CVEs from harvester | nltk-cve-2026-79657 | CVE-2026-79657 | direct | False | 15 | - | 0 |  | 1507.734 | 0.448 |  |
| 10-29 batch 2 (curated) | curl_cffi-cve-2026-33752 | CVE-2026-33752 | direct | False | 5 | - | 0 |  | 673.389 | 0.143 |  |
| 10-29 batch 2 (curated) | dulwich-cve-2026-42563 | CVE-2026-42563 | direct | True | 1 | 4/4 | 10 | clean | 383.808 | 0.039 | vcnp_dummy_function=ok; vcniep_dead_guard=ok; vccnbca_constant_arg=ok; cnp_uninstall_from_image=ok |
| 10-29 batch 2 (curated) | pydash-cve-2023-26145 | CVE-2023-26145 | direct | False | 15 | - | 0 |  | 724.905 | 0.552 |  |
| 10-29 batch 2 (curated) | datamodel-code-generator-cve-2026-54654 | CVE-2026-54654 | direct | False | 15 | - | 0 |  | 2020.177 | 0.543 |  |
| 10-29 batch 2 (curated) | pydantic-ai-cve-2026-25580 | CVE-2026-25580 | direct | False | 5 | - | 0 |  | 551.954 | 0.214 |  |
| 10-29 batch 2 (curated) | redshift-connector-cve-2026-8838 | CVE-2026-8838 | direct | False | 5 | - | 0 |  | 578.709 | 0.215 |  |
| 10-29 batch 2 (curated) | numexpr-cve-2023-39631 | CVE-2023-39631 | direct | False | 15 | - | 0 |  | 1643.61 | 0.518 |  |
| 10-29 batch 1 (curated) | asteval-cve-2025-24359 | CVE-2025-24359 | direct | False | 5 | - | 0 |  | 708.773 | 0.135 |  |
| 10-29 batch 1 (curated) | gitpython-cve-2022-24439 | CVE-2022-24439 | direct | False | 5 | - | 0 |  | 489.205 | 0.183 |  |
| 10-29 batch 1 (curated) | pillow-cve-2023-50447 | CVE-2023-50447 | direct | False | 7 | - | 0 |  | 1273.628 | 0.298 |  |
| 10-29 batch 1 (curated) | pyyaml-cve-2019-20477 | CVE-2019-20477 | direct | False | 6 | - | 0 |  | 655.21 | 0.186 |  |
| 10-29 batch 1 (curated) | restrictedpython-cve-2023-37271 | CVE-2023-37271 | direct | False | 8 | - | 0 | fires | 966.255 | 0.367 |  |
| 10-29 batch 1 (curated) | simpleeval-cve-2026-32640 | CVE-2026-32640 | direct | False | 15 | - | 0 |  | 1789.647 | 0.66 |  |
| 10-29 GitPython, USER/LOGNAME fix | gitpython-cve-2022-24439 | CVE-2022-24439 | direct | False | 5 | - | 0 |  | 873.798 | 0.183 |  |
| 10-28 older CVE (PyYAML 3.13) | pyyaml-cve-2017-18342 | CVE-2017-18342 | direct | True | 1 | 4/4 | 14 | clean | 1355.958 | 0.03 | vcnp_dummy_function=ok; vcniep_dead_guard=ok; vccnbca_constant_arg=ok; cnp_uninstall_from_image=ok |
| 10-28 older CVE on pre-release 5.1b1 | pyyaml-cve-2017-18342 | CVE-2017-18342 | direct | False | 15 | - | 0 |  | 1390.062 | 0.347 |  |
| 10-29 exp: advisory text in PoC prompt | asteval-cve-2025-24359 | CVE-2025-24359 | direct | False | 6 | - | 0 |  | 1432.733 | 0.947 |  |
| 10-29 exp: advisory text in PoC prompt | restrictedpython-cve-2023-37271 | CVE-2023-37271 | direct | False | 15 | - | 0 |  | 1672.083 | 0.587 |  |
| 10-29 exp: library source in PoC prompt | curl_cffi-cve-2026-33752 | CVE-2026-33752 | direct | False | 5 | - | 0 |  | 661.95 | 0.152 |  |
| 10-29 exp: library source in PoC prompt | redshift-connector-cve-2026-8838 | CVE-2026-8838 | direct | False | 5 | - | 0 |  | 710.141 | 0.202 |  |
| 10-29 exp: library source in PoC prompt | pydash-cve-2023-26145 | CVE-2023-26145 | direct | False | 15 | - | 0 |  | 1398.976 | 1.461 |  |
| 10-29 exp: library source in PoC prompt | gitpython-cve-2022-24439 | CVE-2022-24439 | direct | False | 5 | - | 0 |  | 577.586 | 0.249 |  |
| 10-29 exp: library source in PoC prompt | datamodel-code-generator-cve-2026-54654 | CVE-2026-54654 | direct | False | 15 | - | 0 |  | 1629.061 | 0.826 |  |