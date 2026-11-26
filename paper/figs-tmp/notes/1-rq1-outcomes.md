## tab:rq1-outcomes (Figures/eval-rq1-outcomes.tex; a `table`, was fig:rq1-outcomes)

Source: `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/paper-3f/all/numbers.json` (`vexds report paper` numbers.json, `seeds` rows of the synthetic kinds; forms = `forms`, variants = `obf_kept`/`obf_tried`/`obf_planned`, affected = `admitted`, L@v = `library`@`version`). Reason of a build with no admitted affected program: first failed check of its rejected SYNTH attempts, from the stores `/home/user/Documents/Vex-DS/rebuild-2026-11-25/stores` (fig_rq1_rejections.read_stores).

| L@v CVE | build | affected | CNP | VCNP | VCNIEP | VCCA | variants kept/built/planned |
|---|---|---|---|---|---|---|---|
| banks@2.4.1 CVE-2026-44209 | direct | admitted | yes | skip | yes | yes | 8/8/8 |
| banks@2.4.1 CVE-2026-44209 | transitive | admitted | yes | skip | yes | yes | 8/8/8 |
| copier@9.9.0 CVE-2025-55214 | direct | admitted | yes | yes | yes | refused | 8/8/8 |
| copier@9.9.0 CVE-2025-55214 | transitive | admitted | yes | yes | yes | rejected | 7/7/8 |
| dulwich@1.2.4 CVE-2026-42563 | direct | admitted | yes | yes | yes | yes | 10/10/10 |
| dulwich@1.2.4 CVE-2026-42563 | transitive | admitted | yes | yes | yes | yes | 9/9/10 |
| flask-reuploaded@1.4.0 CVE-2026-27641 | direct | admitted | refused | yes | yes | refused | 6/6/6 |
| flask-reuploaded@1.4.0 CVE-2026-27641 | transitive | admitted | yes | yes | yes | yes | 9/9/10 |
| linuxfabrik-lib@4.4.0 CVE-2026-55426 | direct | admitted | yes | yes | yes | yes | 5/5/10 |
| linuxfabrik-lib@4.4.0 CVE-2026-55426 | transitive | admitted | yes | yes | yes | yes | 9/9/10 |
| monai@1.4.0 CVE-2025-58757 | direct | admitted | yes | yes | yes | yes | 5/5/10 |
| monai@1.4.0 CVE-2025-58757 | transitive | admitted | yes | yes | yes | yes | 9/9/10 |
| numexpr@2.8.4 CVE-2023-39631 | direct | not admitted: no effect observed in all 15 attempts (causes: fs_region x15) | - | - | - | - | - |
| numexpr@2.8.4 CVE-2023-39631 | transitive | (no seed) | | | | | |
| owlmixin@1.2.0 CVE-2017-16618 | direct | admitted | yes | yes | yes | yes | 5/5/10 |
| owlmixin@1.2.0 CVE-2017-16618 | transitive | admitted | yes | yes | yes | yes | 9/9/10 |
| pyjwt@2.12.1 CVE-2026-48522 | direct | admitted | yes | yes | yes | yes | 9/9/10 |
| pyjwt@2.12.1 CVE-2026-48522 | transitive | admitted | yes | yes | yes | yes | 9/9/10 |
| pyyaml@3.13 CVE-2017-18342 | direct | not admitted: effect also on the fixed release (causes: fixed_no_effect x1) | - | - | - | - | - |
| pyyaml@3.13 CVE-2017-18342 | transitive | (no seed) | | | | | |
| pyyaml@5.3.1 CVE-2020-14343 | direct | admitted | yes | yes | yes | rejected | 7/7/8 |
| pyyaml@5.3.1 CVE-2020-14343 | transitive | admitted | yes | yes | yes | rejected | 7/7/8 |
| redshift-connector@2.1.13 CVE-2026-8838 | direct | admitted | yes | yes | yes | yes | 5/5/10 |
| redshift-connector@2.1.13 CVE-2026-8838 | transitive | admitted | yes | yes | yes | yes | 9/9/10 |
| snorkel@0.10.0 CVE-2026-31223 | direct | admitted | yes | yes | yes | yes | 10/10/10 |
| snorkel@0.10.0 CVE-2026-31223 | transitive | not admitted: $V_{\text{stat}}$ finds no path in the consumer (causes: v_stat x1) | - | - | - | - | - |
| templated_dictionary@1.2 CVE-2023-6395 | direct | admitted | yes | yes | yes | refused | 7/7/8 |
| templated_dictionary@1.2 CVE-2023-6395 | transitive | admitted | yes | yes | yes | yes | 9/9/10 |
| terminal-controller@0.1.7 CVE-2025-61492 | direct | admitted | yes | yes | yes | yes | 10/10/10 |
| terminal-controller@0.1.7 CVE-2025-61492 | transitive | admitted | yes | yes | yes | yes | 9/9/10 |
| transmute-core@1.13.4 CVE-2023-47204 | direct | admitted | refused | yes | yes | yes | 4/4/8 |
| transmute-core@1.13.4 CVE-2023-47204 | transitive | admitted | yes | yes | yes | yes | 9/9/10 |
| utcp-cli@1.1.1 CVE-2026-45369 | direct | admitted | yes | yes | yes | yes | 10/10/10 |
| utcp-cli@1.1.1 CVE-2026-45369 | transitive | admitted | yes | yes | yes | yes | 10/10/10 |

Totals (admitted / built / planned):

- direct: affected 15/17 seeds; CNP 13/13/15; VCNP 14/14/15; VCNIEP 15/15/15; VCCA 11/12/15; variants kept 109, built 109, planned 136
- transitive: affected 14/15 seeds; CNP 14/14/14; VCNP 13/13/14; VCNIEP 14/14/14; VCCA 12/14/14; variants kept 122, built 122, planned 134
- all: affected 29/32; mutations admitted 106, built 109, planned 116, rejected 3; variants kept 231, built 231, planned 270

Check: every cell (forms, variants kept/built/planned, no-affected rows) and the total row against `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/paper-3f/check-tables/per-cve-synthetic.tex`: matches tables/per-cve-synthetic.tex: yes
