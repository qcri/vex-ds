## fig:rq1-rejections (Figures/eval-rq1-rejections.tex)

Source: the stores `/home/user/Documents/Vex-DS/rebuild-2026-11-25/stores` (synthetic-direct, synthetic-transitive, transitive10): SYNTH attempts = `D_rej/synth.attempt-*` (rejected) + `D/synth` (admitted), cause = first failed check of the stored `verdict.json` (report paper's rule + V_stat); MUT = `D/mut-*` + `D_rej/mut-*`; OBF = `D_obf/*` + `D_rej/*.obf-*` + refused rewrites (rej_kind obf_refused, or `<seed>/refused/` before PR #169). Role of each rejected mutant: `provenance.disagreement` of its sample.json (seeds rows of `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/paper-3f/all/numbers.json`).

| row | count |
|---|---|
| **\textsc{SYNTH}: 28 of 57 attempts rejected, by the first check that failed** |  |
| consumer / $V_{\text{spec}}$ refused the consumer | 0 |
|  / $V_{\text{stat}}$ finds no path in the consumer | 1 |
|  / consumer fails on a harmless input | 3 |
|  / effect appears without the code of $L$ | 0 |
| PoC / PoC causes the effect itself, not through the consumer | 0 |
|  / no effect observed | 23 |
| seed / effect also on the fixed release | 1 |
| **\textsc{MUT}: 3 of 109 mutants rejected** |  |
| mutant / $V_{\text{dyn}}$ rejects the mutant (all \textsf{VCCA}) | 3 |
| **\textsc{OBF}: 0 of 231 variants rejected, 0 refused as faulty rewrites** |  |
| variant / rejected: label not kept | 0 |
| rewrite / refused: fails the reversal check | 0 |
|  / refused: does not start | 0 |

Rejection rates per type (eval RQ1 Metrics; rejected of that type / candidates of that stage):
- SYNTH attempts rejected: 28/57 = 0.491
- MUT rejected: 3/109 = 0.028
- OBF rejected: 0/231 = 0.000
- OBF refused: 0/231 = 0.000
- pooled r_rej = |D_rej|/(|D|+|D_OBF|+|D_rej|) = 31/(135+231+31) = 31/397 = 0.078

Rejected SYNTH attempts (store entry: cause; cause of the earlier build's attempt it was copied from): synthetic-direct/banks-cve-2026-44209/synth.attempt-0: benign_handled (earlier benign_handled); synthetic-direct/banks-cve-2026-44209/synth.attempt-1: benign_handled (earlier benign_handled); synthetic-direct/copier-cve-2025-55214/synth.attempt-0: fs_region (earlier fs_region); synthetic-direct/dulwich-cve-2026-42563/synth.attempt-0: benign_handled (earlier benign_handled); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-0: fs_region (earlier fs_region); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-1: fs_region (earlier fs_region); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-10: fs_region (earlier fs_region); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-11: fs_region (earlier fs_region); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-12: fs_region (earlier fs_region); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-13: fs_region (earlier fs_region); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-14: fs_region (earlier fs_region); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-2: fs_region (earlier fs_region); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-3: fs_region (earlier fs_region); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-4: fs_region (earlier fs_region); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-5: fs_region (earlier fs_region); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-6: fs_region (earlier fs_region); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-7: fs_region (earlier fs_region); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-8: fs_region (earlier fs_region); synthetic-direct/numexpr-cve-2023-39631/synth.attempt-9: fs_region (earlier fs_region); synthetic-direct/pyyaml-cve-2017-18342/synth.attempt-0: fixed_no_effect (earlier fixed_no_effect); synthetic-direct/pyyaml-cve-2020-14343/synth.attempt-0: fs_region (earlier fs_region); synthetic-direct/templated_dictionary-cve-2023-6395/synth.attempt-0: fs_region (earlier fs_region); synthetic-transitive/pyyaml-cve-2020-14343-transitive/synth.attempt-0: fs_region (earlier fs_region); synthetic-transitive/snorkel-cve-2026-31223-transitive/synth.attempt-0: v_stat (made in this build); transitive10/copier-cve-2025-55214-transitive/synth.attempt-0: fs_region (earlier fs_region); transitive10/flask-reuploaded-cve-2026-27641-transitive/synth.attempt-0: fs_region (earlier fs_region); transitive10/flask-reuploaded-cve-2026-27641-transitive/synth.attempt-1: fs_region (earlier fs_region); transitive10/templated_dictionary-cve-2023-6395-transitive/synth.attempt-0: fs_region (earlier fs_region)

Attempts whose cause the store lacks (cause kept from the earlier build): none

Rejected mutants: copier-cve-2025-55214-transitive:VCCA (V_dyn), pyyaml-cve-2020-14343:VCCA (V_dyn), pyyaml-cve-2020-14343-transitive:VCCA (V_dyn)
Check: cause from the store = cause of the earlier build's attempt, for every copied attempt: yes
Check: rejected mutants in the stores (3) = rejected mutants of the numbers.json rows (3): yes
Check: programs.store/step of the synthetic seeds in `/home/user/Documents/Vex-DS/rebuild-2026-11-25/all/vexds.db` {'D_rej/synth': 28, 'D/synth': 29, 'D_rej/mutate': 3, 'D/mutate': 106, 'D_obf/obfuscate': 231, 'D_rej/obfuscate+refused': 0} = the stores: yes

Check: SYNTH counts per check of the earlier builds (`/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/paper-3f/check-tables/synth-failures.tex`: 27 rejected of 55 attempts) = the 27 rejected attempts of the stores copied from those builds: yes
Difference stores - earlier builds: rejected 28 - 27 = attempts made in this build (synthetic-transitive/snorkel-cve-2026-31223-transitive/synth.attempt-0); attempts 57 - 55: per seed below.
Seeds whose attempt count differs: linuxfabrik-lib-cve-2026-55426-transitive: stores 0 rejected + 1 admitted, earlier build 0 attempts; redshift-connector-cve-2026-8838-transitive: stores 0 rejected + 1 admitted, earlier build 0 attempts
Check: MUT 3 rejected of 109 built, OBF 0 rejected of 231 built and not refused, against `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/paper-3f/check-tables/per-cve-synthetic.tex` (3 $\times$ marks, 106 admitted mutants, variants 231/231/270): matches tables/per-cve-synthetic.tex: yes
