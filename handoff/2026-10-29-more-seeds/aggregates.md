| Group | Seed runs | Admitted | SYNTH attempts | Build time (min, summed) | Model cost (USD) | Samples |
|---|---|---|---|---|---|---|
| old |23 | 16 | 107 | 306 | 3.45 | 154 |
| new |30 | 2 | 251 | 506 | 11.34 | 23 |
| discarded |3 | 1 | 23 | 39 | 0.65 | 12 |
| **all** |56 | 19 | 381 | 851 | 15.44 | 189 |

| Run | Seed runs | Admitted | Attempts | Minutes (summed) | USD |
|---|---|---|---|---|---|
| 10-28 paper direct | 6 | 4 | 26 | 64 | 0.82 |
| 10-28 paper direct rerun | 3 | 2 | 15 | 31 | 0.61 |
| 10-28 STALE IMAGE (discarded) | 2 | 1 | 8 | 16 | 0.3 |
| 10-28 paper transitive | 8 | 4 | 60 | 137 | 1.8 |
| 10-28 transitive, async rule | 2 | 2 | 2 | 23 | 0.07 |
| 10-28 transitive rerun | 1 | 1 | 1 | 10 | 0.04 |
| 10-29 monai transitive, right sink (srv038) | 1 | 1 | 1 | 8 | 0.04 |
| 10-29 snorkel transitive, content rule (srv038) | 1 | 1 | 1 | 10 | 0.05 |
| 10-29 exp: #83 retry feedback | 7 | 1 | 53 | 115 | 2.02 |
| 10-28 new 2026 CVEs from harvester | 2 | 0 | 20 | 34 | 0.66 |
| 10-29 batch 2 (curated) | 7 | 1 | 61 | 110 | 2.22 |
| 10-29 batch 1 (curated) | 6 | 0 | 46 | 98 | 1.83 |
| 10-29 GitPython, USER/LOGNAME fix | 1 | 0 | 5 | 15 | 0.18 |
| 10-28 older CVE (PyYAML 3.13) | 1 | 1 | 1 | 23 | 0.03 |
| 10-28 older CVE on pre-release 5.1b1 | 1 | 0 | 15 | 23 | 0.35 |
| 10-29 exp: advisory text in PoC prompt | 2 | 0 | 21 | 52 | 1.53 |
| 10-29 exp: library source in PoC prompt | 5 | 0 | 45 | 83 | 2.89 |

Rejected attempts with a verdict: 352 of 381 attempts.

| Failing verifier(s) | Attempts |
|---|---|
| v_dyn | 256 |
| v_stat, v_dyn | 77 |
| v_spec, v_stat, v_dyn | 10 |
| v_stat | 8 |
| v_spec, v_dyn | 1 |

| V_dyn probe not triggered | Attempts |
|---|---|
| fs_region | 314 |
| library_reach | 72 |
| poc_client | 18 |
| ssrf_canary_hit | 13 |
| affected: decides_both and decides_affected probes must all trigger; all did. probes: ssrf_canary_hi | 9 |

| Target blamed for the retry | Attempts |
|---|---|
| poc | 355 |
| app | 5 |

Per attempt: SYNTH median 22 s, verify median 83 s.
