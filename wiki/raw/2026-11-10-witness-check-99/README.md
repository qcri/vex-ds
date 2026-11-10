Witnesses of the not_affected mutants of pyyaml (CVE-2020-14343), extracted from sample.json.

- before-transitive.json: pyyaml transitive fixture, M as a dependency, built 2026-11-09 on #108 (2cfb8b7), the witness taken from V_stat.
- after-transitive.json: the same seed on claude/witness-check-99 6ca70e2 (2026-11-10, fresh images, clean rerun).
- after-direct.json: direct pyyaml seed (tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml), SYNTH, on 6ca70e2.

Full outputs (not committed): ~/Documents/Vex-DS/m-dep-test/after-review/ and ~/Documents/Vex-DS/freeze-test/witness-99/.
