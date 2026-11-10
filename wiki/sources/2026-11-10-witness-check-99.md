---
title: "Witness check (#99 points 1 and 3): pyyaml before and after"
type: source
status: stable
sources: [../raw/2026-11-10-witness-check-99/README.md, ../raw/2026-11-10-witness-check-99/before-transitive.json, ../raw/2026-11-10-witness-check-99/after-transitive.json, ../raw/2026-11-10-witness-check-99/after-direct.json]
updated: 2026-11-10
updated_by: claude
---

This page compares the not_affected witnesses of the pyyaml seeds before and after #99 points 1 and 3 (branch claude/witness-check-99, built at 6ca70e2 on fresh images). The direct seed was synthesized; the transitive fixture has M installed as a dependency.

- **Before:** the witness came from V_stat. Two of the four transitive mutants said `"result": "alert"` next to a rule saying the call was stubbed (VCNP) or the library was absent (CNP). The VCNIEP and VCCA rules talked about `yaml.load`, which app.py never calls.
- **After:** every witness is V_spec's (plus V_dyn's `component_absent` for CNP) and says `holds`. The transitive VCNIEP and VCCA rules name the wrapper, and `via` says what `location_calls_found` counts.

Decision: [[2026-11-10-witness-check]].

## Runs

| run | code | admitted |
|---|---|---|
| pyyaml transitive (M as a dependency), before | #108 2cfb8b7, 2026-11-09 | parent, CNP, VCNP, VCNIEP, VCCA |
| pyyaml transitive, after | 6ca70e2, clean rerun | parent, CNP, VCNP, VCNIEP, VCCA, obfuscations |
| pyyaml direct (SYNTH), after | 6ca70e2 | parent, VCNP, VCNIEP, VCCA |

`make test-slow` on fresh images at 6ca70e2: 1887 passed, 5 skipped.

## Transitive witnesses (from `before-transitive.json` and `after-transitive.json`)

| mutant | before: tool / result | after: tool / result | after: rule names |
|---|---|---|---|
| VCNP | codeql+pysa / **alert** | V_spec / holds | the library (unchanged) |
| CNP | codeql+pysa / **alert** | V_spec+V_dyn / holds | the library and the image (unchanged) |
| VCNIEP | codeql+pysa / no_alert | V_spec / holds | the wrapper `config_ingest.parse_config`, `via` set |
| VCCA | codeql+pysa / no_alert | V_spec / holds | the wrapper, `via` set |

After, the VCNIEP witness reads:

```json
"tool": {"name": "V_spec", "version": "libcst 1.1.x"},
"query": {"justification": "vulnerable_code_not_in_execute_path", "checks": ["V_spec"]},
"result": "holds",
"struct": {"rule": "every call from the app to the wrapper (`config_ingest.parse_config`), the only route to the vulnerability location, is dominated by a statically-false predicate",
           "location_calls_found": 1, "via": ["config_ingest.parse_config"]}
```

V_spec's detail reads "expected every `config_ingest.parse_config` call to sit under `if False:`; 1/1 satisfy". Before, it named `yaml.load`. V_stat's outcome is now `evidence.v_stat_alerts[0]` (`tool`, `result`, `count`, `engines`).

The CNP witness also gets `via`, because its V_spec check counts the wrapper calls. VCNP gets none: gate.py rebuilds VCNP's V_spec result (the library check) without it. The rule is about the library either way.

## Direct witnesses (`after-direct.json`)

On the direct seed, V_stat says `alert` on all three mutants, and each witness says V_spec / `holds`. Before the change, all three would have carried that `alert` as the witness result.

## Found by the runs

- **`via` was lost on the container hop.** V_spec runs in the container, and run_harness's JSON line did not send `via`, so the first rebuild still showed the `fq_call` rule. Fixed in 6ca70e2: one key in `progstore.RUN_HARNESS`, read back in `gate.breakdown_from_container`, with a test.
- **Stale images.** `docker rmi` cannot delete an image that a container (running or exited) still uses, and the lock recipe hid its errors. One run then reused another branch's base image, failing `test_transitive_pyyaml_fixture_is_admitted_through_the_real_gate` with `VSpecResult` lacking `via`. The shared recipe is now `freeze-test/docker-fresh.sh`: it waits for and removes those containers, and stops if an image survives. A second leak: `pytest tests/unit` without `-m "not slow"` runs `test_resolve_sandbox.py::test_resolves_a_real_symbol_in_the_container`, which builds the pyyaml image from the running checkout outside the lock. Offline runs now use `pytest tests/unit -m "not slow" -o addopts=""`.

## See also
- [[2026-11-10-witness-check]] - the decision
- [[2026-11-08-m-as-dependency-test]] - the before run's setup
