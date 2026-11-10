---
title: "A not_affected witness names the check behind its rule; transitive rules name the wrapper (#99 points 1 and 3)"
type: decision
status: stable
sources: [../../src/vexds/build/writer.py, ../../src/vexds/verify/spec.py, ../sources/2026-11-10-witness-check-99.md]
updated: 2026-11-10
updated_by: claude
---

**Decision (2026-11-10, before the freeze).** A not_affected sample's witness is the check that establishes its `struct.rule`: V_spec, and for component_not_present also V_dyn's `component_absent` probe. V_stat's outcome is evidence. When V_spec counted the app's calls to a transitive wrapper M (`reach_via`), the VCNIEP and VCCA rules name that wrapper call, and the witness says so (`via`). Point 2 of #99 (V_spec's VCCA input forms) comes after the freeze.

## Why

- **Point 1.** The witness took `tool`, `query` and `result` from V_stat, while `struct.rule` states a property V_spec checks. On a mutant that keeps the call, V_stat is expected to alert. The admitted sample then said `"result": "alert"` next to a rule saying the call is stubbed, dead or constant: VCNP on every engine; CNP; and VCNIEP and VCCA where V_stat only checks presence.
- **Point 3.** Since #108 a transitive mutant rewrites the app's call to M, and M is unchanged. The rule talked about `fq_call` (`yaml.load`), which only M calls.

## What the witness says

```
not_affected   kind   static_analysis_evidence (unchanged)
               tool   {"name": "V_spec", "version": "libcst 1.1.x"}
                      CNP: {"name": "V_spec+V_dyn", "version": "libcst 1.1.x, vexds-dyn 0.1.0"}
               query  {"justification": <j>, "checks": ["V_spec"(, "V_dyn:component_absent")]}
               result "holds" | "violated"
               struct {"rule": ..., "location_calls_found": n(, "via": [<wrapper>, ...])}
evidence.v_stat_alerts[0] gains "tool" and "result" (alert | no_alert) next to rule, count, engines
affected       unchanged (coverage.py execution trace)
```

With `via`, the VCNIEP and VCCA rules read: "every call from the app to the wrapper (`config_ingest.parse_config`), the only route to the vulnerability location, is dominated by a statically-false predicate", and likewise "every adversary-controllable argument of the app's calls to the wrapper ..., is a constant literal". VCNP's and CNP's rules are about the library and the image, so they stay.

## How

- `build/writer.py`: `_build_witness` (V_spec, `component_absent`), `_build_evidence` (V_stat's tool and result), `WRAPPER_RULES`.
- `verify/spec.py`: `VSpecResult.via` holds the `reach_via` wrappers `v_spec` counted; its details name them.
- `via` comes from V_spec's result, not the seed. A mutant checked on M's own file (M in the workdir, `reach_via` cleared) keeps the `fq_call` rule. A provided transitive app without `app.deps` gets the wrapper rule.
- The container hop carries it: `"v_spec_via"` in `store/progstore.RUN_HARNESS`, read back in `verify/gate.breakdown_from_container`.
- An obfuscation gets the attack run only, so a CNP obfuscation takes its parent mutant's `component_absent` reading, marked `"inherited_from": <parent sample id>` in its evidence: it runs in the parent's image, and the probe reads the image, not app.py (`build/run.py:_emit_obfs`, #121 review).
- Tests: `tests/unit/test_witness_rules.py`.

## Choices taken (also in `.claude/FREEZE-DECISIONS.md` for Jawed's review)

- The kind stays `static_analysis_evidence` rather than a new `structural_check`, so the paper's two kinds and their readers stay.
- A transitive VCNP witness has no `via`: gate.py rebuilds that V_spec result (the library check). One line in gate.py adds it, after #109.
- No wrapper rule for inline_mitigations: #99 names VCNIEP and VCCA, and no transitive VCIM sample is built.

## Consequences

- Samples built before this change keep the old witness. The rebuild for the freeze writes the new one. `vexds migrate-layout` still rewrites an old sample's witness `tool` (pre-#78 V_stat), which is right for those samples.
- The paper's Appendix A example of a witness should be taken from a rebuilt sample.

## See also
- [[2026-11-10-witness-check-99]] - before and after on pyyaml
- [[2026-11-05-vspec-cases]] - V_spec's cases A, C, T
