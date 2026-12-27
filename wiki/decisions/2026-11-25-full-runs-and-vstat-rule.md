---
title: "Every OBF variant gets the harmless run, an affected one also the fixed run; V_stat gates every synthesized program and no provided one"
type: decision
status: draft
sources: [../../src/vexds/build/run.py, ../../src/vexds/verify/gate.py, ../../src/vexds/verify/probes/registry.py, ../../src/vexds/spec/models.py, ../../src/vexds/spec/v2.py, ../../src/vexds/harvest/facts.py, ../../datasets/paper10/spec/seeds/, ../../datasets/paper10-direct/spec/seeds/, ../../handoff/2026-11-25-full-runs-and-vstat-rule.md]
updated: 2026-11-25
updated_by: claude (vex-ds-v4-65)
---

Two rules Jawed decided on 2026-11-25, for the next rebuild. Status `draft` until it is built and run.

## 1. Which runs each sample gets

| Sample | Attack run | Harmless run (`--benign`) | Fixed run (L@v_fix) |
|---|---|---|---|
| Affected parent | yes | yes | yes (unchanged) |
| Mutant (not_affected) | yes | yes | **no**, recorded `n/a` |
| OBF variant of an affected parent | yes | **yes** (new) | **yes** (new) |
| OBF variant of a mutant | yes | **yes** (new) | **no**, recorded `n/a` |

**The fixed run runs only where the attack shows the effect.** It is a contrast: the effect appears with
the vulnerable version and disappears with the fixed one, so the effect is the library's bug and not the app's
or the PoC's. A not_affected sample shows no effect, so there is nothing to remove:
- VCCA and VCNIEP: the program is unchanged except L's version; the run repeats "no effect".
- CNP: L is absent; installing L@v_fix puts it back, so the program is no longer the CNP sample.
- VCNP: L's vulnerable functions are dummies; installing L@v_fix overwrites them, same problem.

Jawed first asked for the fixed run on every candidate ("if we need to go cleaner, let's go fully"); after the
reasoning above he narrowed it (2026-11-25). The `n/a` is written to the record (`metrics.json`, `fixed_run`)
so that a missing run reads as decided, not forgotten.

**The harmless run goes to every OBF variant**, with the roles of the sample it was made from: the parent's
(affected roles) or the mutant's justification roles (`JUSTIFICATION_BENIGN_ROLES`). Until now a variant got
the attack run only, while the checks that decide a not_affected label run in the harmless run: VCCA's constant
reaches the vulnerable function, CNP's component is absent and the feature-off error is handled, VCNIEP's and
VCNP's feature-off error is handled. So an OBF variant of a VCCA mutant was kept on "the attack did nothing"
alone. A CNP variant no longer inherits its parent's `component_absent` reading: it measures its own.

A variant the new runs reject is `under_investigation`, like any other rejected variant (with the separate
stores, it lands in `D_rej`).

## 2. When V_stat gates admission

> **Replaced on 2026-12-27** by [2026-12-27-vstat-gates-provided-apps](2026-12-27-vstat-gates-provided-apps.md): V_stat gates a provided app too.

- **Synthesized program** (`consumer: synthesized`): V_stat always gates. `v_stat.mode` must be `hard`.
- **Provided program** (`consumer: provided`, a real project): V_stat is run and recorded but never gates.
  `v_stat.mode` must be `advisory`.

The field `v_stat.mode` stays (Jawed, 2026-11-25), but it is no longer a per-seed choice: the seed loader
rejects a seed whose mode does not match its consumer. The gate is unchanged (`v_stat_required = mode == "hard"`).
The harvester writes only synthesized seeds, so it always writes `hard` (`HarvestFacts.vstat_mode` no longer
proposes `advisory` for deserialization). `vexds seed transitive` copies a direct seed's verification block,
which is now always `hard`.

Seeds that change (synthesized, were `advisory`): owlmixin D/T, transmute-core D/T, pyyaml-2017-18342 (D),
monai-T, snorkel-T. Every real-world seed already was `advisory`.

**Why.** "Advisory" was meant for file-mediated sinks where static taint is blind
(`wiki/raw/v3-docs/LIMITATION-transitive-synth-recipe.md`). On `rebuild-2026-11-22/all/` hard mode changes
nothing for owlmixin, transmute-core and monai-T (both engines find the path) and drops snorkel-T (12 samples:
`LabelModel.load` reads a file the consumer wrote). For a program we generate, a path the engines cannot follow
is a property of the program we chose to write; for a real project we do not choose the code, so V_stat there is
evidence only (35 of 47 hard-mode drops were real-world samples, 8 of 9 apps emptied).

**snorkel-T** is rebuilt with `--reuse-app` like every seed (no LLM key, so SYNTH cannot write another consumer)
and is expected to be dropped, with the reason recorded.

## 3. A rebuild reproduces the OBF code it reuses (Jawed, 2026-11-25)

The obfuscators hash their new names with a salt, which was the parent's fresh (random) sample id, so every
build wrote different OBF code and the NAT verdicts on the previous variants could not be reused. With
`--reuse-app`, an obfuscation is now salted with its parent's sample id **in the reused build**
(`_reused_sample_id`, either store layout), and the salt is recorded in `provenance.obfuscation.salt`.
Checked before the change: re-obfuscating each parent of `rebuild-2026-11-22/` with its old id gives the stored
variant byte for byte, 266 of 266. A generator's verdict on an old sample can then be carried to the new sample
with the same program (same files, same hash); only samples without such a match need a new generator run.

On `rebuild-2026-11-25` (`vexds carry-verdicts`), 91 pairs did not match:
- **70 synthetic-direct samples** (6 seeds) differ only in `shared/requirements.lock`. The rebuild re-resolves the
  lock, and unrelated packages moved to newer patch releases (certifi, charset-normalizer, filelock, boto3/botocore,
  grpcio, Markdown, sse-starlette). Jawed (2026-11-26) accepted carrying them: `--accept-lock-drift`, with the changed
  pins in `carried_from.lock_drift`. A change of the seed library's own pin, or of any code, still blocks the carry.
- **21 realworld-direct samples** differ in `code/app.py`: `--reuse-app` stages a real direct app from its seed
  spec, and main's spec still has the deployment glue with a header comment and `noqa` marks (the glue cleanup
  that rebuild-2026-11-22 used is not in main). Jawed (2026-11-26) chose to rebuild realworld-direct from the
  rebuild's commit plus the clean glue instead of a new NAT run: 21 of 21 then hold the same program as
  rebuild-2026-11-22 and every verdict is carried. The commented build is kept aside, not used.

After the carry every sample of the six parts has its three NAT verdicts; none needs a generator run. Against
rebuild-2026-11-22, the only seed whose outcome changed is snorkel-T (dropped by the V_stat rule, as expected):
the OBF harmless and fixed runs rejected no variant.

## Related
- [[2026-11-10-witness-check]]: V_stat is evidence, never the witness.
- [[2026-11-11-seed-transitive-command]]: the transitive seed copies the direct seed's V_stat block.
- `handoff/2026-11-25-separate-stores-rej-obf.md` merges first; this change rebases on it.
