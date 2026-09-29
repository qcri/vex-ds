---
title: Synth targets - one seed-driven synthesizer, app and PoC requestable separately
type: suggestion
status: draft
sources: [../../src/vexds/build/synth.py, ../../src/vexds/build/synth_transitive.py, ../../src/vexds/build/run.py, ../../src/vexds/spec/models.py, ../../src/vexds/evaluate/metrics/rq1.py, ../concepts/vdyn-flow.md, poc-form.md, vdyn-probes.md]
updated: 2026-09-29
updated_by: claude
---

**Idea.** Collapse the two synthesizers (`synth.py`, `synth_transitive.py`) into one whose
prompt is **assembled from seed fields, never carried as prose inside the seed**, and make
**app** and **PoC** two independently requestable synthesis targets. Nothing is implemented.
This page is for review. Companion proposals: [[poc-form]] (the artifact the `poc` target
emits) and [[vdyn-probes]] (what judges the result). Current behaviour: [[vdyn-flow]].

> **Field names here are provisional.** A parallel piece of work is splitting the seed YAML
> into separate app / poc / verifier files. The *shape* below is the proposal; exact field
> names follow that split. See "Mapping to the seed-file split".

## Problems today

| Problem | Where |
|---|---|
| Two synthesizers, two prompt builders, one task. | `synth.py::_build_messages`, `synth_transitive.py::_build_task` |
| The direct arm's prompt is hand-written prose **per seed**; the transitive arm's is metadata-only. The two arms are not comparable. | `synth.prompt_template` vs `synth.sink_recipe` |
| That prose restates fields the seed already carries (port, endpoint, marker path), so it can drift out of sync with them. | [[vdyn-flow]] §1 |
| A failed PoC throws away a working app: the retry loop regenerates both. | `run.py::synth_with_retry` |
| Cost and difficulty of "write the vulnerable app" and "write the exploit" are conflated in one admission rate. | `evaluate/metrics/rq1.py:67-81` |
| `prompt_id` uses ad-hoc strings (`app-mode`, `staged-transitive`, `frozen-reuse`) to mean "not generated". | `run.py:153,418` |
| Synth branches on `category == deserialization`, a second taxonomy beside the CWE one probes would use. | `synth.py:210` |

## Design

### A. One synthesizer, two targets

```
synthesize(seed, targets, given=None) -> SynthResult
```

| targets | emits | needs |
|---|---|---|
| `{app}` | `app.py` (+ wrapper package when transitive) | the seed only |
| `{poc}` | `poc.py` ([[poc-form]]) | the seed **and a concrete app** (`given.app_dir`) |
| `{app, poc}` | both, one call (today's behaviour, cheapest) | the seed only |

**The asymmetry is the design.** The app is a function of the spec alone. The PoC is a
function of the spec *and* an app: you cannot write an exploit client without knowing the
endpoint or CLI shape it must drive. Everything else follows.

`{app, poc}` is the **union of the two section lists**, not a third hand-maintained prompt.
Start with `app` and `poc`; add the combined mode later as a cost optimisation only. It is
also the mode that destroys the ablation's independence (§E), so it should not be the default
for paper runs.

### B. Prompt assembly

One **section catalogue**; a target selects from it. No per-seed prose anywhere.

| Section | app | poc | Built from |
|---|---|---|---|
| role | builder | exploit client | constant per target |
| target | ✅ | ✅ | `cve.id/cwe`, `library.purl/version`, `location.fq_call/module`, `safe_alternatives` |
| topology | ✅ | ✕ | derived from `location.reach_via`: empty ⇒ single file; set ⇒ P→M→L, app must not import L |
| call form | ✅ | ✕ | `synth.sink_recipe` |
| payload shape | ✕ | ✅ | `cve.exploit.canonical_payload` |
| app interface | ✕ | ✅ | `app.launch` ([[poc-form]] §B) |
| the app's source files | ✕ | ✅ | `given.app_dir` |
| expected effect | ✅ (must not produce it) | ✅ (must cause it) | `cve.exploit.expected_effect` — see §C |
| output schema | ✅ | ✅ | derived from target + topology |

Two consequences:

- **Each field gets exactly one consumer.** `sink_recipe` is app-only (how to *call* the
  library); `canonical_payload` is PoC-only (what *input* makes the call dangerous). That is
  the justification for both existing. Today `canonical_payload` is used directly as the PoC
  body for staged seeds (`run.py:149`); here it stops being the PoC and becomes reference
  shape.
- **The PoC prompt does not get `sink_recipe`.** With the app source supplied, the real call
  is visible in it. Keeping the recipe out stops hand-tuned library knowledge leaking into the
  exploit arm, which would contaminate the ablation.

### C. State the effect, never the check

**The prompt names the expected effect in the CVE's own terms. It never names the observable
the verifier watches for.** Telling a generator which check it is graded on invites it to find
the cheapest way to satisfy that check, which is rarely the vulnerability. If the app prompt
says "do not create *this path*" and the PoC prompt says "make *this path* appear", the oracle
has been handed to the thing under test.

Consequence: [[vdyn-probes]] owns the observable; the synth prompt reads
`cve.exploit.expected_effect`. If a PoC achieves a real effect that no probe observes, that is
a retry — the cost of keeping the oracle unleaked.

Three guards make gaming hard, and the second is the strongest:

| guard | what it stops |
|---|---|
| `require_library_reach` | an effect produced without driving the library's own vulnerable function |
| **the affected / not_affected differential** | **the same PoC is re-fired at every mutant; a PoC that games the oracle by a route unrelated to the sink also fires on the VCNP mutant, so that mutant fails `not_affected` and the sample is rejected** |
| a probe that watches a *region* rather than a named path (proposed in [[vdyn-probes]] review) | the prompt never needing to name a path at all |

### D. Outputs

```python
@dataclass
class SynthResult:
    app_files: dict[str, str] | None   # None => not requested, or staged/reused
    poc_py: str | None
    targets: frozenset[str]
    per_target: dict[str, TargetProvenance]   # model, prompt_id, backend, tokens
```

Keep an `app_py` property returning `app_files["app.py"]` so `cli/`, `run.py`, `mutate`,
`obfuscate` and `progstore` keep working unchanged — they all consume a single source string
today. Making the whole pipeline files-native is separate, larger work. Token accounting is
**per target**, which is what makes the cost split in §E measurable.

### E. Attributable retries, and the ablation

With [[vdyn-probes]] reporting *which* property failed, a rejection names the culprit:

| Failure signal | At fault | Regenerate |
|---|---|---|
| not runnable (never started / port never bound) | app | app |
| V_spec: no call to `fq_call` | app | app |
| effect observed but `library_function_reached` false | app (produced it itself) | app |
| runnable, V_spec ok, no effect observed | **PoC** | **PoC only** |

The last row is the common failure and today it costs a full app regeneration. Budgets become
`--retry-app N` / `--retry-poc M`.

Generating `{app}` then `{poc}` as two calls also makes **app-difficulty** and
**exploit-difficulty** separately measurable, instead of collapsed into one admission rate.
In a single `{app, poc}` call they are not independent, because the model sees its own app
while writing the exploit — so the ablation must use two calls, and that is a deliberate cost.

### F. CLI

```
vexds synth --seed <id> --target app
vexds synth --seed <id> --target poc --app-from <dir|dataset>
vexds synth --seed <id> --target both          # later, optimisation only
vexds build ... --retry-app N --retry-poc M
```

`--target poc --app-from` covers three cases that cannot get a generated PoC today: staged
fixtures (`app:` mode), reuse-app runs, and re-exploiting an already-admitted app after a new
probe is added.

v1 of `--app-from` simply reads the app's files into the prompt; an analysis pass (enumerate
endpoints, locate the sink) is a later step, not v1.

### G. Provenance

`prompt_id` becomes per target (`rho_app_v1`, `rho_poc_v1`) and `sample.json` records a map:

```json
"synth": {"app": {"prompt_id": "staged", "model": null},
          "poc": {"prompt_id": "rho_poc_v1", "model": "..."}}
```

This replaces the ad-hoc `app-mode` / `staged-transitive` / `frozen-reuse` strings and lets
`evaluate/metrics/rq1.py` report app-cost and PoC-cost separately instead of a flat set.

## Mapping to the seed-file split

A parallel piece of work splits the seed YAML into separate files. That decomposition and the
target split above are **the same decomposition**, which is mutual validation that both are
cut in the right place:

| file | feeds |
|---|---|
| `seed.yaml` (cve, library, category) | both prompts |
| `app.yaml` (topology / `reach_via`, `sink_recipe`, `launch`) | app prompt |
| `poc.yaml` (payload shape) | poc prompt |
| `verifier.yaml` (probes, v_spec, v_stat) | V, not synth at all |

Launch info lives in `app.yaml` but is read by **both** prompts — the app must build it, the
PoC must reach it. Files are storage boundaries, not read boundaries.

**The seed migration belongs to that split, not to this page.** Deleting `prompt_template` and
dissolving `PocSpec.transport` means rewriting 20 YAML files, which is what the split already
does. Two work items rewriting the same files is what AGENTS.md forbids.

## What this deletes

- `synth_transitive.py` entirely; the two retry loops in `run.py` merge into one
- `SynthSpec.prompt_template` (read in exactly one place, `synth.py:244`)
- the `category == deserialization` branch (`synth.py:210`) — the last taxonomy inside synth,
  which frees [[vdyn-probes]] to key on CWE without a split brain

## Phases

1. Section catalogue + one prompt builder, rendering the current two prompts. No behaviour
   change beyond the unification.
2. `--target` split, `SynthResult`, per-target provenance.
3. Split retry budgets and the failure→target attribution table (§E).
4. Delete `synth_transitive.py` and collapse the `run.py` loops.
5. Golden-prompt snapshots: render all 20 seeds × both targets with **no LLM call** and commit
   them, so the diff is reviewable text. Then `make test-slow` on fresh images.
6. Parity and rebuild — shared with the other two proposals, paid once.

Depends on [[poc-form]] for the `poc` target's output format, and on [[vdyn-probes]] only for
the §C effect-not-check rule.

## Known risks and gaps

- **Expect the direct arm to score worse.** Its prompts are hand-tuned per fixture; replacing
  them with metadata + recipe will likely lower admission. That is the *result* — it is what
  makes the two arms comparable — but it must be expected, not discovered.
- **Two calls cost more than one**; the PoC call re-sends the app source as input tokens.
  Cheaper than regenerating both when only the exploit failed, but not free.
- **The PoC arm can cheat.** Seeing the app source, a model may target something the app does
  trivially. §C's three guards are the defence; this should be measured, not assumed.
- **Every sample changes**, so both datasets rebuild and every paper number is reproduced
  through `vexds report`. Shared cost — pay it once, after all three proposals land.
- Field names pending the seed-file split.

## Questions for the reviewer

1. **Is the ablation worth its cost?** Two calls per seed, app source re-sent, to get separate
   app- and PoC-difficulty numbers. A research question we want, or is one combined call
   enough for the paper?
2. **What does the PoC prompt see** — `app.py` only, or the wrapper package too? The wrapper
   shows the real sink call, which helps shape the payload but also makes cheating easier.
3. **Should `canonical_payload` survive at all**, once it is only a hint? Giving the PoC arm
   nothing but the app and the expected effect is a stricter, more honest test.
4. **Per-target `prompt_id`** changes `sample.json` shape and `rq1.py`. Acceptable break, or
   does it need a versioned reader for the committed datasets?

## See also
- [[poc-form]] - the `poc.py` artifact the `poc` target emits
- [[vdyn-probes]] - what judges the result; §C is the interface between the two
- [[vdyn-flow]] - current behaviour, with the step numbers used here
