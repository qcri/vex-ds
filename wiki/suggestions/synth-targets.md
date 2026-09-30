---
title: Synth targets - one seed-driven synthesizer, app and PoC requestable separately
type: suggestion
status: draft
sources: [../../src/vexds/build/synth.py, ../../src/vexds/build/synth_transitive.py, ../../src/vexds/build/run.py, ../../src/vexds/spec/models.py, ../../src/vexds/evaluate/metrics/rq1.py, ../concepts/vdyn-flow.md, poc-form.md, vdyn-probes.md]
updated: 2026-09-30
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
   enough for the paper? — **Decided** (decision page §1): two calls, not a combined default.
2. **What does the PoC prompt see** — `app.py` only, or the wrapper package too? The wrapper
   shows the real sink call, which helps shape the payload but also makes cheating easier.
   — see Review below.
3. **Should `canonical_payload` survive at all**, once it is only a hint? Giving the PoC arm
   nothing but the app and the expected effect is a stricter, more honest test. — see Review.
4. **Per-target `prompt_id`** changes `sample.json` shape and `rq1.py`. Acceptable break, or
   does it need a versioned reader for the committed datasets? — see Review.

## Review (2026-09-30)

Phase-1 review pass: claims re-checked against the code on branch `claude/poc-form` (tip
`46220e3`, which this branch is based on), and the two questions the decision page left open
for this page. Recommendations only — the user decides; nothing below is implemented.

### Claims re-verified against the code

Nothing in `synth.py`, `synth_transitive.py` or `run.py` moved: poc-form only touched
`verify/dyn.py`, `store/progstore.py`, the transitive fixtures, and tests
(`git diff 24a9d15..46220e3 -- src/vexds/build/run.py` is empty). Every line reference in this
page's "Design" and "What this deletes" sections still points at the described code:

| Claim | Where | Status |
|---|---|---|
| `prompt_template` read in exactly one place | `synth.py:244` (`_build_messages`) | confirmed |
| `category == deserialization` branch | `synth.py:210` | confirmed |
| `run.py` adapts `TransitiveSynthOutput` → the shape the rest of the pipeline consumes | `run.py:401-404` (`SimpleNamespace` in `_generate_transitive_closure`) | confirmed |
| ad-hoc `prompt_id` strings for "not generated" | `run.py:153` (`"app-mode"`), `run.py:417-418` (`"frozen-reuse"`) | confirmed |
| `synth.app_py` consumed as a single string downstream | `cli/__init__.py`, `mutate.py`, `obfuscate.py`, `progstore.py` all read `synth.app_py`/`.model`/`.prompt_id`/`.backend` off the `SynthOutput`/`SimpleNamespace` shape, never `.files` | confirmed (grep) |

One thing **not** in the page, worth flagging before Phase 2: `spec/models.py::Provenance` has
no `model_config`, so it inherits pydantic v2's default `extra="ignore"`. Empirically,
`synth_backend` is *already* being silently dropped from every `Sample.provenance` today —
`make_sample` sets it, `Provenance` doesn't declare it, and `Sample.model_dump()` never emits
it (checked against a live `datasets/paper10*/**/sample.json`: the field is absent).
This is the same failure mode Q4 below would hit if a `synth: {app:.., poc:..}` map were added
without a matching model field — the write would succeed and silently produce a smaller
`sample.json` than intended, not an error. Pre-existing bug, not caused by this proposal, but
it means "just add the field to the dict `make_sample` builds" is **not sufficient**;
`spec/models.py::Provenance` has to gain the field too, which runs into the freeze below.

### Q2 — Does the PoC prompt see the wrapper package?

**Recommend: yes, the whole `given.app_dir`** (app.py + wrapper M for transitive seeds; app.py
alone for direct seeds, since there's nothing else to send).

Reasoning:
- The decision page (§2) already settled the *shape*: "the app's own source is given to the
  PoC synthesiser, which analyses what the app actually did." For a transitive seed, "the
  app" *is* P+M — app.py alone touches the vulnerable library not at all (that's the whole
  point of the P→M→L split), so withholding M would hand the PoC synthesiser a file that
  contains zero information about the sink's call shape. It could not do the one thing the
  decision page assigns it (§2: "authoritative for reaching it").
- This is different from `sink_recipe`, which the page already (correctly) keeps out of the
  PoC prompt (§B): `sink_recipe` is hand-authored library knowledge, written by us, about how
  L's API is genuinely called — exactly the kind of oracle leak §C is designed to prevent. The
  wrapper M is model-generated **by the app target**, not hand-tuned; showing it is showing
  the PoC synthesiser the same artifact a real attacker doing source review would have. That's
  a different trust boundary than a curated recipe.
- The cheating risk (an app.py trivial enough that the PoC targets a shortcut) is real but it's
  exactly what §C's guards already exist for — the not_affected differential re-fires the same
  PoC at the VCNP mutant, which fails if the "exploit" doesn't actually route through the sink.
  Withholding M doesn't remove that risk (a model can still guess/brute-force against app.py's
  HTTP surface); it just makes the honest case harder too.

### Q3 — Should `canonical_payload` survive as a hint?

**Recommend: keep it**, exactly as designed in §B (PoC-only, reference shape, not copied
verbatim). Do not remove it in this pass.

Reasoning:
- Several seeds need payload construction that is not effect-derivable at all from generic
  knowledge: `monai`/`ply`/`snorkel` need a `pickle.dumps(obj)` with a working `__reduce__`,
  and the three SSTI seeds (`ai-prompter`, `banks`, `giskard-agents`) need a Jinja2
  **sandbox-escape** gadget (`cycler.__init__.__globals__...`), which is a specific, known
  bypass technique, not something "expected_effect: arbitrary_code_execution" implies on its
  own. Dropping the hint risks collapsing PoC-arm admission toward zero for exactly the two
  hardest categories in the seed set (6 of 20 direct+transitive pairs — see the interface
  table below for the category split), which would confound "the PoC arm is a strict,
  honest test" with "the PoC arm cannot solve deserialization/SSTI at all," and the two are
  not the same finding.
- It does not leak the observable §C protects (`side_effect_path`, `canary_port` never appear
  in `canonical_payload` — confirmed by inspection of all 20 seeds' payload strings above).
  It leaks *exploit technique*, which is closer to what a real attacker would already know for
  a public CVE than to the verifier's own rubric.
- This can be revisited later as a stricter ablation (§B's own framing: "once it is only a
  hint") after a baseline admission rate exists to compare against. Removing it now, with no
  baseline yet, makes a null result ("PoC arm always fails") uninterpretable — can't tell
  difficulty from missing information.

### Q4 — Per-target `prompt_id`, `sample.json` shape, and the freeze

**Recommend: additive fields, not a breaking nested `synth` map**, and flag the schema
freeze as a real blocker for Phase 2/3 that needs the user's call now, not a discovery later.

- The committed datasets (`datasets/paper10/`, `datasets/paper10-direct/`, 586 `sample.json`
  files total) all carry a flat `provenance.synth_prompt_id` / `.synth_model` — never the
  proposed `"synth": {"app": {...}, "poc": {...}}` shape. Nothing today reads a versioned
  schema; `rq1.py`, `evaluate/generators/registry.py` and `store/migrate.py` all read the flat
  keys directly off the dict.
- Given the `extra="ignore"` finding above, a nested `synth` map **requires** a matching field
  on `spec/models.py::Provenance`, or it is silently dropped at write time — not a soft
  migration question, a hard requirement to touch that file.
- But `spec/models.py` is exactly the file this handoff is told not to touch ("a colleague is
  splitting the seed file into app/poc/verifier; build behind a thin accessor"). The freeze
  note in the handoff and in poc-form's "known risks" is written with `Seed`/`SynthSpec` in
  mind; `Provenance`/`Sample` are the **output** schema, not the seed schema, and are not part
  of what the seed-file split touches (grep confirms: no `Provenance`/`Sample` reference
  anywhere in the split's known scope). They may not actually be under the same freeze — but
  that's a reading, not a fact this session can confirm; worth a one-line check with the
  colleague before Phase 2 rather than assuming either way.
- Given that, the lower-risk shape: **add** `synth_app_prompt_id` / `synth_app_model` /
  `synth_poc_prompt_id` / `synth_poc_model` alongside the existing flat fields (kept populated
  for backward compat — e.g. `synth_prompt_id` = the PoC target's id, since that's the one
  that determines admission today). Old readers keep working unchanged; `rq1.py`'s
  `synth_prompt_ids`/`synth_models` sets and `FROZEN.json` need no versioned reader, only new
  optional fields to also collect. This still needs the `Provenance` model touched, so it does
  not remove the freeze question above — it only avoids compounding it with a breaking-shape
  question on top.

### Decision page's open risk — can `app.launch` be derived for all 20 seeds without hand-authoring?

**Yes for all 20**, with no hand-authoring: every field the decision page's §2 "app MUST
expose" would need is already present as **structured** (non-prose) YAML on every seed —
`synth.expected_port`, and `synth.poc.{transport,method,path,content_type,argv_template,
env_var}`. `app.launch` would be a rename/regroup of fields that already exist, not a new
per-seed prose field like `prompt_template`. Full table (10 `paper10-direct` + 10 `paper10`
seeds = "the 20"; the 5 `tests/fixtures/seeds/` entries are extra, included because they're
the only seeds exercising non-HTTP transports and prove the accessor needs to cover those too):

| seed | category | transport | port | method/path/content-type or argv | derivable? |
|---|---|---|---|---|---|
| ai-prompter-cve-2026-10478 (direct) | taint_style (SSTI) | http | 8236 | POST /render, text/plain | yes |
| banks-cve-2026-44209 (direct) | taint_style (SSTI) | http | 8234 | POST /render, text/plain | yes |
| giskard-agents-cve-2026-34172 (direct) | taint_style (SSTI) | http | 8235 | POST /chat, text/plain | yes |
| monai-cve-2025-58757 (direct) | deserialization | http | 8231 | POST /load, text/plain | yes |
| ply-cve-2025-56005 (direct) | deserialization | http | 8232 | POST /load, text/plain | yes |
| pyjwt-cve-2026-48522 (direct) | taint_style (SSRF) | http | 8223 | POST /verify, text/plain | yes |
| pyyaml-cve-2020-14343 (direct) | deserialization | http | 8200 | POST /parse, application/x-yaml | yes |
| snorkel-cve-2026-31223 (direct) | deserialization | http | 8230 | POST /load, text/plain | yes |
| terminal-controller-cve-2025-61492 (direct) | taint_style (cmdi) | http | 8233 | POST /run, text/plain | yes |
| utcp-cli-cve-2026-45369 (direct) | taint_style (cmdi) | http | 8221 | POST /run, text/plain | yes |
| ai-prompter-...-transitive | taint_style (SSTI) | http | 9119 | POST /render, text/plain | yes |
| banks-...-transitive | taint_style (SSTI) | http | 5000 | POST /, application/json | yes |
| giskard-agents-...-transitive | taint_style (SSTI) | http | 7199 | POST /, application/json | yes |
| monai-...-transitive | deserialization | http | 9123 | POST /load, text/plain | yes |
| ply-...-transitive | deserialization | http | 9321 | POST /, application/json | yes |
| pyjwt-...-transitive | taint_style (SSRF) | http | 5000 | POST /verify, text/plain | yes |
| pyyaml-...-transitive | deserialization | http | 9234 | POST /ingest, text/plain | yes |
| snorkel-...-transitive | deserialization | http | 9019 | POST /models/upload, text/plain | yes |
| terminal-controller-...-transitive | taint_style (cmdi) | http | 9119 | POST /run, text/plain | yes |
| utcp-cli-...-transitive | taint_style (cmdi) | http | 8070 | POST /, application/json | yes |
| *(extra)* pyyaml-cli-file-cve-2020-14343 | deserialization | file | 8198 | argv `["--config","{payload_path}"]` | yes |
| *(extra)* pyyaml-cli-stdin-cve-2020-14343 | deserialization | stdin | 8199 | (stdin write, no argv) | yes |
| *(extra)* pyyaml-cve-2020-14343 (fixture) | deserialization | http | 8200 | POST /parse, application/x-yaml | yes |
| *(extra)* banks-...-transitive (fixture copy) | taint_style (SSTI) | http | 5000 | POST /, application/json | yes |
| *(extra)* pyyaml-...-transitive (fixture copy) | deserialization | http | 9234 | POST /ingest, text/plain | yes |

Zero seeds need a fallback or hand-authored prose. Every `transport` variant present in the
schema (`http`, `stdin`, `file`; `argv`/`env` unused by any seed but structurally identical to
`file`) is covered by fields that are already explicit keys in the seed's `synth.poc:` block —
confirmed by diffing each seed's raw YAML against `PocSpec`'s field list, not just the parsed
defaults. This resolves the open risk: `app.launch` is safe to add as a schema concern without
reintroducing a `prompt_template`-shaped drift risk.

## See also
- [[poc-form]] - the `poc.py` artifact the `poc` target emits
- [[vdyn-probes]] - what judges the result; §C is the interface between the two
- [[vdyn-flow]] - current behaviour, with the step numbers used here
