---
title: Synth targets - one seed-driven synthesizer, app and PoC requestable separately
type: suggestion
status: draft  # decided 2026-09-30; phases 1-4 implemented on claude/synth-targets, see the decision page
sources: [../../src/vexds/build/synth.py, ../../src/vexds/build/synth_transitive.py, ../../src/vexds/build/run.py, ../../src/vexds/spec/models.py, ../../src/vexds/evaluate/metrics/rq1.py, ../concepts/vdyn-flow.md, poc-form.md, vdyn-probes.md]
updated: 2026-09-30
updated_by: claude
---

> **Decided 2026-09-30**: all open questions answered, see [[2026-09-30-synth-targets]].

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
   — **Answered by the user 2026-09-30: the whole app dir**, see Review.
3. **Should `canonical_payload` survive at all**, once it is only a hint? Giving the PoC arm
   nothing but the app and the expected effect is a stricter, more honest test. — **Answered
   by the user 2026-09-30: no**, see Review.
4. **Per-target `prompt_id`** changes `sample.json` shape and `rq1.py`. Acceptable break, or
   does it need a versioned reader for the committed datasets? — **Answered by the user
   2026-09-30: nested map, readers handle both shapes**, see Review.

## Review (2026-09-30)

Phase-1 review against branch `claude/poc-form` (tip `46220e3`, this branch's base). This
section records what was verified, what the user has answered, and what is still open. Open
items are **questions to the user, not decisions**.

> A first version of this section (commit `1c62095`) contained four errors, corrected here:
> it claimed `canonical_payload` never names the observable (false, see Q3); it counted
> "6 of 20" seeds needing gadget construction (it is 14); it cited a grep of the seed-split
> scope that was never run; and it claimed the whole app interface is derivable from
> structured fields (only port/method/path/content-type are, see "Open risk").

### Claims re-verified against the code

poc-form did not touch `synth.py`, `synth_transitive.py` or `run.py`
(`git diff 24a9d15..46220e3 -- src/vexds/build/run.py` is empty), so the line references in
this page still hold:

| Claim | Where | Status |
|---|---|---|
| `prompt_template` read in exactly one place | `synth.py:244` | confirmed |
| `category == deserialization` branch | `synth.py:210` | confirmed |
| transitive output adapted to the single-string shape | `run.py:401-404` (`SimpleNamespace`) | confirmed |
| ad-hoc `prompt_id` strings | `run.py:153` (`app-mode`), `run.py:417-418` (`frozen-reuse`) | confirmed |
| downstream consumes one `app_py` string | `.app_py` is read only in `run.py` and `cli/__init__.py`; `mutate`/`obfuscate`/`progstore` receive the source as an argument | holds, via those two callers |

Found while checking Q4 (pre-existing, not caused by this proposal):
`spec/models.py::Provenance` declares no `model_config`, so pydantic's default
`extra="ignore"` applies. `make_sample` puts `synth_backend` into the provenance dict
(`build/writer.py:247`), `Provenance` has no such field, and it is dropped: no committed
`sample.json` in `datasets/paper10*` carries it. Any new provenance field (Q4) is dropped the
same way unless `Provenance` declares it.

### Q2: does the PoC prompt see the wrapper package? (answered by the user, 2026-09-30)

**The whole app dir**: `app.py` plus the wrapper package. The options as they were put:

Facts: for a transitive seed, `app.py` never imports the library; only the wrapper M does
(`synth_transitive.py` SYSTEM prompt, P→M→L). So the only place the real sink call is visible
is M. `sink_recipe` stays out of the PoC prompt in either option (§B).

- **Whole app dir (app.py + M).** Matches decision §2 ("the app's own source is given to the
  PoC synthesiser"). M is written by the app target, not hand-authored. Cheating is left to
  the §C guards.
- **`app.py` only.** Stricter. The PoC arm then sees the endpoint but nothing about the sink
  call shape.

### Q3: does a reference payload survive? (answered by the user, 2026-09-30)

**No.** The PoC is now a script, and `canonical_payload` is no longer carried. The
"payload shape" row leaves the §B section catalogue, and the PoC prompt gets the app source
and `cve.exploit.expected_effect` only.

This is consistent with §C, because the payloads name the observable or drift away from it.
Checked over the 20 seeds:

| payload contains | seeds |
|---|---|
| the seed's own `side_effect_path` | 13 |
| the canary address `http://127.0.0.1:9302/pwn` | 2 (both pyjwt) |
| `/tmp/vexds_pwned`, but the seed checks `/tmp/vexds_hit_f7_N` | 4 transitive: ai-prompter, monai, snorkel, terminal-controller |
| no path (`{"name": "evil_table.pkl", "data_b64": ""}`) | 1: ply transitive |

The third row is the drift this page warns about under "Problems today": the reference
payload and the verifier's observable disagree for 4 seeds. The direct seeds' `prompt_template`
prose names the marker path as well.

What still reads the field in code today (for whoever removes it; the seed-side deletion
belongs to the seed-file split):

| Consumer | Use |
|---|---|
| `build/run.py:149` `stage_affected` | the PoC body for staged `app:` seeds |
| `build/run.py:319` `_retarget` | carries a *generated* `poc_body` through the seed copy to V_dyn and `--reuse-app` |
| `build/synth_transitive.py:172` | the "reference exploit shape" line of the transitive **app** prompt |

The third one is an **app**-prompt input, not a PoC-prompt input, so dropping it changes the
transitive app prompt as well.

### Q4: per-target `prompt_id` in `sample.json` (answered by the user, 2026-09-30)

**The nested map** (§G), replacing the flat keys, with readers handling both shapes.
`spec/models.py` may be edited for it. Recorded in [[2026-09-30-synth-targets]]. The facts and
options as they were put:

Facts:
- 586 committed `sample.json` files (`paper10`, `paper10-direct`) carry flat
  `synth_prompt_id` / `synth_model`, values `rho_syn_v1` and `rho_syn_transitive_v1` only.
- Readers of those keys: `evaluate/metrics/rq1.py:80-81` (into `FROZEN.json`),
  `build/run.py:437-439` (`_frozen_provenance`, for `--reuse-app`), `store/migrate.py`,
  `tests/unit/test_reuse_app.py`.
- Because of `extra="ignore"` above, either shape needs a field on `spec/models.py::Provenance`.
  The handoff says not to touch `spec/models.py`. Whether that covers the *sample* models
  (`Provenance`, `Sample`) or only the *seed* models has not been checked with the
  seed-file-split owner.

Options:
- **Additive flat fields** (`synth_app_prompt_id`, `synth_poc_prompt_id`, ...) next to the
  existing ones. Old readers keep working. It is not yet decided what the old flat
  `synth_prompt_id` should hold for a two-call sample.
- **Nested `synth: {app: {...}, poc: {...}}` map** as §G proposes, with readers updated to
  handle both shapes for the committed datasets.

### Open risk: can the declared app interface be derived for all 20 seeds? (answered by the user, 2026-09-30)

**Yes, because the body format is the app's own choice, not part of the declared interface.**
The seed declares port, transport, method, path and content-type (structured for all 20). The
app target picks the body shape, and the PoC reads it from the app source (decision §2). So
the 7 seeds whose body format has no structured source need nothing new. Evidence:

**Port, transport, method, path and content-type: yes, for all 20.** They are explicit keys
in every seed's `synth:` / `synth.poc:` block, not pydantic defaults. The 5
`tests/fixtures/seeds/` add the only non-HTTP transports (`file` with `argv_template`,
`stdin`), also structured.

**The body format: no, for 7 of 20.** It lives in prose or in `canonical_payload`:

| seed | port | endpoint | body format | where the body format lives today |
|---|---|---|---|---|
| ai-prompter (direct) | 8236 | POST /render text/plain | raw template text | prose (`prompt_template`), but raw is the default reading |
| banks (direct) | 8234 | POST /render text/plain | raw template text | same |
| giskard-agents (direct) | 8235 | POST /chat text/plain | raw chat message | same |
| **monai (direct)** | 8231 | POST /load text/plain | **base64 of a pickle** | **prose only** |
| **ply (direct)** | 8232 | POST /load text/plain | **base64 of a parser table** | **prose only** |
| pyjwt (direct) | 8223 | POST /verify text/plain | a URL (the jwks_uri) | prose, raw text |
| pyyaml (direct) | 8200 | POST /parse application/x-yaml | raw YAML | content-type says it |
| **snorkel (direct)** | 8230 | POST /load text/plain | **base64 of a model file** | **prose only** |
| terminal-controller (direct) | 8233 | POST /run text/plain | raw command text | prose, raw text |
| utcp-cli (direct) | 8221 | POST /run text/plain | raw tool argument | prose, raw text |
| ai-prompter (transitive) | 9119 | POST /render text/plain | raw template text | `canonical_payload` |
| **banks (transitive)** | 5000 | POST / application/json | **JSON `{template, variables}`** | **`canonical_payload` only** |
| **giskard-agents (transitive)** | 7199 | POST / application/json | **JSON `{message}`** | **`canonical_payload` only** |
| monai (transitive) | 9123 | POST /load text/plain | base64 (by the SYSTEM prompt's binary rule) | `synth_transitive.SYSTEM` |
| **ply (transitive)** | 9321 | POST / application/json | **JSON `{name, data_b64}`** | **`canonical_payload` only** |
| pyjwt (transitive) | 5000 | POST /verify text/plain | a URL | `canonical_payload` |
| pyyaml (transitive) | 9234 | POST /ingest text/plain | raw YAML | `canonical_payload` |
| snorkel (transitive) | 9019 | POST /models/upload text/plain | base64 (SYSTEM binary rule) | `synth_transitive.SYSTEM` |
| terminal-controller (transitive) | 9119 | POST /run text/plain | raw command text | `canonical_payload` |
| **utcp-cli (transitive)** | 8070 | POST / application/json | **JSON `{payload}`** | **`canonical_payload` only** |

The Q3 answer removes `canonical_payload`, and the seed split removes `prompt_template`.
After both, the bold rows' body format has no source in the seed. Whether that matters
depended on a question the user answered as above: is the body format part of what the seed declares
the app must expose (§2 "authoritative for construction")? Or is it the app target's own
choice, which the PoC then reads from the app source (§2 "authoritative for reaching it")?
Base64 was needed only because the PoC used to be a text string; a `poc.py` script can send
raw bytes.

## See also
- [[poc-form]] - the `poc.py` artifact the `poc` target emits
- [[vdyn-probes]] - what judges the result; §C is the interface between the two
- [[vdyn-flow]] - current behaviour, with the step numbers used here
