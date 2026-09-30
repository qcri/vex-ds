---
title: Synth targets - what the PoC prompt sees, no reference payload, per-target provenance
type: decision
status: stable
sources: [../suggestions/synth-targets.md, ../../src/vexds/build/synth.py, ../../src/vexds/build/synth_transitive.py, ../../src/vexds/build/run.py, ../../src/vexds/build/writer.py, ../../src/vexds/spec/models.py, ../../src/vexds/evaluate/metrics/rq1.py, ../../datasets/paper10/spec/seeds, ../../datasets/paper10-direct/spec/seeds]
updated: 2026-09-30
updated_by: claude
---

Decisions taken by the user on 2026-09-30 that close the open questions of [[synth-targets]]
(design points 1 and 2 of the V_dyn rework). They build on [[2026-09-29-vdyn-rework]], which
already decided that synthesis runs as **two calls** (app, then PoC given that app) and that
the seed declares what the app must expose while the app's source is given to the PoC
synthesiser. The evidence for each point is in the "Review (2026-09-30)" section of
[[synth-targets]].

## 1. The PoC prompt sees the whole app directory

For a transitive seed that is `app.py` **and** the wrapper package M, not `app.py` alone.

**Why.** In a P→M→L app, `app.py` never imports the vulnerable library. Only M does, so the
sink call is visible nowhere else. `sink_recipe` still stays out of the PoC prompt: it is
hand-authored library knowledge, while M is written by the app target.

## 2. No reference payload

The PoC is a `poc.py` script ([[poc-form]]), so `cve.exploit.canonical_payload` is no longer
carried. The "payload shape" section leaves the prompt catalogue (§B of [[synth-targets]]). The
PoC prompt is built from the declared interface, the app's source and
`cve.exploit.expected_effect`.

**Supporting evidence.** The payloads named the observable the verifier checks, which §C
forbids. 13 of the 20 seeds carry their own `side_effect_path` and both pyjwt seeds the canary
address. They had also drifted: 4 transitive seeds' payloads target `/tmp/vexds_pwned` while
their verifier checks `/tmp/vexds_hit_f7_N`.

**Consequence.** Three code paths read the field today and have to stop:
`build/run.py:149` (staged PoC body), `build/run.py:319` (`_retarget` carries a generated body
through the seed copy), and `build/synth_transitive.py:172`. The last is an input to the
transitive **app** prompt, so that prompt changes too. Deleting the field from the seed schema
and YAML belongs to the seed-file split.

## 3. The declared app interface is port, transport, method, path and content-type

The body format is **the app's own choice**, not part of what the seed declares. The PoC
learns it by reading the app source.

**Why this settles the open risk of [[2026-09-29-vdyn-rework]].** Those five facts are explicit
structured keys (`synth.expected_port`, `synth.poc.*`) in all 20 `paper10` / `paper10-direct`
seeds, so the declared interface is derived without hand-authoring. It does not become a new
`prompt_template`. The body format has no structured source for 7 seeds: base64 exists only
in prose for monai, ply and snorkel (direct), and JSON keys exist only in `canonical_payload`
for banks, giskard-agents, ply and utcp-cli (transitive). Those 7 need nothing new, because the
body format is not declared. base64 was needed only while the PoC was a text string.

## 4. Per-target provenance is a nested map in `sample.json`

```json
"provenance": {
  "synth": {"app": {"prompt_id": "...", "model": "..."},
            "poc": {"prompt_id": "...", "model": "..."}},
  ...
}
```

It **replaces** the flat `synth_prompt_id` / `synth_model` (§G of [[synth-targets]]). The ad-hoc
`app-mode` / `staged-transitive` / `frozen-reuse` strings go with them.

**Consequences.**
- Readers of the 586 committed `sample.json` files (`paper10`, `paper10-direct`), which carry
  the flat shape, must accept both shapes: `evaluate/metrics/rq1.py:80-81` (into
  `FROZEN.json`), `build/run.py:437-439` (`_frozen_provenance`, for `--reuse-app`), and the
  tests that assert on the flat keys.
- `spec/models.py::Provenance` must declare the new field. It has no `model_config`, so
  pydantic drops undeclared keys; `synth_backend` is already lost from every committed sample
  that way.
- **`spec/models.py` may be edited for this work.** The owner of the seed-file split
  reconciles afterwards. The seed YAML files are still not edited here.

## 5. The synth prompt names no marker path; a watched-region probe judges the effect

The `fs_marker` probe checks one named `side_effect_path`, which the prompt would have to name
for the PoC and the probe to agree on it — exactly the oracle leak §C forbids. Instead, a new
probe watches a **region** (any new file appearing under a watched directory) and the prompt
names no path.

**Why.** It is the only way to honour §C for the filesystem witness: the effect ("a file
appears") can be stated without naming the check (which file). [[vdyn-probes]] agreed the
effect-not-check rule and left this single sub-question to this handoff (its "named path vs
watched region" note); its `FileExistsProbe` already reads marker content into evidence, so a
region-watching probe is a sibling class with the same `prepare`/`check`/`stop` life cycle, not
a redesign.

**Consequence.** New probe code in `verify/probes/` and a catalogue entry in
`resources/probes.yaml`, beyond what [[vdyn-probes]] built. The named-path repetition
[[vdyn-flow]] §1 flags (four places) collapses once the prompt stops naming it. This is the one
decision here that adds verify-side code rather than synth-side; it is in scope because §C is
the interface this handoff shares with [[vdyn-probes]].

## 6. Provenance-map details

- **A target entry holds `prompt_id` and `model` only.** Token counts stay in `metrics.json`,
  where the ablation's app-cost / PoC-cost split is already computed; not duplicated per sample.
- **When a target was not generated in this run, its entry is a plain marker**, not a fake
  model call: a staged fixture is `{"prompt_id": "staged", "model": null}`, and a `--reuse-app`
  closure is a reused marker naming its origin. This replaces today's `--reuse-app` behaviour of
  carrying the frozen dataset's original model/prompt id forward as if it were this run's.
- **`build/writer.py` is free to edit.** [[vdyn-probes]] is closed (2026-09-30), so decision 4's
  change to `make_sample` and the provenance dict has no owner conflict.

## What remains open

Nothing blocking. Implementation-order notes:

- The region probe (decision 5) is verify-side and can land before or after the synth-side
  target split; the two meet only at the point the prompt stops naming the path.
- The `spec/models.py::Provenance` change (decision 4) is small and far from the seed classes
  the seed-file split is rewriting; the split's owner reconciles if they collide.

## See also
- [[synth-targets]] - the proposal and its 2026-09-30 review
- [[2026-09-29-vdyn-rework]] - the earlier decisions this builds on (two calls; interface from seed + app)
- [[poc-form]] - the `poc.py` artifact the PoC target emits
- [[vdyn-probes]] - owns `build/writer.py` until it closes
