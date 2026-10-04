---
title: V_dyn rework - synthesis targets, PoC form and probe expectations
type: decision
status: stable
sources: [../suggestions/synth-targets.md, ../suggestions/poc-form.md, ../suggestions/vdyn-probes.md, ../concepts/vdyn-flow.md]
updated: 2026-09-29
updated_by: claude
---

Four decisions taken on 2026-09-29 covering the five-point rework of synthesis and dynamic
verification. They close the blocking questions on [[synth-targets]], [[poc-form]] and
[[vdyn-probes]] and authorise those handoffs to start. The five points: (0) fix the fixture
double-launch, (1) one seed-driven prompt builder, (2) app and PoC as separate synth targets,
(3) the PoC becomes an executable script, (4) V_dyn becomes a probe menu.

## 1. Synthesis runs as two calls, not one

`{app}` is generated from the seed; `{poc}` is generated afterwards, given that concrete app.

**Why.** It makes app-difficulty and exploit-difficulty separately measurable, instead of
collapsed into one admission rate. In a single combined call they are not independent, because
the model writes the exploit for the app it just wrote.

**Cost accepted.** Two calls per seed, and the PoC call re-sends the app source as input
tokens. Cheaper than the status quo when only the exploit failed, since today that costs a
full app regeneration ([[synth-targets]] §E).

**Consequence.** `--target` is a research instrument, not only a retry optimisation. A combined
`{app, poc}` mode may be added later purely as a cost optimisation, but it is not the default
for paper runs.

## 2. The PoC learns the app's interface from the seed *and* from the app

Both, with distinct roles:

- **the seed/config declares what the app MUST expose** (port, route, or argv shape). This has
  to exist first, because SYNTH tells the app which port to bind before any app exists.
- **the app's own source is given to the PoC synthesiser**, which analyses what the app
  actually did.

So the seed is authoritative for *construction*, the source is authoritative for *reaching it*.
v1 of the analysis is simply reading the app's files into the prompt; an explicit analysis pass
(enumerate endpoints, locate the sink) is later work.

**Open risk.** If the declared interface cannot be derived for all 20 existing seeds without
hand-authoring, it becomes the new `prompt_template` — a per-seed prose field that drifts from
the structured ones. This must be checked before the field is added.

## 3. V_dyn becomes a probe menu with per-seed expectations

- A **catalogue of named probes** lives in one config file (the "menu").
- Per seed, the **verifier settings** name which probes apply and what each one's expected
  state is on each program variant.
- **Required** probes decide the verdict. **Supporting** probes are recorded only.
- **Audit probes (subprocess / exec / unpickle events) are supporting for now**, to be revisited
  after they have produced data.

**Why audit probes stay supporting.** A correct `vulnerable_code_cannot_be_controlled_by_adversary`
mutant still calls `subprocess`, so a required audit probe would falsely fire on a legitimately
`not_affected` program. Recorded-only means admissions cannot move in the first phase, and the
audit output becomes a diagnostic for the open ply and pyjwt failures.

**Scope.** This is the smallest version that still delivers per-CWE probes from a config file:
registry, config, and the two probes that exist today. The larger catalogue
(`secret_leak`, `record_modified`, and the `CWE-22` / `CWE-89` profiles) waits until a seed
needs it.

## 4. No patched-library differential

Attribution rests on the two differentials that **already exist**, not on a third:

| differential | status |
|---|---|
| required probes must not fire on the `not_affected` mutants | already implemented — the same PoC is re-fired at every mutant |
| required probes must not fire on a safe-alternative build | already implemented — the `vulnerable_code_not_present` mutation rewrites the sink to `safe_alternatives` |
| ~~required probes must not fire on the patched library pin~~ | **rejected** |

**Why rejected.** It would need a `fixed_version` per seed, a second image per seed, and an
extra verify run, for a guarantee the first two differentials largely already give. It also
degrades exactly where it would be most useful: several seeds have no clean patched release
(banks' `litellm==1.51.1` is gone from PyPI), so they would silently skip the check.

This answers [[vdyn-probes]] Q5 with no, and removes the dependency on a `fixed_version` field.

## What this closes

- [[synth-targets]] Q1 (the ablation) — decided, §1.
- [[poc-form]] Q1 (declared interface vs app-emitted manifest) — decided, §2, as both.
- [[vdyn-probes]] Q2 (required vs supporting) — decided, §3.
- [[vdyn-probes]] Q5 (patch-differential) — decided, §4, rejected.
- [[vdyn-probes]] Q7 (over-built) — decided implicitly by §3's scope limit.

## What remains open

- [[vdyn-probes]] Q1 (threat model), Q3 (profile key), Q4 (where the catalogue file lives).
- [[synth-targets]] Q2 (does the PoC prompt see the wrapper package?), Q3 (does a reference
  payload survive?), Q4 (per-target provenance as a breaking change).
- [[poc-form]] Q2 (does `poc.py` read the app source at verify time?), Q3 (`--benign` flag vs a
  second script), Q4 (owner of the canary-port fix — assigned to the probes work).
- The seed-file split is being done in parallel by a colleague; field names follow it.

## See also
- [[synth-targets]] - points 1 and 2
- [[poc-form]] - point 3
- [[vdyn-probes]] - point 4
- [[vdyn-flow]] - the behaviour all of this changes
