---
title: PoC form - an executable poc.py client instead of a payload string
type: suggestion
status: draft  # phases 1,3,5 implemented; 2 and 4 wait on the seed schema
sources: [../../src/vexds/verify/dyn.py, ../../src/vexds/spec/models.py, ../../src/vexds/build/synth.py, ../../src/vexds/build/run.py, ../../src/vexds/store/progstore.py, ../../tests/fixtures/apps/transitive/pyyaml-cve-2020-14343/poc.py, ../concepts/vdyn-flow.md]
updated: 2026-09-30
updated_by: claude
---

**Idea.** Replace the PoC-as-string (`poc.body` + a `poc_builder` escape hatch for binary
payloads) with a single executable **`poc.py`**: a script that builds its own payload and
drives the app. V_dyn keeps ownership of launching the app; `poc.py` is a **client, not a
driver**. Nothing is implemented. This page is for review. Companion proposals:
[[synth-targets]] (who writes the script) and [[vdyn-probes]] (what observes its effect).
Current behaviour: [[vdyn-flow]].

> **Field names here are provisional.** A parallel piece of work is splitting the seed YAML
> into separate app / poc / verifier files. The *shape* below is the proposal; exact field
> names follow that split.

## Problems today

| Problem | Where |
|---|---|
| The PoC is a string, so binary payloads need a `poc_builder` snippet run on the **host** at build time. | `synth.py:276-313`, `SynthOutput.poc_kind` |
| That forces a base64 round-trip and a `category == deserialization` branch in the synth prompt. | `synth.py:210-236` |
| Delivery is a 5-way `transport` enum implemented as four branches inside V_dyn. | `spec/models.py::PocSpec`, `dyn.py:420-470` |
| `PocSpec` conflates **how the app is started** with **how it is attacked**. | `spec/models.py:141-166` |
| `runnable` is therefore transport-specific and cannot be a generic check. | `dyn.py:536-543` |
| The HTTP response is discarded and fixture `poc.py` stdout is never captured, so nothing can observe a *response*. | `dyn.py:425`, step (7b) |
| The SSRF canary port is parsed out of the payload text. | `dyn.py:339` `_extract_ssrf_port` |
| **Both fixture `poc.py` start their own `app.py`** beside V_dyn's traced runner. | [[vdyn-flow]] Observations |

## The mechanism already half-exists

V_dyn already has a `poc.py` path (`dyn.py:416-424`), and the rest of the codebase already
knows about it: `progstore.POC_SCRIPTS = {"poc.py", "gen_payload.py"}` is excluded from
mutation targets, from `evaluate/metrics/realism.py:49`, and from what the NAT generators see
(`evaluate/generators/nat/layout.py:79`). It is gated to
`seed.app is not None and fixture_poc.exists()`, and no synthesizer ever emits it.

This proposal promotes that path to be the only one.

## Design

### A. `poc.py` is a client, not a driver

**V_dyn launches the app; `poc.py` never does.** The coverage runner
(`dyn.py::_COVERAGE_RUNNER`) is what produces `library_function_reached`, which is half the
admission verdict when `require_library_reach` is set (`dyn.py:553`). An app launched by
`poc.py` is outside that runner and invisible to it.

Today's fixtures violate this: they `subprocess.Popen([sys.executable, 'app.py'])` and it only
works because the second bind fails and the request lands on V_dyn's instance. If the ordering
ever flips, the exploit fires untraced, `library_function_reached` is False, and a good sample
is rejected. See the separate bugfix handoff.

Contract for `poc.py`:

- runs as `python poc.py`, no arguments; exit code is **not** the oracle
- **must not** start, restart or install the app
- builds its payload at run time (so binary payloads need no encoding dance)
- reaches the app the way `app.launch` declares (HTTP request, stdin, argv, ...)
- stdlib only (`urllib.request`, not `requests` — the current fixtures get this wrong)
- `--benign` mode sends a harmless interaction, for the no-exploit baseline

### B. `transport` splits in two

The enum does not disappear, it **splits along the line `PocSpec` currently blurs**:

| concern | goes to | why |
|---|---|---|
| how the app is **started** (server + port, or one-shot CLI + argv/stdin) | `app.launch` | a property of the app |
| how the app is **attacked** | `poc.py` | a property of the exploit |

Consequence: `runnable` becomes definable once, for both shapes, which is what
[[vdyn-probes]] needs to list it as a generic probe.

### C. Run-time payload construction

Because the script executes at verify time rather than build time:

- `poc_builder`, `_run_poc_builder` and `poc_kind` all go away, with the host-side execution
  of model-authored code that `_run_poc_builder` performs
- a **nonce** can be passed in as an env var (`VEXDS_NONCE`) and embedded by the script in the
  payload it builds. No synth-contract change, and **old datasets still replay**, because the
  nonce is injected at run time rather than baked into a stored payload
- the `category == deserialization` branch leaves the synth prompt (see [[synth-targets]])

### D. Capture what the PoC saw

V_dyn already calls `pocp.communicate()` and discards the result (`dyn.py:425`). Capture it to
`poc.stdout` / `poc.stderr` in the workdir. This is the plumbing [[vdyn-probes]]'s
response-reading probes need, and it costs two lines.

### E. Canary port from config

`_extract_ssrf_port` (`dyn.py:339`) parses the canary port out of the payload text; with no
payload string there is nothing to parse. `canary_port` from config becomes authoritative and
the parse is deleted. **[[vdyn-probes]] needs the same fix** — assign it to one of the two, not
both.

## What this deletes

- `PocSpec.transport`, and the four delivery branches at `dyn.py:420-470` collapse to one
- `poc_builder`, `_run_poc_builder`, `poc_kind`, the base64 round-trip
- `poc.body` / `poc.txt` as the payload carrier
- `_extract_ssrf_port`

## Relationship to the other proposals

- **[[vdyn-probes]]**: this removes two of that page's known risks (response plumbing; the
  nonce reaching the PoC) and collapses the delivery step it would otherwise be built over.
  The two can proceed **in parallel** provided probes stays on the check side, owns the
  canary-port fix, and leaves `runnable` alone until `app.launch` exists.
- **[[synth-targets]]**: that proposal's `poc` target emits *this* artifact. It depends on
  this page landing first.

## Phases

1. Bugfix: fixture `poc.py` become client-only, stdlib-only (separate handoff, no dependency).
2. `app.launch` in the seed model; derive it for all 20 existing seeds.
3. `poc.py` universal in V_dyn: one delivery path, capture stdout, `VEXDS_NONCE`, canary port
   from config. Old seeds keep their behaviour.
4. Delete the string-PoC machinery.
5. Parity: `vexds replay` `paper10-direct`, admissions must be identical; then `make test-slow`
   on fresh images.

### Implementation status (2026-09-30, branch `claude/poc-form`)

| Phase | State |
|---|---|
| 1. fixture `poc.py` client-only | **done** (separate handoff, merged into this branch's base) |
| 2. `app.launch` in the seed model | **not started** — `spec/models.py` is frozen while the seed YAML is split into app/poc/verifier files |
| 3. `poc.py` universal in V_dyn | **done except the canary port**, which was reassigned to [[vdyn-probes]] |
| 4. delete the string-PoC machinery | **not started** — it is phase 2's schema change plus `synth.py`, both out of scope while the schema is frozen |
| 5. parity | **done** for phase 3 |

Phase 3 landed as: one delivery path, stdout/stderr capture, `VEXDS_NONCE`, and
`_delivery_declaration()` as the single accessor over the frozen schema — the seam phase 2
replaces. `_extract_ssrf_port` and `runnable` were deliberately left alone. Details and the
exact env contract are in [[vdyn-flow]] "One delivery path".

Because phases 2 and 4 are still open, `PocSpec.transport` has **not** been deleted: it is
still what `_delivery_declaration()` reports and what the CLI launch wiring reads. The
"What this deletes" list above therefore remains a plan, not a description.

## Known risks and gaps

- **`app.launch` must be derivable for all 20 seeds without hand-authoring**, or it becomes
  the new `prompt_template` — a per-seed prose field that drifts from the structured ones.
- **`poc.py` is model-authored code executed in the sandbox.** That is the same trust boundary
  as the app, but the old `_run_poc_builder` ran model code on the **host**; removing it is a
  net improvement worth stating.
- **Every sample's PoC form changes**, so both datasets rebuild and every paper number is
  reproduced through `vexds report`. Shared cost with the other two proposals — pay it once,
  after all of them land.
- **Exit code is deliberately not the oracle.** A crashing exploit that already fired is still
  a successful exploit; this matches the current comment at `dyn.py:429`.
- Field names pending the seed-file split (see the note at the top).

## Questions for the reviewer

Answered by the user 2026-09-30, except Q2.

1. **`app.launch` vs a manifest.** Should the seed declare how the app starts, or should the
   app emit a small manifest beside `app.py` so the seed carries nothing about launching?
   — **Both.** The seed/config declares what the app MUST expose and is authoritative,
   because synthesis has to tell the app which port to bind before any app exists; the app's
   own source is additionally given to the PoC synthesiser for analysis. The schema field
   itself waits for the seed-file split.
2. **Does `poc.py` get the app source at verify time?** It is in the same workdir, so it can
   read it. Should it, or is that a gaming vector? — **No (user, 2026-10-01).** The PoC audit
   runner flags a read of the app's source; see decision 16 of [[2026-09-30-synth-targets]].
3. **`--benign` as a flag on one script**, or a second script? — **One script with the
   flag.** Implemented on the generated client; nothing invokes it yet, since the no-exploit
   baseline probe belongs to [[vdyn-probes]].
4. **Who owns the canary-port fix** — this page or [[vdyn-probes]]? — **[[vdyn-probes]].**
   `_extract_ssrf_port` is untouched here.

Two further decisions taken at the same time, recorded here because they bound this page:
synthesis will run as **two calls** (app, then PoC given that app), and the
**patched-library differential is rejected** — attribution rests on the two differentials
that already exist (the `not_affected` mutants, and the safe-alternative build the
`vulnerable_code_not_present` mutation produces), so no `fixed_version` field and no
patched-pin run.

## See also
- [[synth-targets]] - who writes `poc.py`, and the app/poc target split
- [[vdyn-probes]] - what observes the effect `poc.py` causes
- [[vdyn-flow]] - current behaviour, with the step numbers used here
