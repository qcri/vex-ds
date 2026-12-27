---
title: Synth targets - PoC view, no reference payload, prompt from seed fields, watched-dir probe, provenance map
type: decision
status: stable
sources: [../suggestions/synth-targets.md, ../../src/vexds/build/synth.py, ../../src/vexds/build/synth_transitive.py, ../../src/vexds/build/run.py, ../../src/vexds/build/writer.py, ../../src/vexds/spec/models.py, ../../src/vexds/evaluate/metrics/rq1.py, ../../src/vexds/verify/dyn.py, ../../src/vexds/verify/probes/registry.py, ../../src/vexds/resources/probes.yaml, ../../datasets/paper10/spec/seeds, ../../datasets/paper10-direct/spec/seeds]
updated: 2026-10-22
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
sink call is visible nowhere else. M is written by the app target, not hand-authored, so
showing it does not leak curated library knowledge (`sink_recipe` is not read by either
target, decision 7).

## 2. No reference payload

The PoC is a `poc.py` script ([[poc-form]]), so `cve.exploit.canonical_payload` is no longer
carried. The "payload shape" section leaves the prompt catalogue (§B of [[synth-targets]]). The
PoC prompt is built from the declared interface (decision 3), the app's source (decision 1)
and the effect line of the seed's required probe (decision 9), plus the Weakness line from MITRE's
CWE and CAPEC catalogues as the vulnerability class (decision 12).

**Supporting evidence.** The payloads named the observable the verifier checks, which §C
forbids. 13 of the 20 seeds carry their own `side_effect_path` and both pyjwt seeds the canary
address. They had also drifted: 4 transitive seeds' payloads target `/tmp/vexds_pwned` while
their verifier checks `/tmp/vexds_hit_f7_N`.

**Consequence.** Three code paths read the field today and have to stop:
`build/run.py:149` (staged PoC body), `build/run.py:319` (`_retarget` carries a generated body
through the seed copy), and `build/synth_transitive.py:172`. The last is an input to the
transitive **app** prompt, so that prompt changes too. Deleting the field from the seed schema
and YAML belongs to the seed-file split.

**A fourth code change, found 2026-09-30.** V_dyn only runs a seed-shipped `poc.py` for `app:`
seeds; for every other seed it overwrites the workdir's `poc.py` with its generated template
(`verify/dyn.py:459-462`, `_materialize_poc_client`). So a synthesized `poc.py` for the 10
direct seeds would be silently replaced. `_materialize_poc_client` must prefer a synthesized
script for every seed. (The handoff's claim that the `poc` target needs "no further change" in
V_dyn holds only for `app:` seeds.)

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

## 5. A dedicated watched directory replaces the named marker file

A new **region probe** watches one directory that V_dyn creates empty before each run; the
exploit's effect is *any new file appearing there*. It becomes the `required` effect probe for
the 18 filesystem-witness seeds. The prompt names **the directory** (the effect's target), never
a file name and never how the check works (decision 8).

`fs_marker`, the old named-file probe, is **kept as a `supporting` (recorded-only) probe for
now**, so old and new readings can be compared on the same runs. It never decides a verdict.

**Why a dedicated directory, not a diff of `/tmp`.** Some apps write the payload to a temp file
before calling the sink, and a correctly `not_affected` mutant still does that. A watch over
all of `/tmp` would fire on those mutants and reject them. An empty directory that only the
exploit is asked to write into has no such false positive.

**Why this is in scope here.** §C is the interface this handoff shares with [[vdyn-probes]];
that page agreed the effect-not-check rule and left the "named path vs watched region"
question to this handoff. Its `FileExistsProbe` already has the `prepare`/`check`/`stop` life
cycle a region probe needs, so this is a sibling class plus a catalogue entry.

**Consequence.** New code in `verify/probes/`, a new entry in `resources/probes.yaml`, and a
change to `registry._select`: the filesystem witness maps to the region probe (required), with
`fs_marker` added as supporting. The named marker path stops appearing in any prompt.

## 6. Provenance-map details

- **A target entry holds `prompt_id` and `model` only.** Token counts stay in `metrics.json`,
  where the ablation's app-cost / PoC-cost split is already computed; not duplicated per sample.
- **When a target was not generated in this run, its entry is a plain marker**, not a fake
  model call: a staged fixture is `{"prompt_id": "staged", "model": null}`, and a `--reuse-app`
  closure is a reused marker naming its origin. This replaces today's `--reuse-app` behaviour of
  carrying the frozen dataset's original model/prompt id forward as if it were this run's.
  **Replaced for reused targets 2026-12-03** ([[2026-12-03-carry-provenance]], #180): a reused target
  holds the record of the build that generated it, unchanged, with null fields where that build kept
  none; no marker. A staged fixture or provided app is still `staged`.
- **`build/writer.py` is free to edit.** [[vdyn-probes]] is closed (2026-09-30), so decision 4's
  change to `make_sample` and the provenance dict has no owner conflict.

## 7. The prompt is built from structured seed fields only

The synthesiser **stops reading** `synth.prompt_template` and `synth.sink_recipe`, for both
targets and both arms. The fields stay in the seed model for now (the seed-file split removes
them); nothing in synthesis consumes them.

**Consequence: expect both arms' admission to drop.** The direct arm loses its hand-written
per-seed prose, and the transitive arm loses its call-form recipe. The field's own comment in
`spec/models.py` (`SynthSpec.sink_recipe`) records that without it the transitive synthesiser
"runs metadata-only (the 3/10 baseline)". This is expected, not a regression.

*Revised by decision 20 (2026-10-04) for `sink_recipe` (only LLM-written, run-verified) and for
Cathrine's `safe_alternatives_note`.*

## 8. §C, reworded: name the effect and its target, never the check's mechanics

The earlier wording ("state the effect, never the observable") cannot be met for these probes:
the effect's target (the watched directory, the internal service's address) *is* part of what
is observed. The rule is now: **the prompt states the effect and its target; it never states
how the check works** — not that any file counts, not the nonce, not that a canary records the
hit, not the library-reach measurement, not the mutant differential.

## 9. Probe types, and where the effect line lives

Probes have four types, which are the roles already in the code (`verify/probes/base.py`):

| Type (role) | Probe | Answers | Decides |
|---|---|---|---|
| app ran (`liveness`) | `runnable` | did the app start | not_affected only |
| effect seen (`required`) | region probe (new) | did a file appear in the watched dir | both directions |
| effect seen (`required`) | `ssrf_canary_hit` | was the internal canary service reached | both directions |
| effect came through the library (`attribution`) | `library_reach` | did the library's own vulnerable function run | affected only, when `require_library_reach` (since 2026-10-14: for every seed not listed under `exceptions:` in `probes.yaml`) |
| recorded only (`supporting`) | `fs_marker` (for now) | does the old named marker file exist | never |

There is **no "construction" probe**: whether the app is built right is V_spec's job (static),
whether `poc.py` is a client is asserted by `tests/integration/test_poc_client.py`, and whether
the PoC worked is what the effect probe answers.

**The effect line lives in `probes.yaml`**, as an `effect:` field on each effect probe. Rule
used: text that depends on the seed goes with the probe; text that is always the same goes in
the prompt builder. The effect line depends on the seed (its witness type chooses the probe,
and the SSRF line carries the seed's `canary_port`), so it goes with the probe.

## 10. "The library must do it" is a construction rule in the app prompt

The app prompt keeps telling the model that the dangerous operation must be performed by the
library's own code, not reimplemented in the app or wrapper. That is an instruction about what
to build, not a description of the `library_reach` check, so §C allows it.

## 11. Golden prompt snapshots are kept

`tests/fixtures/golden_prompts/` holds the final prompt text each seed produces, rendered with
**no LLM call**, one file per seed (22 files for the 25 committed seed files; three seeds are
committed twice and render identically). They are not a prompt bank and the model never reads
them. They exist so a prompt change can be reviewed as a plain-text diff.

- `tests/unit/test_golden_prompts.py` fails when a builder's output changes, and checks that
  every committed seed has a snapshot.
- After an **intended** prompt change: `python tests/fixtures/golden_prompts/regenerate.py`, then
  review `git diff` like a prompt edit.
- They first pin today's two builders; after the refactor there are two per seed (app, poc).

## 12. `expected_effect` stays; the watched directory is `/tmp/vexds_watch/`

- `cve.exploit.expected_effect` **stays in the prompt** as a description of the vulnerability
  class (e.g. `arbitrary_code_execution`), next to the probe's effect line (decision 9).
  *Superseded by PR #26 (issue #19): the hand-written kind and effect are gone; the PoC prompt's
  "Weakness:" line names the CWE from MITRE with up to three CAPEC attack patterns. See
  [[2026-10-01-mitre-weakness-labels]].*
- The region probe's watched directory is **`/tmp/vexds_watch/`**. The container's `/tmp` is a
  private tmpfs per run, so nothing outside the run can write there.

## 13. Old datasets are not kept admissible

The region probe is the required filesystem check for **every** program, old ones included.
`vexds replay` rebuilds a stored program with the current framework code (`store/replay.py`),
so existing `affected` samples, whose PoCs write the old marker path and not
`/tmp/vexds_watch/`, are no longer admitted on replay. The user accepted this: old datasets
that do not produce the current output are not a concern, and both datasets are rebuilt after
all four branches merge. The earlier parity procedure (108/112 on `paper10-direct`) therefore
cannot be reused as-is for this branch. The two transitive fixture `poc.py` files
(`tests/fixtures/apps/transitive/`) must be updated to write into the watched directory.

## 14. Implementation choices made while building it (not asked of the user)

Recorded so they can be reviewed and reversed. None changes a decision above.

- **Retry budgets.** `vexds build` takes `--retry-app` (default 5, the old `--retry-budget`
  default) and `--retry-poc` (default 3, per generated app). `--retry-budget` is gone.
- **Blame rule** (`run.blame`). A rejection regenerates the PoC only when the app is
  demonstrably sound: V_spec ok, V_stat ok (when it is required), the app ran, and no effect
  was observed. Anything else regenerates the app, including an effect observed without the
  library's own function running.
- **An attempt is one (app, PoC) pair reaching the verifier**, or one model call that returned
  nothing usable. So `Y_synth` and `retries_to_first_affected` now count PoC retries too.
  `metrics.json` gains `synth.by_target` with calls, tokens, wall time and cost per target.
- **`vexds synth` has `--target app|poc` and no `both`**, per decision 1 of
  [[2026-09-29-vdyn-rework]]. `--app-from` takes a directory with `app.py`, or a built
  dataset's seed folder.
- **The `poc` target supports `http` seeds only.** For stdin/argv/file/env seeds V_dyn itself
  writes the input into the app before launch, so a client script cannot deliver it. It raises
  `NotImplementedError` rather than produce a script that cannot work. None of the 20 seeds is
  affected; two test-fixture seeds are.
- **`--reuse-app`** takes the frozen `shared/poc.py`. (It used to accept an older dataset's
  `shared/poc.txt` too; that path was removed in phase C, see the plan table below.)
  Both targets are recorded as `reused`, naming the dataset.
- **A synthesized PoC is checked as Python** (`ast.parse`) and a wrapper may not redefine
  `app.py`; an unusable response counts as a failed attempt, not a crash.
- **Rules removed or added to the prompts**, found by review: the vulnerability class is a PoC
  concern only; "the library must do it" is stated to the app only; "answer a benign request"
  was restored to the app; the PoC is told to wait for the app to come up, as the fixture
  contract requires.

## 15. `poc.py` is a payload builder for the CLI transports, a client for http

One file, one synthesis target, one safety check. The seed's transport decides the role,
**on both sides**: the prompt builder picks the rules at synthesis, V_dyn picks the timing at
run time. There is no runtime mode variable, because each script is synthesized for one seed
with one fixed transport.

| transport | role | V_dyn runs it | the script |
|---|---|---|---|
| http | client | after the app is up | builds the payload and sends it itself (unchanged) |
| stdin, argv, file, env | payload builder | **before** the app exists | prints the payload to stdout, nothing else; V_dyn places the bytes |

```
  http:   (6) launch app -> (6') wait for port -> (7) run poc.py -> probes
  cli :   (3') run poc.py  -> payload bytes -> (5) wire stdin/argv/file/env -> (6) launch app -> probes
```

Settled while building phase A (reversible, listed for review):
- **Payload channel: stdout as raw bytes** (`popen_python(text=False)`), not an output file.
  Binary-safe, so a pickle needs no base64, and the script writes nothing.
- **argv and env payloads must be UTF-8 without NUL**; anything else is a payload error.
  stdin and file take any bytes.
- **A builder that crashes, times out (10 s) or prints nothing** gives an empty payload; the app
  still launches, no effect is seen, and the failure is blamed on the PoC.
- **`--benign`** makes the builder print a harmless input.
- The emit run's stdout is the payload only; its stderr is kept in `poc.stderr`.

Phase C removed the `poc.body` fallback: a CLI seed whose workdir has no script has an empty payload and no PoC.

**Clarification (2026-10-01, decision 19).** The role is a *delivery* mode, not a
construction one. **Both roles build the payload** at run time — "builder" is only a name.
What the role decides is whether the script can reach the app itself: an http app is a live
server the client connects to (self-delivered); a CLI app is launched with the payload already
in place, so the builder can only print bytes the harness places (harness-placed). "Build the
payload, then POST it over http" is not a missing third role — that *is* the client, because an
http endpoint means a live server to connect to. The naming (`POC_ROLE_BUILDER`) is left as-is;
only the docs say this, because a rename would touch `models.py`, which the seed-file split owns.

## 16. The PoC is watched while it runs, not scanned (the `poc_client` probe)

A static scan of the script (an AST check) is evaded by `exec("imp"+"ort os; ...")`. Instead
V_dyn runs every `poc.py` through a small runner that installs Python's audit hook
(`sys.addaudithook`), the same pattern as the coverage runner for the app. Only the PoC
process is hooked, never the app: the app legitimately writes the exploit's file.

A violation is the script creating the effect itself or driving the process instead of
talking to the app. Flagged: a write-mode `open`, `subprocess.Popen`, `os.system`,
`os.exec*`, `os.fork`, `os.posix_spawn`, `os.spawn*`, file create/rename/remove/link/truncate,
`shutil` copy/move/remove, and `ctypes.dlopen` (a native write is invisible to the hook, so
loading native code is flagged instead). Allowed: network I/O, reading files, printing.
Tested on five scripts: a plain client is clean; a plain write, a spawn and an `exec`-hidden
write are caught; a `ctypes` write is caught only through `ctypes.dlopen`.

**The PoC may not read the app's source at run time** (the user's answer to poc-form Q2,
2026-10-01). The model is shown the source to write the script from; the script itself must
not learn it again. The runner flags a read-mode `open` of any `.py` file under the workdir
other than the script and the runner, which also catches `import`-ing the app's modules and a
symlink to them. Its own source, other files in the workdir, the standard library and
site-packages are fine, and a script that merely crashes is not flagged. The prompt states it
as a construction rule.

The probe `poc_client` has the `attribution` role: decisive on the affected direction only (a
not_affected verdict judges the app, not the script). It is `measured=False` when the runner
left no trace, which can only reject. A violation is blamed on the PoC, so only the PoC is
regenerated. The prompt states the rule as a construction rule ("the script only talks to the
app"), because it describes what to build, not how the check works.

Defaults taken, reversible by changing one line in `registry._select`: **decisive** (not just
recorded), and **any** write or spawn is flagged, not only writes under the watched directory.

## 17. The APP is audited too, recorded only (`app_audit`)

The user asked for the app-side audit probe the V_dyn rework decision deferred ("revisit
after data exists"). The coverage runner installs `sys.addaudithook` just before the app
runs and records, one JSON line each the moment it happens: `subprocess.Popen`,
`os.system`, `os.exec`, `os.posix_spawn`, `os.spawn`, `os.fork`, `os.forkpty`,
`pickle.find_class` and `socket.connect`. The `app_audit` probe reads them.

- **Supporting only, for every seed.** It is recorded and never decides: a correct
  `vulnerable_code_cannot_be_controlled_by_adversary` mutant still calls `subprocess`, so a
  required audit probe would reject a legitimately `not_affected` program. A test proves a
  supporting probe cannot change a verdict in either direction.
- **`socket.connect` was my addition** to the user's list (subprocess / exec / unpickle). The
  pyjwt failures are an SSRF, where the connection to the canary is the evidence. Removing it
  is one entry in the hook's set.
- **Why it is safe to touch the coverage runner.** The old and new runner were run on seven
  apps (plain, spawning, unpickling, connecting, `sys.exit(2)`, crashing, import error): exit
  code and `_vexds_trace.json` were **identical** with the hook off and on. The hook cannot
  raise (an exception in an audit hook aborts the audited operation), a missing or
  unwritable path leaves the app running, and a server killed by SIGTERM keeps its record
  because every event is written immediately.
- **The image must be rebuilt.** The runner ships inside the Docker image, so `docker rmi` the
  `*-v0-2-0` images before `make test-slow`, or the container runs the old runner.
- The purpose is diagnosis: it can show whether the exploit reached `pickle.find_class`, whether
  the sink spawned the shell, whether the SSRF connected. It is the first thing to read for the
  four failing pyjwt `obf-alias_imports` programs and the ply failures.

## 18. The benign baseline: the PoC's own `--benign`, recorded only

After a candidate affected program passes, V_dyn fires the **same PoC once more with
`--benign`** in a fresh app launch and records whether the effect appeared
(`benign_baseline`). It catches an effect that appears whatever the payload is. The user
chose the PoC's own flag (option A of the discussion) and **recorded-only first**.

```
verify(candidate, expect_affected=True, baseline=True)
  V_spec -- V_stat -- V_dyn (exploit run)        unchanged
                       |-- exploit run failed -> done, no baseline, no extra cost
                       '-- passed, script mentions "--benign":
                              V_dyn again, benign=True (client: poc.py --benign after launch;
                              builder: poc.py --benign prints a harmless input before launch)
                              read ONE thing: did the required effect probe fire?
                              append ProbeResult "benign_baseline" to the result's probes
```

- **Reading.** `triggered` follows the `poc_client` convention: True = the check passed (no
  effect in the benign run). `measured=False` when there is nothing to conclude from: no
  script, a script that does not mention `--benign`, a baseline run that failed, or an app
  that did not start in it. Evidence: `effect_seen`, `app_ran`, `duration_s`.
- **Recorded only.** Role `supporting` (`registry.BASELINE_ROLE`). Changing that one line to
  `ROLE_ATTRIBUTION` makes it decisive on the affected direction, and `v_dyn_baselined`
  recomputes the verdict. **An unmeasured baseline abstains even then**: it never rejects.
  (The generic rule makes an unmeasured attribution probe fail; that suits library reach but
  would wrongly reject a fixture script that does not know `--benign`.)
- **Blame is the PoC.** The app is never told the watched directory or the canary port (0 of
  22 app prompts mention either), so it cannot produce the effect by accident: if the benign
  run shows it, the "harmless" input was an exploit. `run.blame` encodes this, so flipping
  the role needs no further change.
- **Where it runs.** At the five places a candidate is admitted: `stage_affected`, the direct
  and transitive retry loops, `--reuse-app`, and `vexds run`. Not on mutants (they must
  already show no effect) or obfuscations (they preserve a parent already checked).
- **Cost.** One extra app launch, roughly 10 to 20 s, only for candidates that already passed.
  The container budget grows by `timeout_seconds + 30` when it is on.
- **The two transitive fixtures are left alone.** Their `poc.py` do not know `--benign`, so
  they read as *unmeasured* (asserted by the Docker test). The exploit run's captures survive
  because the baseline writes `poc.benign.stdout|stderr|nonce|payload`.
- **The prompt rule** now says what the benign input must be: the same shape as a real one,
  no attack content, and it must not cause the effect described above.
- The "mentions `--benign`" test is a string check, so a script can mention the flag and
  still ignore it. That case is the one the baseline exists to catch (recorded as `effect`).

## 19. What the first live run surfaced, and the two fixes (2026-10-01)

Docker was released and the Foundry key (claude-opus-4-6) was checked. `make test-slow` passed
on fresh images (591 passed, 1 known skip -- the banks lock rot). The first live synthesis ran
on three seeds: `pyyaml` (http client), `pyjwt` (http client, SSRF), `pyyaml-cli-stdin` (builder).

First pass: only `pyyaml` admitted. Two findings, both traced to the same root -- the prompt is
now built from structured fields with no hand-written template, so the model is free to write the
app and the payload as it likes, and that freedom exposed brittleness:

- **pyjwt failed V_spec and V_stat though the SSRF canary fired.** The app wrote
  `jwt.PyJWKClient(...)` (attribute form) but the seed's `fq_call` is the bare `PyJWKClient`, so
  the static matchers saw 0 calls. V_dyn passed completely -- the exploit worked. Fix: a new APP
  rule (D19) pins the call site to read exactly as the `Sink` line names it (`from jwt import
  PyJWKClient; PyJWKClient(...)`), no alias. This lives in the prompt builder, our code.
- **pyyaml-cli-stdin (builder) failed `fs_region` on all 15 attempts.** The payload used
  `os.makedirs` -- a directory, not a file -- so the required file witness read false. The effect
  line already says *a file*, so the oracle was right to reject; the probe stays files-only. The
  cause was the shared no-spawn PoC rule ("only talk to the app; do not spawn/exec"), which is a
  *delivery* (client) concern that leaked onto the builder and steered it away from a
  file-creating `os.system("touch …")` payload. Fix: that rule is now `POC_CLIENT`-only. This is
  the conflation the decision-15 clarification above records: both roles build; only delivery
  differs, so delivery rules must be role-scoped, never `POC`-shared.

Also: `test_synth_backend` now clears `ANTHROPIC_FOUNDRY_*` too, or a repo-root `.env` (present on
a machine set up for live runs) makes the Foundry backend always win in those backend-selection
tests.

Second pass after the fixes: **all three seeds admit** (pyjwt and the stdin builder on the first
attempt; pyyaml within its retry budget), each with its three mutations. Offline suite 578 passed.

## 20. A verified LLM recipe and the safe-alternatives note go into the app prompt (2026-10-04)

**Trigger.** A transitive live run (2026-10-04; `vexds build --synthesize`, default budgets, three
`paper10` seeds) admitted **1/3**. pyyaml passed (its sink `yaml.load` explains itself). ai-prompter
failed 15/15: every wrapper wrote `Prompter(template_string=...)`, but the keyword is `template_text=`
and `**kwargs` swallows the wrong one, so `render()` ran on an empty template. terminal-controller
failed 15/15: every wrapper called the async `execute_command(cmd)` without `asyncio.run`/`await`.
Both are exactly what the hand-written recipes carried. The app prompt named the sink but never
said how to call it. Decided by the user in the alignment review with Cathrine's work (P7, P10).

**Decision.** Decision 7 is revised for two free-text fields, read by the **app** prompt only:
- `synth.sink_recipe`, but only when `synth.sink_recipe_provenance` says a model wrote it
  (`by: llm`) and running it verified it (`verified: true`), shown as a "HOW TO CALL THE SINK" block
  under the `Sink` line. A hand-written recipe (the paper10 seeds carry no provenance) is not used.
  Decision 7's objection was to hand-written prose, not to the call form; an LLM-written recipe
  grounded in the installed library and checked by running it meets that objection. Until
  Cathrine's harvester produces verified recipes (after #28), transitive admission stays near the
  1/3 above.
- `cve.location.safe_alternatives_note` (Cathrine's #18 field, same definition as PR #29), shown in
  a "Safe forms to avoid" block under the structured `functions:` list. It names safe forms a list of
  callables cannot: a flag (monai's `torch.load(..., weights_only=True)`), a configuration.
- The app rule about safe variants is reworded (tag `D20`) to cover functions, arguments, flags and
  configurations. The PoC prompt is unchanged.

**Code.** `spec/models.py`: `RecipeProvenance` and `SynthSpec.sink_recipe_provenance`;
`VulnLocation.safe_alternatives_note`. `build/prompt.py`: `verified_recipe()`, `_target_facts(for_app=)`,
the `D20` rule. All 22 golden app prompts regenerated (the rule and the block); no PoC prompt
changed. 5 new unit tests. Offline suite 583 passed.

**Revised 2026-10-22 (Jawed, PR #57):** a recipe written by hand is used too when it was checked by
running it (`by: human, verified: true`). The model-written recipes from #56 can be marked verified
while wrong (utcp-cli's `{message}` placeholder never reaches the shell); the three paper10-direct
recipes (utcp-cli, monai, terminal-controller) are hand-written and each was run against the
vulnerable and the fixed release. An unverified recipe, by either, is still not used.

## 21. Fixes from the PR #33 review (2026-10-07)

Mohannad's review of PR #33 (https://github.com/qcri/vex-ds/pull/33#issuecomment-6036210453).
All points were checked against the code before fixing.

- **The PoC could fake the SSRF.** The canary records any request and the PoC is told its URL,
  but the PoC audit never flagged network I/O, so a `poc.py` that fetched the canary itself was
  admitted (pyjwt does not set `require_library_reach`). The audit runner now flags a
  `socket.connect` to the canary port (`VEXDS_POC_DENY_PORTS`, from
  `registry.poc_forbidden_ports`); other connections, the app's port included, stay allowed. One
  `canary_port()` helper now gives the port to the probe, the effect line and the audit.
- **`poc_client` is decisive**, not recorded-only (`ROLE_ATTRIBUTION`, decision 16): any write by
  the PoC, temp files included, or a missing trace rejects an affected sample.
- **The benign run kept overwriting the exploit run's audit records.** The trace and app-audit
  files are set aside around the benign run; the benign run's copies get a `.benign` infix.
  `--benign` support is read from the script's code (a string constant), not from a comment.
- **Model file names** (`wrapper_files`) are checked by `synth.safe_relpath`: `..`, empty parts,
  backslashes and drive letters are rejected; a leading `/` is still dropped.
- **An infrastructure error during verify** retries the same pair once, then stops the seed. It
  used to regenerate the app (a paid call that says nothing about the app).
- `two_call_loop` enters the candidate context with `with`; `--reuse-app` records repo-relative
  paths, never host paths; the PoC rules say "below" (the interface and effect follow them, in
  the user message), which changed the 22 golden PoC prompts.
- **RQ1 metrics change meaning** with two-call synthesis: `n_attempts` and
  `retries_to_first_affected` count (app, PoC) pairs plus failed model calls, and the default
  budget is up to 15 verifies per seed (5 apps x 3 PoCs) plus one baseline run per passing pair.
  Numbers built before this PR (`rq1_metrics.json` of `paper10*`, the paper's tables) are not
  comparable with numbers built after it.
- **The PoC's time limit has one source** (found after the review): the prompt told a client "finish
  within about 15 s, stopped after 20" while V_dyn stopped it at `min(timeout_seconds, 20)` = 10 s
  for every seed, and the model follows those numbers (40 of 64 live PoCs retried exactly 8 s, 47
  used a 10 s request timeout). `spec.models.poc_time_limit(seed)`, beside `poc_role`, is now read
  by V_dyn (both roles) and by the PoC prompt, which states it once ("TIME LIMIT: ... after N
  seconds") plus a shared rule to keep timeouts short. A test checks the prompt names exactly
  that number. 22 golden PoC prompts change.
- **The committed `paper10*` datasets cannot be replayed** on the new code (decision 13). They
  replay from `main` before PR #33 (`05e1120`); the 3-seed rebuild after the alignment merges
  replaces them.

### Round 2 of the review (Mohannad, on `a27821e`)

- **A Docker failure is infrastructure, not the app's fault.** `run_verify_container` does not
  raise on a run timeout, empty output or a missing verdict; it returns `{"docker_error": ...}`,
  which `_verify_docker` turned into a failed verdict that `blame()` sent to the app, so the loop
  regenerated the app (his repro: 10 model calls, 5 launches). That verdict now carries
  `VerdictBreakdown.infra_error`, and the retry helper treats it like a raised error: the same
  pair once more, then the seed stops. An out-of-memory kill (exit 137) stays the program's
  fault and is blamed as before.
- **The PoC's trace is cleared at the start of every `v_dyn` run.** `_audit_env` did it, but a
  client with no `poc.py` returns before reaching it, so the previous program's clean trace read
  as `measured` for a script that never ran. A Docker test pins it.
- **`vexds replay` refuses a program built before the rework** (`shared/poc.txt` and no
  `shared/poc.py`) and names commit `05e1120`; `paper/README.md` says the same.
- Text: `--reuse-app` no longer mentions `poc.txt`; the `two_call_loop` docstring says the
  attempt counts are not comparable with the old runs; `reused_from` records
  `<dataset>/<seed_id>/synth/code` outside the checkout instead of just `code`.
- **A not_affected verdict now requires that the attack was delivered** (the `poc_delivered`
  probe, liveness role). Before, `_probe_verdict` checked only that the app ran and that no
  required probe fired, so a PoC that raised on its first line, posted to a dead port, or did
  not exist confirmed every not_affected mutant; on `main` the harness itself delivered the same
  body to every mutant, so this was new with a model-written PoC. Affected verdicts do not read
  liveness (the effect proves delivery). Client: the kernel's accepted-connection counter
  (`PassiveOpens` in `/proc/net/snmp`, per network namespace) rose while the client ran; V_dyn
  reads it after its own readiness check, which also connects to the app's port. Builder: the
  payload it printed was non-empty (`poc.build.json`, status `ok`). Not used: a clean exit
  (against a correct mutant the app may answer 500 and the PoC may rightly exit non-zero); the
  PoC's own `socket.connect` audit event (it fires before the connection succeeds, so it
  proves an attempt); the connection table (`/proc/net/tcp`), because a client that closes
  without reading the response, as `urllib` does, ends the connection with a reset and leaves
  no entry. Docker tests cover the reviewer's three PoCs (raises on line 1, dead port, no
  `poc.py`), the builder equivalents, and the working client.
- **"Transitive" had three definitions; the `location.transitive` flag is now the only one.** The
  prompt builder and the app parser read `location.reach_via`, the build loop read
  `seed.app is not None`, the gate read the flag. All 25 committed seeds agreed, so nothing broke,
  but a seed with `reach_via` and no `app:` block (the harvester could write one) got a wrapper
  prompt and was then verified on the direct path, which stages no wrapper: every attempt fails,
  each a paid call. `spec.models.is_transitive(seed)`, beside `poc_role`, reads the flag and is
  used by the prompt builder, the parser, the gate and V_spec's wrapper lookup. `Seed` validates
  that the other two facts agree: `reach_via` implies the flag, and the flag implies both
  `reach_via` and an `app:` block. An `app:` block alone stays legal, because a real direct
  application (P17 of the alignment review) is staged without being transitive; for that reason
  `run_seed` now asks two questions, `has_app` (sandbox setup, staging the affected program) and
  `transitive` (generate or reuse a wrapper closure). The relabelers read raw seed dicts and keep
  their own check, which a valid seed satisfies identically.
### Round 3 of the review (Cathrine, on `c6a0550`)

- **`runnable` had been redefined by the `poc_delivered` probe** (a regression of that probe).
  `VDynResult.runnable` was "every liveness probe", so once `poc_delivered` was one, a started app
  with a crashing or mis-targeted PoC read as not runnable: `blame()` threw a good app away, the
  recorded `runnable` in `sample.json` and the database changed meaning, and the benign baseline
  (whose payload is legitimately empty) read "the app did not run" (the Docker suite caught that
  one). `runnable` is the app's liveness again (`dyn._app_ran`: every liveness probe except
  `poc_delivered`); delivery still decides the not_affected verdict through its role. Tests: the
  aggregation, `blame()`, and a Docker test through the real verdict.
- **An unreadable required probe no longer passes a not_affected mutant.** The not_affected branch
  of `_probe_verdict` only checked `triggered`, and an unmeasured probe (canary unbound, watch
  directory missing, `check()` raised) is never triggered. It now also requires the required probes
  to be measured, as the affected side always did. Predates the rework.
- **The PoC audit flags `sqlite3.connect`** (sqlite3 creates its file in C, with no `open` event).
  A one-line stopgap in the blacklist; the PoC-faithfulness redesign replaces the blacklist.
- **The pre-rework refusal moved into `assemble_context`**, so `vexds export` and the realism metric
  refuse too, not only `vexds replay`. `vexds migrate-layout` still migrates an old dataset, but
  the migrated program does not assemble until it has a `poc.py`.
- **The benign run's `poc_delivered` reads `poc.benign.build.json`** (the probe context carries `benign`).
- Not changed on purpose: the `safe_alternatives_note` comment in `spec/models.py` is still the
  line her PR #29 carries, so the two hunks stay identical; she updates it when she rebases #29.
- Follow-ups from her review, not done here: `poc_delivered` for http counts any accepted
  connection, not bytes the app received; for CLI seeds a payload dropped by placement (NUL,
  invalid UTF-8, an `argv_template` without `{payload}`) still reads as delivered; "no JSON
  verdict" is always an infrastructure error; failed model replies are recorded with 0 tokens;
  outside `two_call_loop` an `infra_error` verdict is still a rejection; `RecipeProvenance` takes
  `prompt_id` / `version` (P11).

- **Open, with the reviewer:** builder rules versus the audit (`import numpy` raises
  `ctypes.dlopen`) are being replaced by the PoC-faithfulness work of the alignment code pass
  (`wiki/suggestions/poc-faithfulness.md` on `claude/code-pass`).

## Plan and status

| phase | what | needs Docker | state |
|---|---|---|---|
| A | `popen_python(text=)`; audit runner; `_run_poc_payload`; CLI wiring from the builder with `poc.body` fallback; `poc_client` probe and `blame`; role-tagged prompt rules and one shared transport accessor; lift the "http only" refusal; unit tests; golden files | no | **done**, `8e85327` |
| B | rewrite the 4 `test_cli_transport` tests to use builder scripts; run `make test-slow` on fresh images | **yes** | **done, 2026-10-01**: 591 passed, 1 skip (banks lock rot) on fresh images |
| C | delete the string machinery: `_GENERATED_POC_CLIENT`, the nonce-token substitution, `poc.body`, `load_poc_body`, `shared/poc.txt`, `has_poc`, the `poc_body` parameters, old-dataset reuse | no | **done**, verified by the Docker run above |
| D | first live synthesis run + the two fixes it surfaced | **yes** | **done, 2026-10-01** (decision 19); all three seeds admit after the fixes |

## What remains open

- **Removed, with the user's sign-off (2026-10-01):** `build/synth_transitive.py`, and from
  `build/synth.py` the old `run_synth`, `_build_messages`, `SynthOutput`, `_run_poc_builder`
  and `PocBuilderError`. `tests/unit/test_synth_backend.py` stays, ported to `synthesize()`.
  **Not removed:** the seed-schema fields `SynthSpec.prompt_template`, `SynthSpec.sink_recipe`,
  `ExploitSpec.canonical_payload`, `PocSpec.transport` -- the existing seed YAMLs still carry
  them, the seed-file split removes them, and their comments in `spec/models.py` now say
  "NO LONGER READ".
- **The Docker tests have been run** (2026-10-01, decision 19): `make test-slow` on fresh images,
  591 passed, 1 skip (the banks lock rot). This covered the rewritten `tests/integration/` and the
  two fixture `poc.py`.
- **Parity cannot be reused** (decision 13); a new baseline is needed after the merges.
- **The first live synthesis has been run** (decision 19): three seeds, all admit after the two
  fixes. A broader run over all paper10 seeds is still worth doing before the merge.
- `rq1.load_samples` globs the old two-level layout and finds no samples in the lineage-layout
  datasets. Older than this work; not touched.

## See also
- [[synth-targets]] - the proposal and its 2026-09-30 review
- [[2026-09-29-vdyn-rework]] - the earlier decisions this builds on (two calls; interface from seed + app)
- [[poc-form]] - the `poc.py` artifact the PoC target emits
- [[vdyn-probes]] - owns `build/writer.py` until it closes

## 22. The benign run decides for not_affected, and the probe menu has three runs (2026-10-13)

**Trigger.** A not_affected mutant only had to start and show no effect, so a mutant that crashes
on every request passed: 7 of 10 dead-guard mutants (`NameError`) and 8 of 10 safe-swap mutants in
`paper10-direct` (mutation-transforms handoff, #16). Step 2 of the mutation order agreed with
Mohannad on #16: make the benign response decisive for not_affected.

**Decision (Jawed).**
- The benign run (decision 18) now runs for **not_affected mutants too**, after their exploit run
  passed, and reads three probes, all catalogue entries (`resources/probes.yaml`, `benign_run`):
  - `benign_no_effect` (was `benign_baseline`): recorded only, as before.
  - `benign_handled`: the app handled the harmless input without an unhandled error.
    **Decisive both ways**: a parent or a mutant that crashes on it is rejected (`attribution` for
    the parent, `liveness` for a mutant). The coverage runner records exceptions that reach
    `socketserver.BaseServer.handle_error` (every http.server app) or escape the app's module;
    a CLI app must also exit 0. Blame: the app.
  - `benign_answer`: the answer (http: the PoC's last printed line; CLI: the app's stdout). On a
    mutant it is compared with the parent's. Recorded only: a dead guard or dead function rightly
    answers differently; it becomes decisive for IMAE. The PoC prompt gains one client rule (print
    the response as the last line): `PROMPT_VERSIONS[poc]` 1 -> 2, the 20 http PoC goldens move.
  - A reading that cannot measure abstains (no script, no `--benign`, input never delivered).
- **Three runs in the menu**: exploit, benign, fixed (`fixed_run: [fixed_no_effect]`, the
  fixed-version check of #34, listed now and wired in code-pass phase C; it reuses the
  `no_effect` check). Roles per direction live in `registry.BENIGN_ROLES`.
- Also fixed: the trace file is removed before each run, so a runner that dies before writing
  never hands on the previous run's readings.

**Code.** `probes/rerun.py` (three classes), `probes/registry.py` (`benign_probes_for`,
`BENIGN_ROLES`), `verify/dyn.py` (runner `unhandled_errors`, `_benign_run`, `v_dyn_baselined` both
directions, `followup` probes, `app.stdout` capture), `verify/gate.py` + `store/progstore.py`
(`expected_answer` through the container), `build/run.py` (mutants verified with the benign run
and the parent's answer; blame). Tests: `tests/unit/test_benign_run.py` (80).

## 23. The fixed run: an affected parent must not fire on the fixed version (2026-10-13)

**Trigger.** Cathrine's 2026-10-05 check (`wiki/sources/2026-10-05-fixed-version-check.md` on
`claude/mutation-profiles`, #34): 4 of the 10 `paper10-direct` affected samples still fire with the
library at its advisory-named fixed release (PyYAML, utcp-cli, PyJWT, monai), so they do not test
their CVE. Her table has a 5th that fires, terminal-controller, but against its latest release,
which no advisory names as a fix (so `null` since the #42 review).
P6 of the alignment review; Q2 (2026-10-07): reject the program and its whole lineage.

**Decision (Jawed).**
- `library.fixed_version` (optional) in the seed model. The value: the advisory's first patched
  version, and only that (Cathrine's rule, revised on the #42 review 2026-10-14: the earlier
  "next or latest release" fallback is dropped, a release no advisory names proves nothing).
  `null` = no advisory-named fix (ply, snorkel, terminal-controller, ai-prompter): the check is
  **unavailable**, recorded, not blocking. Values set in `datasets/paper10-direct/spec/seeds` only.
- The **fixed run** is the third run of the probe menu (decision 22): the same app and PoC, the
  library at `fixed_version`, in a second container (`verify/gate.py::fixed_run`, driver
  `run_fixed.py`: V_dyn only, since V_spec and V_stat read code that does not change with the
  version). Probe `fixed_no_effect` (check `no_effect`), role `attribution`.
- **When:** once, on the final admitted parent, before anything is archived or mutated. **No
  retry:** a parent that fires is archived under `rejected/` with its verdict (a transitive one with
  its whole promoted closure, M in `deps/`: PR #140 review, 2026-11-17), the seed ends with no
  samples, and no new SYNTH attempt is made. `metrics.json` records `fixed_run`: `clean`, `fires`
  or `unavailable`. The reading is stored with the parent's other probes (sample.json, DB).
- Unmeasured (never a rejection): no fixed version, not Docker, the fixed image does not build,
  or the container gives no reading.

**Not done.** A `vexds` subcommand that runs the check over an existing dataset; a live build of
the 10 paper seeds with it.
