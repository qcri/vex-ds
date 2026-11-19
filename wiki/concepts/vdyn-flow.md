---
title: V_dyn and the PoC - how the dynamic oracle works today
type: concept
status: draft
sources: [../../src/vexds/verify/dyn.py, ../../src/vexds/verify/probes/, ../../src/vexds/resources/probes.yaml, ../../src/vexds/verify/gate.py, ../../src/vexds/build/run.py, ../../src/vexds/build/synth.py, ../../src/vexds/build/prompt.py, ../../src/vexds/spec/models.py, ../../src/vexds/sandbox/docker.py, ../../src/vexds/store/progstore.py, ../../src/vexds/store/replay.py, ../../tests/fixtures/apps/transitive/pyyaml-cve-2020-14343/poc.py, ../../tests/fixtures/apps/transitive/banks-cve-2026-44209/poc.py, ../../tests/integration/test_poc_client.py]
updated: 2026-11-19
updated_by: claude (vex-ds-v4-53)
---

V_dyn is the exploitability leg of the gate V = V_spec ∧ V_stat ∧ V_dyn. It runs the program
under coverage.py inside a per-CVE Docker container, fires the seed's PoC once, and decides on
**one observable**: does `verification.v_dyn.side_effect_path` exist afterwards. The PoC is
produced once per seed (for the affected program) and re-fired unchanged at every mutant and
obfuscation. Tags like `[B2]` and `(7)` are stable handles for questions.

## 0. Big picture

```
 SEED YAML  datasets/<ds>/spec/seeds/*.yaml  (or tests/fixtures/seeds/*.yaml)
   library · cve(.location, .exploit) · synth(.poc) · verification(.v_dyn ..) · mutations · app?
        │
        ▼
 [A] vexds build / vexds run          (build/run.py · cli/__init__.py)
        ├─► [S] open_sandbox()  → per-CVE image (pinned lib + coverage + vexds, tag *-v<IMAGE_VERSION>)
        ├─► [B] get (app, poc.py)                            -- app, then PoC given that app, §1
        ├─► [V] verify(app.py, expect_affected=True)         -- §2, §3
        │        rejected → blamed on app or PoC, only that one regenerated; archived in rejected/
        │        admitted ↓
        ├─► progstore.write_shared → <out>/<seed>/shared/poc.py   ◄── ONE PoC script per seed
        ├─► [M] each mutation → verify(mutant, expect_affected=False)   SAME poc.py
        ├─► [O] each obfuscation of affected + mutants → verify(parent's expectation)  SAME poc.py
        └─► [W] writer.py → sample.json    [D] store/db.py → vexds.db
```

## 1. [B] Where the app and the PoC come from

> **Rewritten 2026-10-01, branch `claude/synth-targets`.** The four routes below used to
> differ in prompt, in output (a `poc_body` string or a `poc_builder` run on the host) and in
> how the PoC was produced. Now every route yields the same two things: an app, and a `poc.py`
> client script. Decisions: [[2026-09-30-synth-targets]]. The old description is in git history.

```
                              seed.app is None ?
          ┌──────── yes ─────────┬────────────── no (transitive P→M→L) ──────────────┐
          ▼                      ▼                        ▼                          ▼
 [B1] DIRECT SYNTH        [B2] STAGED FIXTURE      [B3] TRANSITIVE SYNTH      [B4] REUSE-APP
 run.py::synth_with_retry run.py::stage_affected   run.py::_generate_          run.py::_stage_frozen_closure
                                                    transitive_closure
 two_call_loop            files + poc.py ← the     two_call_loop              code + lock + shared/poc.py
  1. app  = synthesize(seed,"app")                 (candidate = a sandbox      (a frozen dataset's
  2. poc  = synthesize(seed,"poc", given=app)       over the staged closure)   (a dataset without it is refused)
  a rejection is blamed on ONE target; a PoC fault regenerates only the PoC
  budgets: --retry-app (5)  --retry-poc (3, per app)
          └──────────────────────┴────────────┬────────────┴──────────────────────────┘
                                              ▼
                  sandbox.workdir/poc.py (+ app.py, wrapper) → [V]      shared/poc.py → replay
```

**The prompt** (`build/prompt.py`) is assembled from the seed's structured fields; nothing
per seed is prose. `synthesize(seed, "app")` is told the CVE, the sink, the topology
(single file, or P→M→L from `location.reach_via`) and the interface the app must expose.
`synthesize(seed, "poc", given=app)` is told the interface, the **whole app source** (wrapper
included), the vulnerability class, and **one effect line**: the witness probe's `effect:` in
`resources/probes.yaml`, which names the effect's target (`/tmp/vexds_watch/`, or the canary
address) and never a file name or how the check works (§C, decision 8). Fixed rules live in one
tagged list, `prompt.RULES`; `tests/fixtures/golden_prompts/` holds every seed's rendered
prompts for review (regenerate with `tests/fixtures/golden_prompts/regenerate.py`).

`prompt_template` and `canonical_payload` are **gone from the seed** (2026-10-14; old files load, the keys ignored), and a hand-written `sink_recipe` is not read.
A staged fixture that ships no `poc.py` has no PoC; produce one with
`vexds synth --target poc --app-from <dir>`.

**Which `poc.py` V_dyn runs** (`dyn._poc_script`): the one in the workdir, for every seed. V_dyn
never writes one: **there is no generated fallback and no stored payload string** (deleted
2026-10-01, phase C of decision 15). A program with no script has no PoC, so nothing exploits it.

## 2. [V] verify() and the Docker hop

```
 HOST  verify/gate.py::verify() → _verify_docker()          CONTAINER  docker run --rm --network none
   stages in workdir: app.py, seed.json (poc.py is there),    --memory 2g --pids-limit 512
   harness.json (expect_affected, justification, port,        --tmpfs /tmp:exec,size=128m -v wd:/app
   request shape), run_harness.py (progstore.RUN_HARNESS)   ┌───────────────────────────────────┐
   [+ wrapper M, requirements.lock for transitive]  ──────► │ run_harness.py                    │
   timeout = v_dyn.timeout_seconds + 60 s (+600 codeql)     │ Sandbox(/usr/local, /app)         │
                                                            │ verify() in-process:              │
 _parse_verdict(stdout) → VerdictBreakdown  ◄────────────── │  v_spec · v_stat · v_dyn (§3)     │
                                                            │ print one JSON line               │
 admitted = V_spec ∧ (V_stat ∨ v_stat.mode=="advisory") ∧ V_dyn   └───────────────────────────┘
```

`--network none` and the private `/tmp` are what make the canary and the marker
container-private.

## 3. Inside v_dyn(), in time order

```
 (1) write _vexds_runner.py (_COVERAGE_RUNNER, a string in dyn.py)
 (2) delete stale side_effect_path
 (3) role = poc_role(seed): "client" (http) or "builder" (stdin/argv/file/env)
     nonce = secrets.token_hex(8)
 (4) resolve the seed's PROBES (registry, §6) and prepare() each, before the launch:
       fs_marker / ssrf_canary_hit → delete a stale side_effect_path
       ssrf_canary_hit            → canary HTTP on 127.0.0.1:<v_dyn.canary_port>; any hit
                                    writes the marker
 (3') BUILDER role only: run poc.py BEFORE the app exists, through the audit runner (below).
     stdout (raw bytes) is the payload; stderr -> poc.stderr. Cap 10 s / 1 MiB. A crash, a
     timeout or no output gives an EMPTY payload and the app still launches (the failure is
     the PoC's). Status in poc.build.json, payload in poc.payload.
 (5) env: VEXDS_APP_PATH, VEXDS_TRACE_PATH, VEXDS_LOCATION_FILE_SUB/FUNC, VEXDS_LIBREACH_FILE_SUB/FUNC
     CLI: VEXDS_APP_ARGV ({payload}/{payload_path}), env_var, poc.input, stdin pipe; the
     payload bytes come from (3'). argv and env need UTF-8 without NUL, else the payload is
     empty there; stdin and the file take any bytes
 (6) http: wait while anything but TIME_WAIT holds the port (TIME_WAIT alone: go at once)
     → launch runner in its own process group
       runner: coverage.start → runpy(app.py,"__main__"); on exit or SIGTERM _emit() writes
       _vexds_trace.json {location_reached, app_started, library_file_reached,
       library_function_reached (site-packages/<pkg>/ only)}
     http: wait_for_port(expected_port, 8 s) → port_up
 (5b) stdin → write, close (LAUNCH WIRING: the pipe is V_dyn's own, like argv/env/file)
 (7) CLIENT role only: run the poc.py client AFTER launch (cap min(timeout_seconds, 20) s)
       script = the poc.py in the workdir (synthesized, or an app: fixture's own);
                none -> nothing runs, no trace, so poc_client reads unmeasured
       EVERY poc.py run, client or builder, goes through _vexds_poc_runner.py
       (_POC_AUDIT_RUNNER): sys.addaudithook records a write-mode open, a spawn/exec/fork,
       a rename/remove/mkdir/link/truncate, a shutil copy/move/remove or a ctypes.dlopen
       into _vexds_poc_trace.jsonl, one line each, the moment it happens. Only the PoC is
       hooked, never the app. Network I/O, reading and printing are never flagged.
       env: VEXDS_POC_SPEC (transport/method/path/content_type/port),
            VEXDS_POC_PORT_UP, VEXDS_NONCE
       capture → workdir/poc.stdout, poc.stderr, poc.nonce
 (7b) BENIGN RUN (an affected parent being admitted, or a not_affected mutant; after the
     exploit run PASSED): run steps (1)-(11) once more with benign=True -- the PoC gets
     --benign, captures go to poc.benign.* / app.benign.stdout -- and read the catalogue's
     `benign_run` probes: `benign_no_effect` (recorded), `benign_handled` (decisive both
     ways), `benign_answer` (recorded; a mutant's vs the parent's). Appended to the exploit
     run's probes (decisions 18 and 22). Skipped for obfuscations and when the exploit run
     failed.
 (8) http: wait 2 s (_HTTP_SETTLE_S) / cli: wait timeout_seconds (10) → SIGTERM group
     → 15 s grace → SIGKILL
 (9) drain stderr tail; probe.stop() each (this is where the canary
     shutdown lives) -- BEFORE the reading, so no late straggler lands between the two
(10) read _vexds_trace.json into the ProbeContext, then probe.check() each
     fs_marker / ssrf_canary_hit: exists(side_effect_path), then delete it
(11) verdict from the probe ROLES (§4)
```

## 4. Verdict

```
 affected:      ok = every `decides_both` AND every `decides_affected` probe triggered
 not_affected:  ok = every `decides_not_affected` probe triggered, every `decides_both`
                     probe measured, AND no `decides_both` probe triggered
 `recorded` probes never decide
 location_reached: recorded, never decides
```

Role names since 2026-10-27 (#77): `decides_both` was `required`, `decides_affected` was
`attribution`, `decides_not_affected` was `liveness`, `recorded` was `supporting`. Older
paragraphs below use the old names. A verdict stored before the rename reads in the new names
(`probes/base.py::LEGACY_ROLES`), and any other role is refused, because the verdict picks
probes by their exact role and an unknown one would drop out of every check.

With one witness per seed (`fs_marker` or `ssrf_canary_hit`), `library_reach` deciding the
affected side (at the time: iff the seed set `require_library_reach`; since 2026-10-14 for every
seed the catalogue does not except, §6), and `runnable` as the only probe deciding not_affected,
this is the rule it replaced, restated:

| role | probe | old expression |
|---|---|---|
| decides_both | `fs_marker` / `ssrf_canary_hit` | `side_effect` |
| decides_affected | `library_reach` (unless excepted, §6) | `library_function_reached` |
| decides_not_affected | `runnable` | http: `port_up or exit==0`; CLI: `app_started` |

`tests/unit/test_vdyn_probes.py` checks the two forms against each other over the whole
32-row truth table, so the equivalence is asserted rather than argued.

Why the exploit witness and not `location_reached`: some libraries route "safe" call sites
through the same internal function as the unsafe ones (`yaml.safe_load` → `yaml.load(..,
Loader=SafeLoader)`), so location-reach alone is not a sound proxy for exploitation.
Why the `decides_not_affected` probes are not read on the affected side: a CLI exploit that
crashes the interpreter *after* firing is still a successful exploit. Why the `decides_affected`
probes are not read on the not_affected side: a not_affected mutant is *expected* to break the
library path.

## 5. Config that shapes this flow

| # | Where | Controls |
|---|---|---|
| C1 | seed YAML | `verification.v_dyn.*` (location, side_effect_path, witness, canary_port, timeout_seconds, library_reach_*); `synth.poc.*` (transport, method, path, content_type, argv_template, env_var); `synth.expected_port`, `sink_recipe`; `category` (body vs builder); `app.*` |
| C2 | fixture dir `tests/fixtures/apps/transitive/<id>/` (hand-written tests only) | app.py, wrapper M, poc.py, requirements.lock. A SYNTH transitive seed has no lock of its own: the build freezes its library with today's dependencies ([[2026-11-09-transitive-seeds-no-app-block]]) |
| C3 | repo-root `.env` | synth LLM backend and model |
| C4 | `VEXDS_SEEDS_DIR` / `--seeds-dir` | which seeds `vexds build` reads |
| C5 | `resources/cwe_categories.yaml` | CWE → category for the coverage matrix only; V_dyn and synth read `seed.category` |
| C6 | `resources/xi_cwe.yaml`, `resources/rules/` | V_spec / V_stat, not V_dyn (same per-CWE data-file pattern) |
| C6b | `resources/probes.yaml` | the V_dyn probe catalogue: family, observed channel, implementing class, the `witness_probes` map that selects a seed's probes, and the hand-picked `exceptions:` (§6) |
| C7 | `src/vexds/__init__.py::IMAGE_VERSION` | image tags; stale image = stale in-container V_dyn |
| C8 | code constants | 8 s port wait, 20 s poc.py cap (`_POC_CLIENT_CAP_S`), 15 s grace, +60 s budget, container limits, the coverage runner, the PoC audit runner (`_POC_AUDIT_RUNNER`), the builder caps (`_POC_BUILDER_CAP_S` 10 s, 1 MiB), the prompt rules (`build/prompt.py::RULES`) |
| C9 | per-run files | harness.json, seed.json, poc.py, run_harness.py (the replay contract) |
| C10 | `configs/generators.yml`, `configs/nat/` | evaluation only, not V_dyn |

## 6. The probe registry (2026-09-30)

Steps 4, 10 and 11 used to be one hard-coded observable: *does `side_effect_path` exist*.
They now run a list of **probes** — named checks of one security property each — resolved per
seed from a catalogue. Design point 4 of 5; design page [[vdyn-probes]], decision
[[2026-09-29-vdyn-rework]] §3.

```
 resources/probes.yaml      the CATALOGUE: name -> {family, observes, check, params}
        │                   ships with the package (it defines the oracle, like xi_cwe.yaml)
        ▼
 verify/probes/registry.py  SELECTION: probes_for(seed) -> [Probe], each with a ROLE
        │                   _select(seed) is the one function the seed-file split touches
        ▼
 verify/probes/base.py      Probe: prepare(ctx) -> [run] -> stop(ctx) -> check(ctx)
                            ProbeResult(name, family, triggered, role, measured, evidence)
                            ProbeContext: seed/spec/workdir/nonce + the run's observations
```

**Update 2026-10-27, branch `claude/probe-taxonomy` (#77): roles and families renamed.** Each
probe has two labels, and they no longer share a word. The **role** (set per seed by the
registry) says which verdict the probe decides: `decides_both`, `decides_affected`,
`decides_not_affected`, `recorded` (§4 has the old names). The **family** (fixed per probe, in
the catalogue) says what the probe looks at; it replaces the CIAA-style families, which nothing
read. Decision [[2026-10-27-probe-taxonomy]]. The catalogue key `witness_supporting` is now
`witness_recorded`. The paragraphs below keep the names of their date.

| family | looks at | probes |
|---|---|---|
| witness | the attack's effect, in the attack run | `fs_region`, `ssrf_canary_hit`, `file_read_canary` (since 2026-11-10, [[2026-11-10-file-read-witness]]) |
| control | the same effect in a control run (harmless input, fixed library), where it must be absent | `benign_no_effect`, `fixed_no_effect` |
| liveness | the program and the test: it started, the input arrived, a normal request was answered | `runnable`, `poc_delivered`, `benign_handled`, `benign_answer`, `feature_off_handled` |
| attribution | the path the effect took: through the real library, made by the app and not the PoC | `library_reach`, `poc_client` |
| justification | the mutation itself: the library uninstalled, the feature-off raise on the attack's path, the sink still reached with the constant | `component_absent`, `feature_off_reached`, `benign_sink_args`, `vulnerable_function_reached` (since 2026-11-17) |
| diagnostic | what the app did, to explain failures | `app_audit` |

**Six probes** (the table below is the original four; `fs_region` and `poc_client` were added
2026-10-01, see the updates under it).

**Four probes, deliberately.**

| probe | family | observes | implementation |
|---|---|---|---|
| `fs_marker` | integrity | filesystem | `probes/fs.py::FileExistsProbe` |
| `ssrf_canary_hit` | access_control | network | `probes/net.py::CanaryHttpHitProbe` (a `fs_marker` that also stands up the canary) |
| `runnable` | liveness | process | `probes/generic.py::AppStartedProbe` |
| `library_reach` | attribution | coverage | `probes/generic.py::LibraryReachProbe` |

**Update 2026-10-01, branch `claude/synth-targets`: a benign baseline.** `benign_baseline` is a
*derived reading*, not a probe class: it comes from a second run of the same PoC with `--benign`
(step 7b) and is recorded-only (`registry.BASELINE_ROLE`). Decision 18 of [[2026-09-30-synth-targets]].

**Update 2026-10-13, branch `claude/code-pass`: the benign run is in the menu.** The catalogue has
three runs of the same PoC (exploit, benign, fixed). The benign run's probes are catalogue entries
with classes (`probes/rerun.py`): `benign_no_effect` (was `benign_baseline`, still recorded),
`benign_handled` (no unhandled error on the harmless input, from the runner's new
`unhandled_errors` trace key; `attribution` for a parent, `liveness` for a mutant, so a crash
rejects either), `benign_answer` (recorded), and since 2026-10-14 `benign_sink_args` (recorded: the
arguments the sink received, for the VCCA constant and the IMAE allowlist; the runner's profile hook
is armed only after the library's package has imported). Roles per direction in `registry.BENIGN_ROLES`.
`fixed_no_effect` is listed for the fixed-version check (#34), not wired yet. Decision 22 of
[[2026-09-30-synth-targets]].

**Update 2026-10-13, branch `claude/code-pass`: the fixed run is wired.** After the SYNTH loop the
final admitted parent's PoC is fired once more, in a second container whose image pins
`library.fixed_version` (`verify/gate.py::fixed_run`, V_dyn only). `fixed_no_effect` is decisive:
a parent that still fires is rejected with its lineage, no retry. Unavailable when there is no
fixed version (ply, snorkel). Decision 23 of [[2026-09-30-synth-targets]].

**Update 2026-10-14, branch `claude/code-pass`: the probe menu decides `library_reach`, not the
seed (Jawed).** The per-seed flag `verification.v_dyn.require_library_reach` is gone: the loader
ignores it with a `FutureWarning`. `library_reach` is `attribution` for every seed, except those
listed by hand under `exceptions: library_reach:` in `resources/probes.yaml` (seed id -> reason),
where it is `supporting` (recorded only). The seed only says where to look
(`library_reach_file`, `library_reach_function`). A seed that names neither and is not excepted
still loads (a harvester draft must), but `vexds build` refuses to start and names the missing
fields (`registry.library_reach_missing`). The 7 seeds that had opted out: pyjwt (direct) now
names `jwt` / `fetch_data` like its transitive twin; the 4 pyyaml seeds (both datasets, both
fixtures) name `yaml/__init__.py` / `load` like the CLI fixtures; the 2 utcp-cli seeds are the
first exceptions (the command runs in `asyncio`, outside `utcp_cli`; #34). Schema v2 (`spec/v2.py`)
drops the flag too (Cathrine on #12: in our PR); a v2 seed without `library_reach_function` lists
it in `unverified`, so it loads but is not buildable.

**Update 2026-10-28, branch `claude/benign-status` (#49 point 1): `benign_handled` reads the status
codes.** An app that catches its own error and answers it with a 500 never reaches `handle_error`,
so the unhandled-error check passed it (the banks parent answered 500 to every request and was
admitted on 10-20). The runner now wraps `http.server.BaseHTTPRequestHandler.send_response` and
records every status in the trace's `response_statuses` (http.server's `send_error` and werkzeug's
dev server both go through it). For http, `benign_handled` also fails on a 5xx (`rerun.server_errors`),
except 501, which http.server sends by itself to a method the handler has no `do_<METHOD>` for (a
PoC's GET health check against a POST-only app; 8 of 113 local PoCs do one). One rule for parent
and mutant: a parent that sent a 5xx is rejected, so every admitted parent sent none and a
mutant's "5xx the parent did not send" is any 5xx; no parent reading is handed down. A server that
does not use `send_response` (uvicorn) records no status and is judged on its errors only. The
feature-off mutants, which answer 500 on purpose, keep `benign_handled` recorded and
`feature_off_handled` deciding. Not in this change: a PoC without `--benign` (#49 point 4, with
#80) and the APP prompt rule "answer a failed request with a 5xx" (Cathrine's, #49 point 2).

**Update 2026-10-14, branch `claude/code-pass`: `benign_handled` reads the mutant's answer (C1).**
On the not_affected direction the probe also fails when the benign answer shows a misused
`object()` sentinel (`rerun.SENTINEL_ERRORS`: `'object' object`, `type 'object'`) and the parent's
answer does not. The dead-guard mutation binds the guarded names to such a sentinel; an app that
catches the resulting TypeError and answers with its message raised nothing the runner sees, so
the unhandled-error check alone passed it. **Removed 2026-10-21:** the dead guard and CNP now raise
a deliberate error, and `feature_off_handled` decides their harmless run by where each unhandled error
was raised (the runner records `unhandled_origins`); see [[2026-10-21-feature-off-expected-error]].

**Update 2026-11-17, branch `vex-ds-v4-53/p5-vcca-reach-vulnerable` (P5, #136): a VCCA mutant's
harmless run must reach a vulnerable function.** New benign-run probe `vulnerable_function_reached`
(family justification, observes coverage, `probes/generic.py::VulnerableFunctionReachedProbe`),
taken on VCCA mutants only (`registry.JUSTIFICATION_ONLY`). In the benign run `v_dyn` hands the
runner the seed's `vulnerable_functions` in `VEXDS_VULN_FUNCS` (`dyn.vulnerable_functions_env`);
the runner finds each def by its file under a site-packages (or dist-packages) entry of sys.path
and its exact qualname (`_def_node`: class, then method), and counts it as run by the arc test
`library_reach` uses (`_entered`, factored out of `_func_executed_in`); the trace gets
`vulnerable_functions_found` / `_reached`. Role per seed (`registry.vcca_reach_role`, the first
benign role that depends on the seed, so `benign_probes_for` now takes `seed=`):
`decides_not_affected` when the seed lists `vulnerable_functions` and the catalogue's
`exceptions: library_reach:` does not name it, else recorded. It is in `v_dyn_baselined`'s
`must_measure` beside `sink_args_constant`: decisive and unmeasured rejects. Why: pyyaml's VCCA
constant reached `yaml.load` and no `FullConstructor.construct_python_*`, and both pyyaml VCCA
mutants were admitted. See [[mutation-vcca]] (To do). `vexds replay` does not take the benign run
(`progstore.assemble_context` leaves `baseline` off), so a replay does not apply this probe.
**Amended 2026-11-19 (#143 review):** what counts as run is the seed's `sink.harmful_calls`. A list
of call names (`VEXDS_HARMFUL_CALLS`): one of those calls' lines inside a vulnerable def ran (exact
dotted callee, coverage line data; trace `harmful_calls_found` / `_reached`), because entering is not
enough (titiler's `_process_gen` entered with `gens=[]`, its `jinja2.Template` never run). `entry`:
the entry test above. Absent with `vulnerable_functions`: VCCA refused at mutation, the probe
unmeasured, no fallback. See [[mutation-vcca]].

**Update 2026-10-01, branch `claude/synth-targets`: the app is audited too.** A seventh probe,
`app_audit` (`probes/generic.py::AppAuditProbe`, family diagnostics), is `supporting` for every
seed: recorded, never deciding. An audit hook in `_COVERAGE_RUNNER` records the APP spawning a
process, exec'ing, unpickling (`pickle.find_class`) or connecting (`socket.connect`) into
`_vexds_app_audit.jsonl`. It explains failures rather than judging them. Decision 17 of
[[2026-09-30-synth-targets]].

**Update 2026-10-01, branch `claude/synth-targets`: the PoC is watched, not scanned.** A sixth
probe, `poc_client` (`probes/generic.py::PocClientProbe`, family attribution, observes process),
has the `attribution` role: decisive on the AFFECTED direction only, because a not_affected
verdict judges the app, not the script. It reads `_vexds_poc_trace.jsonl`, which the audit
runner in step (7) writes. Triggered means the script stayed a client; `measured=false` when
the runner left no trace, which can only reject. The reason: the effect probe reads a
filesystem the script and the app share and cannot tell who wrote a file, so a script that
wrote the file itself would look like a successful exploit. `build/run.py::blame` sends a
flagged script back to the PoC. A static scan was rejected because it is evaded by
`exec("imp"+"ort os; ...")`; the audit hook sees the call at run time. A write through
native code is invisible to it, so loading native code is flagged instead. Decision 16 of
[[2026-09-30-synth-targets]].

**Update 2026-09-30, branch `claude/synth-targets`: the filesystem witness is now a watched
directory.** A fifth probe, `fs_region` (`probes/fs.py::DirNewFileProbe`, family integrity,
observes filesystem), is the **required** probe for every `witness: filesystem` seed: V_dyn
empties `/tmp/vexds_watch/` before the run, and any file that appears there is the effect.
`fs_marker` stays beside it as **supporting** (recorded only, from `witness_supporting` in the
catalogue) so old and new readings can be compared. `ssrf_canary_hit` is unchanged, and
`fs_marker` is deliberately not added beside it, because the canary writes that same marker
file. Each witness probe also carries an `effect:` line, which `registry.effect_for(seed)`
fills in for the synth prompt. Programs whose PoC writes only the old marker are no longer
admitted; that was accepted. Decisions 5, 9 and 13 of [[2026-09-30-synth-targets]].

The larger catalogue the design page sketched (`secret_leak`, `record_modified`, the
`audit_*` family, `CWE-22` / `CWE-89` profiles) is **not built**: it waits until a seed needs
it. The plumbing `secret_leak` / `exec_nonce` would need already exists (`poc.stdout`,
`poc.stderr`, `poc.nonce`, `VEXDS_NONCE`); `ProbeContext.workdir_text()` is the seam that
reads it.

**Roles, not probes, carry the polarity.** `triggered` is a probe's own reading and means
only "the property I watch for happened". Whether that is good or bad is the role's job
(§4). The same check is `decides_affected` for one seed and `recorded` for another, which is
why the catalogue declares no role — the registry assigns it per seed (asserted by a test).
What a probe looks at is its family, which the catalogue does fix (#77).

**`measured=False`** is a third state, distinct from a clean negative: the probe could not
observe at all (`library_reach` on a seed that declares no `library_reach_file`; a canary
that failed to bind; a `check` that raised). It forces `triggered=False`, so an unmeasured
probe can only ever *reject*, never admit. This is the reading error the pyyaml transitive
seed invites — its `library_function_reached=False` means "not measured", not "not reached".

**Selection is derived, not declared — for now.** `spec/models.py` is frozen while the seed
YAML is split into app/poc/verifier files, so there is nowhere to put an explicit per-seed
probe list. The registry derives it from the existing `verification.v_dyn.witness`
(`filesystem` → `fs_marker`, `ssrf_canary` → `ssrf_canary_hit`), which is a pure rename with
no schema change, so admissions provably cannot move. This **inverts** what the design page
proposed (CWE profiles primary, per-seed list an override): explicit per-seed selection is
primary and CWE profiles are a later defaulting layer, so the "is the profile key CWE,
category or exploit kind?" question stays open instead of blocking. `registry._select` is
the one function that changes when the split lands.

**The canary port comes from the seed, not the payload.** `_extract_ssrf_port` is gone. It
parsed the first `http(s)://` URL out of the PoC payload text and listened wherever that
pointed, so the program under test got to choose where the witness listened;
`verification.v_dyn.canary_port` is authoritative now. Both committed datasets store
`http://127.0.0.1:9302/pwn` against `canary_port: 9302`, so the resolved port does not move —
a test asserts that agreement for every `ssrf_canary` seed, since the parity claim depends
on it.

**Per-probe results cross the hop** (`VDynResult.probes`) and land in the `verdicts.evidence`
JSON blob and in `sample.json`. Per-probe *columns* are deliberately not added — that is a
later phase, and `store/db.py` is edited by other work.

**Not done here, and why:** `runnable` is still transport-specific inside its probe (http:
bound its port or exited 0; CLI: the `app_started` breadcrumb). It can only become genuinely
transport-agnostic once `app.launch` exists ([[poc-form]] §B), which is blocked on the same
frozen schema. Moving the rule into a named probe without generalising it was the point.

**Parity of the probe refactor, measured 2026-09-30.** Same procedure as poc-form's (below):
all 112 `paper10-direct` programs replayed through `vexds replay`, round A with the
pre-change code (`82e73d4`), round B with the probes (`154d1ba`), each from its own
`git archive` export with its own `IMAGE_VERSION` suffix (`-vdppre`, `-vdppost`), run
**sequentially**, and each base image checked to hold the intended code before the round.
Both rounds: **108/112 admitted, 0 errors, and `admitted`, `v_spec_ok`, `v_stat_ok`,
`v_dyn_ok`, `side_effect_observed`, `location_reached`, `library_function_reached`,
`runnable` identical on all 112 (896 values, 0 differences)**. The 4 non-admissions are the
known pyjwt `obf-alias_imports` programs in both rounds. pyjwt is the `ssrf_canary` seed; its
canary bound on 9302 for all 12 programs, so dropping `_extract_ssrf_port` moved nothing.
Not covered: the transitive `paper10` dataset (the `app:`-seed path), which was not replayed.

## Observations (2026-09-29)

- **A fixture `poc.py` is a CLIENT, not a driver — V_dyn owns the launch.** (Resolved
  2026-09-29; see "The poc.py client contract" below.) Both transitive fixtures used to
  start their **own** `app.py` via `subprocess.Popen` while V_dyn's runner already served
  the same port, so two instances existed and the fixture's copy lost the bind. Fixed in
  both fixtures; the launch and the matching teardown are gone and the health-wait loop
  stays.
- Those fixtures write a known content (`printf VEXDS_HIT > /tmp/vexds_hit_f7_*`) and
  `poc.py` asserts it; V_dyn only checks existence.
- Every observable is still a file: the SSRF canary converts a network hit into one. There is
  no process-event, response, or baseline-diff observation yet — but since 2026-09-30 the
  observation is named and catalogued rather than hard-coded (§6).
- **`library_file_reached` was always False on the Docker path. FIXED 2026-09-30.** The
  runner computed it and wrote it to `_vexds_trace.json` (`dyn.py:193,202`), and the
  in-process read was fine, but the container→host hop dropped it: `store/progstore.py`
  serialised only `library_function_reached`, and `verify/gate.py` reconstructed
  `VDynResult` without the file field. Since Docker is the only backend, **every value ever
  recorded for it was a constant False** — impossible by the runner's own logic, which sets
  the file flag *before* the function flag, and confirmed empirically by a run reporting
  `library_function_reached=True` alongside `library_file_reached=False`. Both halves now
  carry it. It is still measurement-only and never gates, so no past verdict was wrong, but
  any figure computed from the old recorded value is meaningless.
  The general lesson: the container hop is two hand-written halves
  (`progstore.RUN_HARNESS` writes, `gate.breakdown_from_container` reads) and anything they
  disagree about is lost silently. `breakdown_from_container` was extracted from
  `_verify_docker` so that half is now unit-testable without Docker.
  **Verified end to end 2026-09-30** through the real Docker gate on the pyyaml stdin seed:
  an app calling `yaml.load` gives `VDynResult.library_file_reached=True` (pre-fix code:
  False beside `library_function_reached=True`), and an app that never imports yaml gives
  False. In the `paper10-direct` replay the container now reports it True for 76 programs and
  False for 36, never False where the function flag is True.

## The poc.py client contract

Since 2026-09-30 **every** seed is delivered by a `poc.py` client, not just `app:` seeds
(see "One delivery path" below). V_dyn fires it **after** it has already launched `app.py`
under `_COVERAGE_RUNNER`. So `poc.py` must:

- **Not start `app.py`.** The coverage-traced process is what produces
  `library_function_reached`, which is half the affected verdict wherever the
  `library_reach` probe is decisive (§6). A second instance races the port bind;
  if the fixture's copy ever won, the exploit would fire untraced,
  `library_function_reached` would come back False, and a correct sample would be rejected
  with a misleading reason. Do not "fix" that by making V_dyn skip its launch — the tracer
  is the point.
- **Keep a health-wait loop.** V_dyn's instance still needs time to import coverage plus the
  target library and bind. The `wait_for_port(..., 8 s)` in step (6) is a budget, not a
  guarantee, and `poc.py` runs on a fixture-hardcoded port that may differ from
  `synth.expected_port`.
- **Use the stdlib only** (plus the pinned library under test). `urllib.request`, not
  `requests` — the same "pinned library + stdlib" rule the synth prompt enforces.
- **Not depend on its own exit code.** V_dyn caps it at
  `min(timeout_seconds, 20)` s and kills it on overrun; the coverage trace and the marker
  file, not the script's exit status, are the oracle. Let a lost response fall through to
  the side-effect check.

Verified 2026-09-29 on both fixtures (a full `verify(expect_affected=True)` through the real
Docker gate): both admitted, `side_effect_observed=True`, and the exploit provably executed
inside V_dyn's traced process — banks reports `library_function_reached=True` under its
`require_library_reach: true`, and pyyaml reports `location_reached=True` at
`yaml/__init__.py::load` (and `library_function_reached=True` when the measurement is
switched on, which its seed does not do).

## One delivery path (2026-09-30)

> **Superseded 2026-10-01.** This section records the first step. The generated client
> template it describes, the stored `poc.body` / `shared/poc.txt` it reads, and the nonce
> token substitution were **deleted** (phase C). V_dyn runs only the program's own `poc.py`;
> the sections above are current. Kept for the reasoning and the parity measurement below.

Delivery used to be four branches chosen by `transport`: the fixture script, an inline HTTP
request, a stdin write, and an implicit no-op for argv/file/env. It is now **one**: V_dyn
runs a `poc.py` client for every seed.

| | where the script comes from | who reads the payload |
|---|---|---|
| `app:` seed shipping a `poc.py` | the fixture's own, **never overwritten** | the script, at run time |
| everything else | `dyn._GENERATED_POC_CLIENT`, written into the workdir | the script, from `poc.body` |

The generated client is a fixed template; nothing is interpolated into its source. Its
delivery declaration arrives in the environment (`VEXDS_POC_SPEC`, `VEXDS_POC_BODY`,
`VEXDS_POC_PORT_UP`, `VEXDS_NONCE`), and `dyn._delivery_declaration()` is the single
accessor that builds it from the seed — the one function `app.launch` will replace when the
seed-file split lands.

Three consequences worth knowing:

- **`stdin` is launch wiring, not delivery.** The pipe belongs to V_dyn's own `Popen`, so
  only V_dyn can write it; it now sits with `argv`/`env`/`file`, which are placed before
  launch. That is the split [[poc-form]] §B draws between *how the app starts* and *how it
  is attacked*, arrived at from the implementation side.
- **What the PoC saw is kept.** `poc.stdout`, `poc.stderr` and `poc.nonce` land in the
  workdir. V_dyn used to discard `pocp.communicate()` entirely; this is the plumbing
  [[vdyn-probes]] needs for response-reading probes, already done.
- **A run-time nonce exists.** `VEXDS_NONCE` is fresh per `v_dyn()` call and the generated
  client substitutes it for `__VEXDS_NONCE__` in the payload it builds. No stored payload
  contains that token (asserted by a test), so it is inert for every existing dataset —
  which is why old datasets still replay unchanged. **Nothing reads the nonce back yet**:
  making a probe assert on it belongs to [[vdyn-probes]].

Only the generated client honours `VEXDS_POC_PORT_UP`, reproducing the previous
`if port_up:` guard exactly. A seed-shipped script still runs regardless of the port probe,
as before, because it hardcodes its own port and self-waits for health.

Deliberately **not** done here, to stay inside the deliver region (steps 3, 5, 7):
`_extract_ssrf_port` still parses the canary port out of the payload text, `runnable` is
still transport-specific, and `PocSpec`/`poc_builder`/`poc_kind` are untouched — the seed
schema is frozen while the seed YAML is split into app/poc/verifier files.

**Parity, measured 2026-09-30.** All 112 `paper10-direct` programs were replayed twice
through `vexds replay` — once with the pre-change code in the container, once with the
change — on branch-unique image tags so neither round could reuse the other's image. Both
rounds: **108 of 112 admitted, 0 errors, and every one of `admitted`, `v_spec_ok`,
`v_stat_ok`, `v_dyn_ok`, `side_effect_observed`, `location_reached`,
`library_function_reached` and `runnable` identical on all 112**. The 4 non-admissions are
the known pyjwt `obf-alias_imports` programs and they reproduced in both rounds, so the run
does discriminate. pyjwt is also the `ssrf_canary` seed, so the canary path is inside the
parity set even though it was not modified.

## Gotchas when re-running the transitive fixtures

- `tests/fixtures/apps/transitive/banks-cve-2026-44209/requirements.lock` pins
  `litellm==1.51.1`, which is **no longer on PyPI**, so `ensure_app_image` cannot build that
  closure from scratch any more. `tests/integration/test_poc_client.py` now covers the
  transitive fixtures (it did not before 2026-09-30, which is how the double-launch bug
  survived a green suite), but the **banks** case there is `skip`ped for exactly this
  reason — so `make test-slow` still does not exercise that closure.
  To verify that fixture on 2026-09-29 the image was reconstructed by hand: take the
  pre-existing `vexds-cve:app_banks_cve_2026_44209_5124b4f9_banks_2_4_1_py3_11` (built
  before the pin vanished, so it still carries litellm 1.51.1) and `pip install --no-deps`
  the current `vexds` over its stale 0.1.0 copy, leaving the pinned closure untouched. That
  image is kept as `vexds-scratch:banks_cve_2026_44209_manual_relock_2026_09_29`. It is
  deliberately **not** tagged with the name `ensure_app_image` looks up, so the framework
  never picks a hand-built image up silently; retag it onto
  `...py3_11_<IMAGE_VERSION>` only for a deliberate one-off run.
  **A repeatable recipe for testing banks against arbitrary framework code** (used
  2026-09-30 to verify the fixture both before and after the poc-form change): build a
  throwaway image `FROM vexds-cve:app_banks_cve_2026_44209_5124b4f9_banks_2_4_1_py3_11`
  that does `pip uninstall -y vexds`, copies `pyproject.toml` + `src/` and
  `pip install --no-cache-dir --no-deps -e` them, and tag it exactly
  `app_image_tag(seed.app, "3.11")` for the `IMAGE_VERSION` in force. `ensure_app_image`
  finds it and never tries to resolve the lockfile. Assert `md.version("litellm") ==
  "1.51.1"` in the build so a silently re-resolved closure fails loudly. Feeding it a
  `git archive <commit> src pyproject.toml` tree gives the same image for any commit, which
  is what makes a before/after comparison on that fixture possible at all.
- A seed that sets no `library_reach_file` / `library_reach_function` (the two utcp-cli seeds,
  excepted in the catalogue) has its `library_function_reached` **not measured**, reported as
  False. False there means "not measured", not "not reached". The pyyaml transitive seed was
  one until 2026-10-14; it now names `yaml/__init__.py` / `load`.

## See also
- [[vdyn-probes]] - the design behind §6, and the answers to its open questions
- [[2026-09-29-vdyn-rework]] - the decision that authorised it (page lands with `claude/dataset-layout`)
- [[2026-09-29-mobilecybench-probes]] - the paper behind the proposal
- [[poc-form]] - the deliver region: one `poc.py` client for every seed
- [[verifier-gate]] - the full V conjunction (page not written yet)
