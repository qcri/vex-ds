---
title: V_dyn and the PoC - how the dynamic oracle works today
type: concept
status: draft
sources: [../../src/vexds/verify/dyn.py, ../../src/vexds/verify/gate.py, ../../src/vexds/build/run.py, ../../src/vexds/build/synth.py, ../../src/vexds/build/synth_transitive.py, ../../src/vexds/spec/models.py, ../../src/vexds/sandbox/docker.py, ../../src/vexds/store/progstore.py, ../../src/vexds/store/replay.py, ../../tests/fixtures/apps/transitive/pyyaml-cve-2020-14343/poc.py, ../../tests/fixtures/apps/transitive/banks-cve-2026-44209/poc.py, ../../tests/integration/test_poc_client.py]
updated: 2026-09-30
updated_by: claude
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
        ├─► [B] get (app.py, PoC body)                       -- 4 routes, §1
        ├─► [V] verify(app.py, expect_affected=True)         -- §2, §3
        │        not admitted → rejected/ (B1 retries)   admitted ↓
        ├─► progstore.write_shared → <out>/<seed>/shared/poc.txt   ◄── ONE PoC per seed
        ├─► [M] each mutation → verify(mutant, expect_affected=False)   SAME poc.body
        ├─► [O] each obfuscation of affected + mutants → verify(parent's expectation)  SAME poc.body
        └─► [W] writer.py → sample.json    [D] store/db.py → vexds.db
```

## 1. [B] Where the PoC comes from

```
                           seed.app is None ?
          ┌──────── yes ─────────┬───────────────── no (transitive P→M→L) ──────────────────┐
          ▼                      ▼                          ▼                               ▼
 [B1] DIRECT SYNTH        [B2] STAGED FIXTURE        [B3] TRANSITIVE SYNTH           [B4] REUSE-APP
 synth.py::run_synth      run.py::stage_affected     synth_transitive.py             run.py::_stage_frozen_closure
 retry ≤ budget B_s       (app: default)             (--synthesize)                  (--reuse-app <dataset>)
 prompt = system rules    files ← app.source         prompt = CVE metadata           code + lock + shared/poc.txt
  + prompt_template       PoC ← cve.exploit.           + synth.sink_recipe            from the old dataset
  + CONTRACT: port,         canonical_payload          + v_dyn.library_reach_*
    method/path/ctype,    + fixture poc.py           LLM → app.py + wrapper M
    side_effect_path        (the client; every other       + poc_body | poc_builder
 category==deserial.?       seed gets a GENERATED one,
                            §3 step 7)
  no → {"app_py","poc_body"}
  yes→ {"app_py","poc_builder"}; builder runs on the HOST and prints
       base64(pickle.dumps(gadget)), gadget = os.system("touch <side_effect_path>")
          └──────────────────────┴────────────┬─────────────┴───────────────────────────────┘
                                              ▼
                               sandbox.workdir/poc.body (+ app.py) → [V]
```

The marker path is repeated in four places: `v_dyn.side_effect_path`, the synth contract
(`build/synth.py` `_build_messages`), the free text of `synth.prompt_template`, and
`cve.exploit.canonical_payload`.

## 2. [V] verify() and the Docker hop

```
 HOST  verify/gate.py::verify() → _verify_docker()          CONTAINER  docker run --rm --network none
   stages in workdir: app.py, poc.txt, seed.json,             --memory 2g --pids-limit 512
   harness.json (expect_affected, justification, port,        --tmpfs /tmp:exec,size=128m -v wd:/app
   request shape), run_harness.py (progstore.RUN_HARNESS)   ┌───────────────────────────────────┐
   [+ wrapper M, requirements.lock for transitive]  ──────► │ run_harness.py: poc.txt→poc.body  │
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
 (3) read poc.body; transport = _delivery_declaration(seed); nonce = secrets.token_hex(8)
 (4) witness == ssrf_canary → canary HTTP on 127.0.0.1:<port parsed from the PoC URL>; any hit writes the marker
 (5) env: VEXDS_APP_PATH, VEXDS_TRACE_PATH, VEXDS_LOCATION_FILE_SUB/FUNC, VEXDS_LIBREACH_FILE_SUB/FUNC
     CLI: VEXDS_APP_ARGV ({payload}/{payload_path}), env_var, poc.input, stdin pipe
 (6) http: wait port free → launch runner in its own process group
       runner: coverage.start → runpy(app.py,"__main__"); on exit or SIGTERM _emit() writes
       _vexds_trace.json {location_reached, app_started, library_file_reached,
       library_function_reached (site-packages/<pkg>/ only)}
     http: wait_for_port(expected_port, 8 s) → port_up
 (5b) stdin → write, close (LAUNCH WIRING: the pipe is V_dyn's own, like argv/env/file)
 (7) deliver, ONE path: run the poc.py CLIENT (cap min(timeout_seconds, 20) s)
       script = the app's own poc.py (app: seeds) else _GENERATED_POC_CLIENT
       env: VEXDS_POC_SPEC (transport/method/path/content_type/port), VEXDS_POC_BODY,
            VEXDS_POC_PORT_UP, VEXDS_NONCE
       generated client: http → one urllib request, 3 s, response read (64 KiB cap);
            non-http or port down → no-op; --benign → same request, empty body
       capture → workdir/poc.stdout, poc.stderr, poc.nonce
 (8) wait timeout_seconds (10) → SIGTERM group → 15 s grace → SIGKILL
 (9) drain stderr tail; wait port free; stop canary
(10) read trace; side_effect = exists(side_effect_path); delete it
(11) verdict (§4)
```

## 4. Verdict

```
 runnable = http: port_up or exit==0      CLI: app_started (exit code ignored on purpose)
 affected:      ok = side_effect ∧ (library_function_reached if require_library_reach)   (runnable not checked)
 not_affected:  ok = runnable ∧ ¬side_effect      (a program that did not run is rejected)
 location_reached, library_file_reached: recorded, never decide
```

## 5. Config that shapes this flow

| # | Where | Controls |
|---|---|---|
| C1 | seed YAML | `verification.v_dyn.*` (location, side_effect_path, witness, canary_port, timeout_seconds, library_reach_*, require_library_reach); `synth.poc.*` (transport, method, path, content_type, argv_template, env_var); `synth.expected_port`, `prompt_template`, `sink_recipe`; `cve.exploit.canonical_payload`; `category` (body vs builder); `app.*` |
| C2 | fixture dir `tests/fixtures/apps/transitive/<id>/` | app.py, wrapper M, poc.py, requirements.lock |
| C3 | repo-root `.env` | synth LLM backend and model |
| C4 | `VEXDS_SEEDS_DIR` / `--seeds-dir` | which seeds `vexds build` reads |
| C5 | `resources/cwe_categories.yaml` | CWE → category for the coverage matrix only; V_dyn and synth read `seed.category` |
| C6 | `resources/xi_cwe.yaml`, `resources/rules/` | V_spec / V_stat, not V_dyn (same per-CWE data-file pattern) |
| C7 | `src/vexds/__init__.py::IMAGE_VERSION` | image tags; stale image = stale in-container V_dyn |
| C8 | code constants | 8 s port wait, 3 s HTTP, 20 s poc.py cap (`_POC_CLIENT_CAP_S`), 64 KiB response read cap, 15 s grace, +60 s budget, container limits, the runner, the generated PoC client (`_GENERATED_POC_CLIENT`), the synth contract |
| C9 | per-run files | harness.json, seed.json, poc.txt, run_harness.py (the replay contract) |
| C10 | `configs/generators.yml`, `configs/nat/` | evaluation only, not V_dyn |

## Observations (2026-09-29)

- **A fixture `poc.py` is a CLIENT, not a driver — V_dyn owns the launch.** (Resolved
  2026-09-29; see "The poc.py client contract" below.) Both transitive fixtures used to
  start their **own** `app.py` via `subprocess.Popen` while V_dyn's runner already served
  the same port, so two instances existed and the fixture's copy lost the bind. Fixed in
  both fixtures; the launch and the matching teardown are gone and the health-wait loop
  stays.
- Those fixtures write a known content (`printf VEXDS_HIT > /tmp/vexds_hit_f7_*`) and
  `poc.py` asserts it; V_dyn only checks existence.
- Every observable is a file. The SSRF canary converts a network hit into a file. There is
  no process-event, response, or baseline-diff observation.
- **`library_file_reached` is always False on the Docker path.** The runner computes it
  and writes it to `_vexds_trace.json` (`dyn.py:193,202`) and `dyn.py:517` reads it back
  in-process, but the container→host hop drops it: `store/progstore.py:100` serialises only
  `library_function_reached`, and `verify/gate.py:144` reconstructs `VDynResult` without the
  file field. Since Docker is the only backend, the recorded value is meaningless. It is
  measurement-only and never gates, so no verdict is affected — but do not read it as
  evidence. Confirmed empirically: a run with `library_function_reached=True` still reported
  `library_file_reached=False`, which the runner's own logic makes impossible
  (`dyn.py:193` sets the file flag *before* the function flag).

## The poc.py client contract

Since 2026-09-30 **every** seed is delivered by a `poc.py` client, not just `app:` seeds
(see "One delivery path" below). V_dyn fires it **after** it has already launched `app.py`
under `_COVERAGE_RUNNER`. So `poc.py` must:

- **Not start `app.py`.** The coverage-traced process is what produces
  `library_function_reached`, which is half the affected verdict when
  `require_library_reach` is set (`dyn.py:553-558`). A second instance races the port bind;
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
- The pyyaml transitive seed sets no `library_reach_file` / `library_reach_function`, so its
  `library_function_reached` is **not measured** and reports False. False there means "not
  measured", not "not reached".

## See also
- [[vdyn-probes]] - proposal to replace the single marker with a per-CWE probe catalogue
- [[2026-09-29-mobilecybench-probes]] - the paper behind the proposal
- [[verifier-gate]] - the full V conjunction (page not written yet)
