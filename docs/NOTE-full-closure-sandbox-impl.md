# NOTE — full-closure sandbox: implementation & acceptance evidence

Implements [HANDOFF-full-closure-sandbox.md](HANDOFF-full-closure-sandbox.md). The
sandbox can now stand up a **pinned dependency closure** for a real transitive
app (`P → M → L`) plus its **native system tools**, while the single-purl path
for the 7 faithful 1=2 seeds stays byte-identical.

Every claim below is a shown command + its real output from this machine
(host py3.14 pipeline; py3.11 closures via `uv`; Docker backend for the images).

## What changed (all additive, gated on `Seed.app`)

| File | Change |
|---|---|
| [models.py](../pipeline/vexds/models.py) | `AppSpec(source, entrypoint, lockfile, library_pin, system_deps)`; optional `Seed.app`. Absent ⇒ unchanged single-purl seed. |
| [sandbox.py](../pipeline/vexds/sandbox.py) | closure helpers (`app_closure_key`, `parse_library_pin`, `build_resolved_json`, `assert_system_deps`); `ensure_app_venv` (host); `_stage_app_source`; `open_sandbox(..., app_spec=)` routing. |
| [dockersandbox.py](../pipeline/vexds/dockersandbox.py) | `app_image_tag` + `ensure_app_image`: apt `system_deps` layer → lockfile install → `library_pin` override → app COPY → emit+assert `resolved.json` → assert native binaries. |
| [verify.py](../pipeline/vexds/verify.py) | **only** the SIGTERM→SIGKILL grace (`_SIGTERM_TRACE_GRACE_S=15`): a transitive app's coverage spans a whole closure, so `_emit()` needs more than the old 2 s to write the reach-trace. Fast single-purl emitters `os._exit(0)` in <1 s and never consume it, so verdicts are unchanged. |

Caching key for a closure is `(app source name, lockfile sha256[:8], library_pin,
pyver)` — distinct from any single-purl key, so the vulnerable-pin and patched-pin
builds are separate cache entries and editing the lockfile busts the cache.

## Lockfiles (deliverable 3)

Committed next to each driver: `apps/{llamaindex,pyverilog,veriloggen}/requirements.lock`,
generated with a real resolver (`uv pip compile --python-version 3.11`), fully
pinned. Note llama-index-core==0.14.23 naturally resolves `banks==2.4.5` (patched);
`library_pin` forces it back to the vulnerable `2.4.1` within M's `<3,>=2.3.0`
range — and flipping it to `2.4.5` is the version-bump `fixed` mutant.

## AC1 — the 3 apps install and run; `resolved.json` shows L at the vulnerable pin

```
$ docker run --rm vexds-cve:app_llamaindex_75ccf7d8_banks_2_4_1_py3_11 \
    python -c "import json;d=json.load(open('/app/resolved.json'));..."
banks: 2.4.1   jinja2: 3.1.6   llama-index-core: 0.14.23   pin_satisfied: True

# app.py imports M (llama_index), binds :8234, and is exploitable:
PORT_BOUND: True
HTTP_RESP_BYTES: 0
CANARY_WRITTEN: True          # SSTI through llama_index → banks 2.4.1 → jinja2

$ docker run --rm vexds-cve:app_veriloggen_9d715051_ply_3_11_py3_11 \
    python -c "...resolved.json..."
ply: 3.11   pyverilog: 1.3.0   pin_satisfied: True
```

## AC2 — App 3 (veriloggen) parses to completion; iverilog provisioned via `system_deps`

```
$ docker run --rm vexds-cve:app_veriloggen_9d715051_ply_3_11_py3_11 \
    sh -c 'command -v iverilog && iverilog -V | head -1'
/usr/bin/iverilog
Icarus Verilog version 12.0 (stable) ()

# 2-hop app.py → veriloggen → pyverilog → ply.yacc, parsing a real module:
PORT_BOUND: True
Generating LALR tables            # ← ply.yacc.yacc() executing (L reached)
PARSE_RESULT: <class 'collections.OrderedDict'>
PARSE_OK: True
```

Missing native tools fail **loudly** with the tool name — in-image the build's
`RUN command -v iverilog` aborts the build; on the host backend the preflight
raises before any install:

```
$ ensure_app_venv(veriloggen_app_with_system_deps=['iverilog'])   # iverilog not on host
RuntimeError: [host] required system_deps not found on PATH: iverilog. Provision them ...
```

## AC3 — V_dyn on the banks app reproduces the FINDINGS result *inside the built sandbox*

`verify.v_dyn` run against a sandbox built by `ensure_app_venv` (not a
hand-assembled venv), banks pinned to the vulnerable 2.4.1:

```
--- pin=banks==2.4.1 ---
  venv: app_llamaindex_75ccf7d8_banks_2_4_1+py3.11
  resolved banks: 2.4.1 pin_satisfied: True
  side_effect_observed     : True
  library_function_reached : True     # banks.Prompt.text executed via llama_index
  runnable                 : True
```

## AC4 — version-bump build (banks==2.4.5) is a distinct cached image; V_dyn shows the fix

```
$ docker images | grep app_llamaindex
vexds-cve:app_llamaindex_75ccf7d8_banks_2_4_1_py3_11     # vulnerable  (distinct)
vexds-cve:app_llamaindex_75ccf7d8_banks_2_4_5_py3_11     # patched     (distinct)

--- pin=banks==2.4.5 ---
  resolved banks: 2.4.5 pin_satisfied: True
  side_effect_observed     : False    # patched banks sandboxes jinja2 → no RCE
  library_function_reached : True     # banks.text still on the path
  runnable                 : True
```

The `fixed` mutant is proven end-to-end: same app, same PoC, one flipped pin,
opposite exploitability — a second cache entry, no other machinery changed.

## AC5 — golden parity for the 7 faithful 1=2 seeds

The 7 seeds carry no `app:` block, so they hit the unchanged path:

```
$ pytest -q -m "not slow"
38 passed, 7 deselected in 0.92s

# each seed validates with app=None and yields its EXISTING single-purl tag:
terminal_controller  app=None  tag=vexds-cve:terminal_controller_0_1_7_py3_11
monai                app=None  tag=vexds-cve:monai_1_4_0_py3_11
ply                  app=None  tag=vexds-cve:ply_3_11_py3_11
snorkel              app=None  tag=vexds-cve:snorkel_0_10_0_py3_11
banks                app=None  tag=vexds-cve:banks_2_4_1_py3_11
ai_prompter          app=None  tag=vexds-cve:ai_prompter_0_3_2_py3_11
giskard              app=None  tag=vexds-cve:giskard_agents_0_3_3_py3_11
```

The single-purl install lines (`pinned`, `reqs`, `ensure_venv`,
`ensure_cve_image`, `cve_image_tag`, `_venv_dir_for`) are untouched — the new
behaviour is reached only when `app_spec is not None`.

## Boundary (not built here, by design)

`open_sandbox`/`ensure_*` accept and build a closure; wiring the **pipeline
front-end** to skip Synth and stage a real app when `Seed.app` is set belongs to
the app-ingestion handoff ([HANDOFF-transitive-real-apps.md](HANDOFF-transitive-real-apps.md)).
Acceptance here is driven by calling `verify.v_dyn` directly against the built
sandbox, exactly as AC3 specifies. The transitive V_stat/V_spec
([HANDOFF-vstat-vspec-transitive.md](HANDOFF-vstat-vspec-transitive.md)) now has
a runnable closure to analyze.
