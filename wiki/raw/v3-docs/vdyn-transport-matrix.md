# V_dyn transport matrix — delivering the PoC to CLI apps, not just HTTP servers

Implements [HANDOFF-vdyn-cli-entrypoints.md](HANDOFF-vdyn-cli-entrypoints.md).
V_dyn can now drive apps whose attack surface is a **command-line entrypoint**
(stdin / argv / a file the app reads / an env var), in addition to the original
single-HTTP-endpoint server. The exploit oracle is unchanged — the seed-declared
canonical **side-effect** (filesystem marker or SSRF canary) is still the only
verdict criterion. We only added **input channels**.

## The channel selector

A seed declares delivery via `synth.poc.transport`
([models.py `PocSpec`](../pipeline/vexds/models.py)):

```yaml
synth:
  poc:
    transport: http            # http (default) | stdin | argv | file | env
    # http fields (used iff transport == http, unchanged):
    method: POST
    path: /parse
    content_type: application/x-yaml
    # cli fields (used iff transport in {argv, file, env}):
    argv_template: ["--config", "{payload_path}"]   # {payload} / {payload_path}
    env_var: VEXDS_INPUT
```

`transport` defaults to `http`, so **every pre-existing seed is byte-identical**:
it has no `transport` key, validates to `"http"`, and takes the exact prior code
path. Future channels (socket / queue / gRPC, multi-request stateful exploits)
are added as new enum values without another schema break.

## Matrix

| transport | how the payload (`poc.body`) reaches the app | `runnable` signal |
|-----------|----------------------------------------------|-------------------|
| `http` (default) | one HTTP request to `method` `path` on `expected_port` — **unchanged** | server bound its port, **or** exited 0 |
| `stdin` | written to the child's stdin, then EOF | app started (see below) |
| `argv`  | `argv_template` rendered into `sys.argv`; `{payload}`=literal body, `{payload_path}`=temp file V_dyn writes | app started |
| `file`  | body written to a temp file; its **path** substituted for `{payload_path}` in `argv_template` and/or set as `env_var` | app started |
| `env`   | `env_var` set to the literal body in the child env | app started |

### How the payload is wired (host path, `v_dyn` in [verify.py](../pipeline/vexds/verify.py))

- **stdin**: `popen_python(..., stdin=subprocess.PIPE)` (new optional arg;
  default `None` = inherit, so HTTP is untouched). V_dyn writes `poc.body` and
  closes the pipe.
- **argv / file**: V_dyn renders `argv_template` (placeholder substitution) and
  passes it to the runner as `VEXDS_APP_ARGV` (a JSON list). The coverage runner
  sets `sys.argv = [app.py, *argv]` **before** `runpy.run_path`. The env var is
  only set for CLI transports, so for HTTP `sys.argv` is left exactly as before.
- **file**: the body is written to `poc.input` in the workdir; its path replaces
  `{payload_path}`. Mirrors what a real config-reading CLI does.
- **env**: `env_var` carries the literal body; for `file` it carries the path.

The HTTP-only machinery (port-free pre-wait, `wait_for_port`, the urllib request,
the post-run `wait_for_port_free`) is **skipped entirely** for CLI transports — a
CLI binds no port, so probing `expected_port` would only add an 8 s stall and a
misleading signal. `expected_port` is still required by the schema; CLI seeds set
an unused placeholder.

## `runnable` for CLI (do not conflate "exit != 0" with "did not run")

The original `runnable = port_up or exit == 0` is HTTP-centric. A CLI never binds
a port, and an exploit that crashes the interpreter *after firing* still exits
non-zero — so exit code is not a sound liveness signal. For CLI transports:

> **`runnable` = the app got past import into its own logic.** The coverage
> runner records `app_started = (module body completed OR the location function
> executed)`. A program that dies during import / top-level (syntax error, failed
> import, top-level `raise`) satisfies neither → non-runnable. A program whose
> `main` ran — even one the exploit later crashes mid-call — has executed the
> location function → runnable, independent of exit code.

This keeps the **not_affected** direction honest (handoff §5): a mutant that
crashes on startup is judged non-runnable and is **not** admitted as
not_affected. Verified by `test_crashing_cli_mutant_is_non_runnable_and_rejected`.

`library_function_reached` (whole-process coverage) is transport-agnostic and
unchanged — a CLI that reaches a transitive library's own vulnerable function
registers exactly as an HTTP app does. Both CLI example seeds set
`require_library_reach: true` and satisfy it.

## Example seeds (drivers in [tests/test_cli_transport.py](../tests/test_cli_transport.py))

- [seeds/pyyaml_cli_stdin_cve_2020_14343.yaml](../seeds/pyyaml_cli_stdin_cve_2020_14343.yaml)
  — `transport: stdin`. App does `yaml.load(sys.stdin.read(), Loader=yaml.Loader)`.
- [seeds/pyyaml_cli_file_cve_2020_14343.yaml](../seeds/pyyaml_cli_file_cve_2020_14343.yaml)
  — `transport: file`, `argv_template: ["--config", "{payload_path}"]`. App
  argparses `--config PATH` and `yaml.load`s the file.

Both reuse the cached PyYAML 5.3.1 CVE-2020-14343 environment (no network, no
LLM), so `make test-slow` exercises them on the host backend on any machine.

## Evidence

### Host backend (`make test-slow`, `tests/test_cli_transport.py`, all pass)

```
test_stdin_transport_fires_side_effect_and_reaches_library      PASSED
test_file_argv_transport_fires_side_effect_and_reaches_library  PASSED
test_stdin_not_affected_mutant_is_admitted                      PASSED
test_crashing_cli_mutant_is_non_runnable_and_rejected           PASSED
test_http_transport_golden_parity                               PASSED
```

### Docker backend (`VEXDS_SANDBOX=docker`, per-CVE container oracle)

Payload in → side-effect + library-reach out, for both new channels; the HTTP
seed's verdict is unchanged:

```
[stdin        ] transport=stdin admitted=True side_effect=True lib_reached=True runnable=True
[file/argv    ] transport=file  admitted=True side_effect=True lib_reached=True runnable=True
[http (golden)] transport=http  admitted=True side_effect=True lib_reached=False runnable=True
```

> **Operational note.** The Docker backend bakes the `vexds` package into
> `vexds-harness:base-py<pyver>` at build time (`pip install -e .`), so any
> pipeline change (like this one) requires refreshing the base image and any
> already-built per-CVE image layered on it, e.g.:
> ```
> docker rmi vexds-harness:base-py3.14 vexds-cve:pyyaml_5_3_1_py3_14
> docker build --build-arg PYVER=3.14 -f docker/harness.Dockerfile -t vexds-harness:base-py3.14 .
> ```
> The per-CVE image rebuilds automatically on next use.

## Golden HTTP parity argument

Beyond the passing `test_http_transport_golden_parity`, parity is structural:
for `transport == "http"` (`is_http == True`, the default) the V_dyn body runs
the **same statements in the same order** as before — the CLI logic is gated
behind `if not is_http:` / `elif transport == "stdin":`, the port waits stay
under `if is_http:`, `popen_python`'s new `stdin` arg defaults to `None`
(inherit), and the runner sets `sys.argv` only when `VEXDS_APP_ARGV` is present
(never for HTTP). No HTTP seed sets `transport`, so none of the new branches are
reachable for them.
