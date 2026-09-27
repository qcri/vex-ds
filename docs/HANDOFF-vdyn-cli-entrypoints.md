# Handoff — teach V_dyn to drive CLI (non-HTTP) apps, not just HTTP servers

## Why this task exists
V_dyn today has exactly **one** way to deliver the attacker payload: it fires a
single HTTP request at a server the app must have bound on `expected_port`. See
[verify.py:936-949](../pipeline/vexds/verify.py#L936):

```python
req = urllib.request.Request(
    url=f"http://127.0.0.1:{expected_port}{seed.synth.poc.path}",
    data=load_poc_body(workdir).encode("utf-8"),
    method=seed.synth.poc.method,
    headers={"Content-Type": seed.synth.poc.content_type},
)
```

There is a *comment* acknowledging CLI apps at [verify.py:950-951](../pipeline/vexds/verify.py#L950)
— "the app may be a CLI rather than a server -- fall through, let the process exit
on its own, and judge liveness by its exit code" — but that path **delivers no
payload**. It just lets the process run to exit and reads the return code. So for
any app whose attack surface is not "one HTTP endpoint on a fixed port," the
attacker input never enters the program, `side_effect` can never fire, and an
affected sample is silently unexploitable.

This blocks the transitive/real-app work (see
[FINDINGS-transitive-real-apps.md](FINDINGS-transitive-real-apps.md)): real
programs reach a vulnerable transitive dep through a CLI flag, stdin, a file they
read, an env var, or a library call made by other code — not necessarily an HTTP
POST. We need V_dyn to be able to *drive* those shapes.

## Scope
Add **CLI-style payload delivery** to V_dyn. Concretely, the app is launched as a
subprocess and the payload reaches it through one of: **stdin**, **argv**, an
**env var**, or a **file the app reads** (path handed in via argv/env). The
existing HTTP transport stays the default and byte-for-byte unchanged.

Out of scope (name them, don't build them): message-queue / socket / gRPC
transports; multi-request stateful exploits. Design the channel field so they can
be added later without another schema break.

### Sequencing — validate the transport on a DIRECT-dep CLI first (do not block on the sandbox)
The payload-delivery mechanism (stdin/argv/file) is **orthogonal to transitivity**.
Validate it first with a **direct-dep CLI** — a single-file `app.py` that reads its
input (e.g. `sys.stdin.read()`) and calls `c.loc` **itself** (e.g. a script that
renders `banks.Prompt(stdin).text()` directly). That runs under **today's
single-purl sandbox** with zero dependency on the full-closure work, so Handoff A
can land independently. Only the *transitive* CLI example (`cli_banks_stdin`, which
imports `llama_index`) needs the full-closure sandbox
([HANDOFF-full-closure-sandbox.md](HANDOFF-full-closure-sandbox.md)); schedule that
as the second example, after the sandbox handoff. Concretely:
- **Phase 1 (no blockers):** stdin + argv/file transport proven on a *direct-dep*
  CLI over `banks` (single purl). This is the real acceptance test for the transport
  branch.
- **Phase 2 (after the sandbox handoff):** re-run the same transport on the
  *transitive* `cli_banks_stdin` (`app → llama_index → banks`) to show the channel is
  chain-agnostic.

## How V_dyn works today (what you're extending)
Read before touching anything:
- [verify.py:878 `v_dyn`](../pipeline/vexds/verify.py#L878) — the driver.
- [verify.py:668 `_COVERAGE_RUNNER`](../pipeline/vexds/verify.py#L668) — the wrapper
  actually launched in the sandbox. It does `runpy.run_path(APP, run_name="__main__")`
  ([verify.py:794](../pipeline/vexds/verify.py#L794)) under `coverage.py`, then emits
  a trace of which (file, function) pairs ran. **It reads only `os.environ` today**
  — it never sets `sys.argv` or reads stdin on the app's behalf.
- [sandbox.py `popen_python`](../pipeline/vexds/sandbox.py) — launches
  `sandbox.python _vexds_runner.py`. It accepts `args`/`env`/`cwd`, sets
  `stdout=PIPE, stderr=PIPE`, and **does not touch stdin** (so stdin is inherited,
  not writable).
- Verdict logic: `side_effect` at [verify.py:997](../pipeline/vexds/verify.py#L997);
  `runnable = port_up or server_exit == 0` at
  [verify.py:1014](../pipeline/vexds/verify.py#L1014); affected gate at
  [verify.py:1016-1043](../pipeline/vexds/verify.py#L1016); not_affected gate
  (requires runnable) at [verify.py:1044-1057](../pipeline/vexds/verify.py#L1044).
- Seed schema: [models.py `SynthSpec`](../pipeline/vexds/models.py#L88)
  (`expected_entrypoint = "python app.py"`, `expected_port`, `poc`),
  [`PocSpec`](../pipeline/vexds/models.py#L82) (HTTP-only: `method/path/content_type`),
  [`VDynSpec`](../pipeline/vexds/models.py#L95).

## What to add (design)

### 1. A transport selector on the seed
Add a channel discriminator so a seed declares how the payload is delivered.
Suggested (additive, default preserves current behaviour):

```yaml
synth:
  poc:
    transport: http            # NEW: http (default) | stdin | argv | file | env
    # http fields (unchanged, used iff transport == http):
    method: POST
    path: /render
    content_type: text/plain
    # cli fields (used iff transport in {argv, file, env}):
    argv_template: ["--input", "{payload_path}"]   # {payload}/{payload_path} placeholders
    env_var: VEXDS_INPUT                            # for transport == env
```

`transport: http` must resolve to the **exact** code path that runs today (so
every existing seed is unchanged — assert this with a golden test).

### 2. Payload wiring in V_dyn
Branch on `transport` after the runner is prepared:

- **stdin** — the payload (`poc.body`) is written to the process's stdin. Requires
  `popen_python` (or a new `popen_python_cli`) to open `stdin=PIPE`; V_dyn writes
  the body and closes stdin, then `proc.wait(timeout)`.
- **argv** — render `argv_template`, substituting `{payload}` (the literal body)
  and/or `{payload_path}` (a temp file V_dyn writes with the body). Pass through to
  the runner, which must set `sys.argv` before `runpy.run_path` (see §3).
- **file** — write the body to a temp path; hand the path via argv or env; the app
  reads it. (This mirrors what our ply seed's app already does with a temp file.)
- **env** — set `env_var` to the body (or path) in the child env.

### 3. Runner must reconstruct `sys.argv`
`_COVERAGE_RUNNER` currently ignores argv. For `argv`/`file` transports the app
expects `sys.argv[1:]`. Add an env hop, e.g. `VEXDS_APP_ARGV` (JSON list), and in
the runner do `sys.argv = [APP, *json.loads(os.environ.get("VEXDS_APP_ARGV","[]"))]`
**before** `runpy.run_path`. Keep the SIGTERM-emit trick (a CLI that never exits is
possible too).

### 4. Liveness / `runnable` for the CLI case
`runnable = port_up or server_exit == 0` is HTTP-centric — a CLI never binds a
port, and a payload that crashes the interpreter can still be a successful exploit.
Redefine `runnable` per transport:
- HTTP: unchanged (`port_up or exit == 0`).
- CLI: "the program actually started and imported its top-level modules." A clean
  import that then exits non-zero *after* firing the exploit must still count as
  runnable — otherwise an affected CLI is rejected for the wrong reason (the same
  trap the single-purl sandbox hits). A reliable signal: have the runner write a
  `started=true` breadcrumb into the trace JSON immediately after imports resolve /
  right before `runpy`, and treat *trace-emitted* as runnable. Do **not** conflate
  "exit code != 0" with "did not run" for CLI.

### 5. Do not weaken the not_affected direction
The not_affected gate ([verify.py:1044](../pipeline/vexds/verify.py#L1044)) must
still require runnable and `not side_effect`. A CLI mutant that crashes on startup
must NOT pass as not_affected. Verify with a deliberately-broken CLI mutant.

## Acceptance criteria
1. `transport: http` seeds produce **byte-identical** V_dyn verdicts to today
   (golden test over the 7 faithful seeds).
2. **Phase 1 (direct-dep, no sandbox blocker):** a **stdin** CLI seed whose
   single-file `app.py` calls `c.loc` itself; the canonical payload delivered via
   stdin fires `side_effect=True` and (with `require_library_reach`)
   `library_function_reached=True`. Runs under the current single-purl sandbox.
3. **Phase 1:** an **argv/file** CLI seed, same but payload delivered as a file path
   in argv.
4. **Phase 2 (after the full-closure sandbox):** the same stdin transport re-run on
   the *transitive* `cli_banks_stdin` app (`app → llama_index → banks`) shows the
   channel is chain-agnostic — `library_function_reached` (whole-process coverage,
   [verify.py:759-770](../pipeline/vexds/verify.py#L759)) registers for a transitive
   `L`.
5. A crashing CLI mutant is judged non-runnable → not admitted as not_affected.

## Deliverables
1. Schema change in `models.py` (`PocSpec.transport` + CLI fields), defaulted so
   existing seeds validate unchanged.
2. V_dyn transport branch + runner argv/stdin support + `popen` stdin plumbing.
3. At least two new CLI example seeds (stdin and file/argv) with drivers + PoCs,
   run in the Docker sandbox (`VEXDS_SANDBOX=docker`).
4. A short `docs/` note: the transport matrix (which channel, how the payload is
   wired, how `runnable` is judged) and the golden-parity evidence for HTTP seeds.

## Rules
- HTTP transport is the default and must not change; prove it with a golden diff.
- Reuse the existing coverage/side-effect oracle — you are adding an **input
  channel**, not a new verdict. `side_effect` (file exists) and the two witness
  modes (`filesystem`, `ssrf_canary`) stay the observation surface.
- Every new capability needs a shown sandbox run (payload in → side-effect/coverage
  out), not an assertion.
