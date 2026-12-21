---
topic: V_dyn chain trace and the paper's observations (replaces the 20 probes)
status: in-progress
owner: claude (vex-ds-v4-hs)
created: 2026-12-21
branch: vex-ds-v4-hs/vdyn-chain (stacked on vex-ds-v4-hs/fixed-run-audit, PR #188)
---

## Goal

Implement `wiki/decisions/2026-12-21-vdyn-chain-observations.md` (the spec: read it first, it wins over this
file). One PR on `vex-ds-v4-hs/vdyn-chain`, stacked on #188. Replaces `handoff/2026-12-20-probe-cleanup.md`.

## Current state

- 2026-12-21: design decided with Jawed on the whiteboard https://claude.ai/artifact/YZYHtjTjTizxfCYmWi7XWb
  (old board https://claude.ai/artifact/5TGNF2Yiyypsrb5SEbQaht links to it). Decision page written. No code yet.
- Tracer tools compared on five draft chain seeds: https://claude.ai/artifact/6G6z4auX3YodrH54mZBDmW, local copy
  `/home/user/Documents/Vex-DS/callgraph-tools-2026-12-21/` (has a 60-line stdlib tracer, `std_tracer.py`).
- Jawed is preparing correct chain seeds to test with.

## Work packages (each on its own branch off vex-ds-v4-hs/vdyn-chain, merged back by the reviewer)

| WP | Branch | Files (new unless said) | Depends on |
|---|---|---|---|
| 1 tracer | `vex-ds-v4-hs/vdyn-chain-tracer` | `src/vexds/verify/chain/tracer.py` (runs inside P, stdlib only, parses on Python 3.8), its unit tests | interface below |
| 2 observations | `vex-ds-v4-hs/vdyn-chain-observe` | `src/vexds/verify/chain/{__init__,seedchain,record,observe,rows}.py`, unit tests | interface below |
| 3 integration | `vex-ds-v4-hs/vdyn-chain` | `verify/dyn.py`, `verify/audit.py`, `verify/gate.py`, `store/rejection.py`, `build/*`, reports, removal of `verify/probes/` and `resources/probes.yaml`, coverage exclusions, tests | 1 and 2 merged |
| 4 review | (reviewer session) | checks every row of the decision page against the code; `make test` and `make test-slow` on fresh images | 3 |
| 5 paper figures | (reviewer session) | small figures for Mohannad: what changes in Def. run, Table 2, where | 4 |

## Interface between WP1 and WP2/WP3

**Tracer config**, JSON at the path in env `VEXDS_CHAIN_CONFIG`, written by the driver into the workdir:

```json
{"out": "/app/_vexds_chain.jsonl",
 "lib_top": "yaml",
 "entry": {"fq_call": "yaml.load", "class_ctor": false},
 "root_cause": [{"file": "yaml/constructor.py", "function": "FullConstructor.construct_python_object_new"}],
 "sink": "entry",                         
 "site_files": ["/app/app.py"],
 "caps": {"calls_per_function": 50, "repr_chars": 300}}
```

`sink` is `"entry"` (entering a root-cause function is the sink) or a list of callee texts from
`harmful_calls` (`["jinja2.Template", "urlopen"]`): the sink lines are the call lines inside the root-cause
functions whose callee text matches, found with `ast` in the installed file. Sites: the lines
`raise NotImplementedError("feature disabled")` in `site_files` (app files, M's files, and the stubbed
root-cause files for VCNP).

**Tracer output** `_vexds_chain.jsonl`, one object per line, every one with `seq` (int, from 0) and `t`
(`time.time_ns()`):

| `ev` | fields |
|---|---|
| `start` | `py` ("3.11.9"), `lib_found` (bool: `importlib.util.find_spec(lib_top)` is not None, nothing imported) |
| `call` | `role` (`entry` / `root_cause`), `fn` (qualname as configured), `id` (int), `args` ({name: repr}) |
| `return` | `id`, `role`, `fn`, `result` (repr) |
| `raise` | `id`, `role`, `fn`, `exc` (type name), `msg` (capped) : the call left by an exception |
| `line` | `role` (`sink` / `site`), `file`, `line`, `fn` : first execution of that line only |
| `error` | `exc`, `msg`, `file`, `line` (the raising frame of an error that escapes P), `via` (`excepthook` / `thread` / `handler`) |
| `audit` | `event`, `args` (repr), `via_lib` (bool: Lib's code on the stack) |
| `resolve` | `role`, `fn`, `found` (bool), `reason` : a configured function or sink line could not be located |

Unreadable or missing file = the chain was not measured (the row's predicates that need ① cannot be evaluated:
reject, naming the predicate).

**As implemented by WP1** (`src/vexds/verify/chain/tracer.py`, 2026-12-21). The table above holds; these are
the additions and precisions, each with its reason. The module docstring is the reference.

- Config, optional `read_canary` (list of paths): the file-read witness's files. Its opens for reading are
  `audit` events with `canary: true` and their own cap. Reason: the canary is an effect event the tracer must
  see (spec, "Effect events"), and the config above had no field for it.
- Config `site_files`: an absolute path as is; a relative one is looked up under site-packages (the VCNP
  stubbed root-cause files, as `root_cause.file`), else relative to the cwd.
- Every event also has `pid`; `seq` counts from 0 per process. A forked child keeps tracing into the same file:
  its first event is `fork` (`ppid`), then its own seq. Reason: prefork servers handle requests in children.
  The tracer appends and never truncates: the driver removes an old file before the run.
- `start` also has `backend` (`settrace` up to 3.11, `monitoring` from 3.12) and `lib_dirs`; `error` instead of
  the chain when install failed.
- `resolve` is written for every configured item, found or not (`found: true` with `file`, `line`), roles
  `entry`, `root_cause`, `sink`, `site_file` (one per configured file: `found`, `sites` count) and `site` (one
  per site found: `file`, `line`, `fn` = enclosing def or `<module>`). Sites_t is the set of `(file, line)` of
  the `site` resolves; a `site_file` with `found: false` means Sites_t was not measured. Sink: one `resolve` per
  sink line found (`callee`, `file`, `line`); a root cause holding no sink line gets one `found: false` (mlflow's
  storing function has none: H_c is located when any sink resolve is found). A root cause whose whole body is
  the feature-off raise (a VCNP stub) gets sink `found: false, stub: true`: it is a site, not a sink, also with
  `sink: "entry"`.
- Entry `resolve` also has `how` (`static` / `runtime`), `kind` (`function` / `method` / `constructor`),
  `target` (the def found, e.g. `jinja2.environment.Template.__new__`; a class gives one resolve per
  constructor def, `__new__` and/or `__init__`), `owner` when the def is inherited (it then counts only when
  `self`/`cls` is an instance of the named class), `note` when `class_ctor` disagrees with what fq_call names
  (the tracer follows what fq_call names). When fq_call cannot be resolved from the source (a PEP 562
  `__getattr__`, a lazy module), the first entry resolve is `found: false, pending: true`; a later one is
  `found: true, how: runtime` (when a code object of that name is first called and is the object at fq_call in
  sys.modules) or, at exit, `found: false` "not seen at run time". **Per (role, fn) the last resolve decides.**
  A killed server can end on `pending: true`: WP2 decides what that means for api_c ∉ Exec.
- `call` / `return` / `raise`: `id` is per activation; a function that is both api_c and in F_c writes one event
  per role with the same `id`. `args` leaves out `self` and `cls` (their default repr carries an address, so
  Args would differ between runs). A generator or coroutine is one call, from first start to end (resumes and
  yields are no events). Calls past `calls_per_function` write one `cap` event (`role`, `fn`, `limit`), and
  `end` counts them.
- `line`: a sink line has `callee` (the matched `harmful_calls` text, or `"entry"` for `sink: "entry"`, where
  `line` is the def line, written at the first call of that root cause). H_c ∩ Exec ≠ ∅ ⇔ some `line` with role
  `sink`.
- `error.via`: `excepthook`, `thread`, or `handler` (from `record_error(exc)`, for WP3 to call from a framework's
  error handler).
- `audit`: `args` is a short target string (the path, the argv repr, `module.name` for pickle, the address).
  Events: opens of `read_canary` files, Lib's own opens (not imports), process spawns, `socket.connect`,
  `pickle.find_class`; caps 100 (app), 50 more for via_lib, 10 for the canary.
- `end` (`dropped`: {"role fn": n}) at atexit only: absent after os._exit or a kill, which lose nothing else
  (each event is written when it happens).

**Run record** (WP2 defines it in `chain/record.py`, WP3 builds it):
`RunRecord(run: "x_a"|"x_h", image: "vuln"|"fix", driver: DriverRecord(started, delivered, status, exit_code,
answer), chain: list[dict] | None, effects: list[EffectEvent(channel, t, detail)] | None,
poc_actions: list[dict] | None)`; `None` = that collector gave nothing.

## Gotchas / do not repeat

- Same files as #188 (`verify/probes/registry.py`, `resources/probes.yaml`, `store/rejection.py`,
  `verify/audit.py`, `tests/unit/test_benign_run.py`): #188 is still open; stack, do not edit them on #188's branch.
- A new rejection cause also goes into `store/rejection.py` (`V_DYN_CHECKS`, `BLAMED_BY_CAUSE`) or reports show `other`.
- The tracer runs in the app's interpreter: Python 3.8 syntax only (no `match`, no `X | Y` at runtime, no
  `list[str]` at runtime), nothing outside the standard library, never imports the app or Lib itself.
- Docker only through `flock /run/user/1000/vexds-docker.lock` and `docker-fresh.sh`; unit runs `-m "not slow"`.
  After framework changes, `make test-slow` with fresh images (AGENTS.md).
- Jawed's rules: no per-seed exception, no dead code, every PR / comment / push shown to him before it happens.

## Relevant wiki pages and files

- `wiki/decisions/2026-12-21-vdyn-chain-observations.md` (spec), `wiki/decisions/2026-12-17-fixed-run-audit.md` (#188)
- `wiki/suggestions/vdyn-attribution-f4-f5.md`, `handoff/2026-12-17-vdyn-probe-pass.md`
- Paper: Overleaf `formalization.tex` (Def. `def:run`, Table `tab:roles`), local clone
  `/home/user/Documents/Vex-DS/paper-drafts-2026-12-20/ov-short/`
