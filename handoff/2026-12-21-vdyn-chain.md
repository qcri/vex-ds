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
