---
title: A seed can name the sink's own functions; a sink the root cause calls counts only with the root cause on the stack
type: decision
status: draft
sources: [../../src/vexds/harvest/chainstep.py, ../../src/vexds/harvest/chaincheck.py, ../../tests/unit/test_harvest_sink_functions.py, ../../src/vexds/spec/v2.py, ../../src/vexds/spec/models.py, ../../src/vexds/spec/adapt.py, ../../src/vexds/verify/chain/seedchain.py, ../../src/vexds/verify/chain/tracer.py, ../../src/vexds/verify/chain/observe.py, ../../src/vexds/verify/chain/steps.py, ../../tests/unit/test_chain_sink_below.py, ../../tests/unit/test_chain_sink_outside.py, ../raw/2026-12-28-strict-chain-seeds/README.md]
updated: 2026-12-29
updated_by: claude (claude/sink-functions, for Cathrine)
---

The seed format gains `sink.sink_functions`: the functions that hold `sink.harmful_calls` when
the sink lies outside the root cause. Left out, the harmful calls are looked for in
`vulnerable_functions`, as before, so every existing seed loads and builds unchanged. For a
sink in its own functions V_dyn counts a hit only when a root-cause call is on the stack,
unless the seed says `sink.reached: later`. Chosen by Cathrine on 2026-12-28.

## Why
[[2026-12-21-vdyn-chain-observations]] dropped the assumption that the sink H_c lies inside the
root cause F_c, and the tracer already took the sink's functions apart from F_c
(`Chain.sink_functions`). But the seed could not say where they are: that page notes such a
seed "waits for the new format". Jawed's 73 seeds with a static chain (#190,
`wiki/raw/2026-12-28-strict-chain-seeds/README.md`) have 14 of them. In 9 the root cause calls
the sink's function (sink below: dulwich `Stash.pop -> build_file_from_blob`, keras
`Lambda.from_config -> func_load`), and in 5 the chain is entry -> root cause -> sink, three
functions (Mako, openc3, prompty, compose-lint, dulwich). So he could only put their sink in
`sinks/<seed>/found.json`.

Those sink functions are mostly shared helpers (`build_file_from_blob`, `read_file`,
`run_command`, `system_exec`). The tracer recorded a hit on them without its caller. So a hit
from another path of P counted as the chain's sink: it would prove the chain on x_a, and it
would break the mutants' checks that the sink does or does not run on x_h. The harvester's
sink-find already had the same rule for effects ("an effect counts only when a root-cause
function caused it", b3cc1dfd on claude/sink-callstack).

## What was decided
1. **`sink.sink_functions`** (v2 `seed.yaml`, `[human]`), written like `vulnerable_functions`
   (`dulwich/index.py: build_file_from_blob`). It needs `vulnerable_functions`, and a list of
   `harmful_calls` (not `entry`, which means entering a root cause). In the runtime model it is
   `cve.location.sink_functions`, and `seed_chain` gives it as `Chain.sink_functions`.
   - With `sink_functions` set, `harmful_calls` are looked for only there, no longer in the
     root cause. A seed with harmful calls in both places lists the root-cause functions in
     `sink_functions` too.
   - A function in the list that is missing, or that holds none of the `harmful_calls`, does
     not stop `Pass` when another one holds them. V_dyn then adds a warning to its detail
     (`RowVerdict.warnings`, affected and VCCA only), since in a list written by hand it is
     probably a mistake.
2. **`sink.reached`**: `call` (the default) or `later`.
   - `call`: the root cause calls the sink. A hit in a sink function that is not itself a root
     cause counts only when a root-cause call is on the thread's stack.
   - `later`: the root cause stores state that the sink uses afterwards, for example in a later
     request (the mlflow-like toy of 12-21, `tests/unit/test_chain_sink_outside.py`). Any hit
     counts, as before. `later` needs `sink_functions`.
3. **The tracer** (config `sink.under_root_cause: true`, written by `tracer_config` for a seed
   with its own sink functions and `reached: call`) checks the stack at each hit in a sink
   function that is not a root cause. It walks the frames for a code object with the
   `root_cause` role and writes the answer as `under_rc` on the `line` and `cap` events. Its
   hits are capped separately for `under_rc` true and false, so hits from elsewhere cannot use
   up the cap before the root cause's own.
4. **Reading the trace, where H_c must run** (`Pass`: affected's Exploit, VCCA on both runs):
   `observe.exec_` and `steps._execs` drop the hits with `under_rc` false from H_c. This makes
   the check stricter. `Exec.sink_elsewhere` keeps their first time per sink point, so a report
   can say where the harmful call ran instead. It is stored in the observations only when
   not empty. When H_c ran only that way, `Pass` fails with "H_c executed ... but never with a
   root-cause call on the stack", which points at `reached: later` when that is the cause.
5. **Where H_c must not run** (`steps.executions`: Halt, and VCNP's harmless run through
   `Blocked_or_clean`): every hit counts, `under_rc` true or false. Changed on 2026-12-29 after
   Jawed's review of #207 (Cathrine chose it). The filter made these checks weaker: for VCNP
   with `reached: call` the stub only raises, so no hit could have a root cause on the stack
   and the check could never fail. The paper's Cut_t for VCNP is the calls in H_c, and "execution
   of any part of Cut_t shows that the vulnerable code ran by another path". Jawed's toy, where
   `api_c` calls the helper itself when the root cause raises, is refused with
   `Blocked_halt_H_c` (`tests/unit/test_chain_sink_below.py`). The cost: a program that also
   uses the helper for something harmless, for example at start-up, is refused as a mutant.
   A middle way (count only hits with `api_c` on the stack) was not tried.
6. **The stored seed**: both `sample.json` and the stored `seed.json` get the two new keys
   with their defaults (`sink_functions: []`, `sink_reached: "call"`), also for a seed that
   does not use them.
7. **Not changed**: a seed without `sink_functions`, a sink function that is also a root
   cause, and the sink `entry`. Their traces and stored observations are as before: no
   `under_rc` field is written and no `sink_elsewhere` is stored.

## Limits
- The root cause is not on the stack when the harmful call runs in these cases, so with
  `reached: call` the hit does not count (`under_rc` false on Python 3.8 to 3.13, Jawed's
  review). For affected and VCCA this refuses the sample, the safe side. The answer for such a
  seed is `reached: later`. None of the 14 does, from the static chains.
  - It hands the work to another thread (a pool, a `Thread` target).
  - It runs it through `asyncio.gather` (or another task the event loop runs).
  - It returns a lazy generator that the caller iterates afterwards.
  - It returns a function that is called later.
- When the stack cannot be read, the hit counts (the field is left out), as with no check.

## Found on the way (not changed here)
On Python 3.12+ (`sys.monitoring`) the tracer writes two `line` events for one
`with open(...) as fh:` call. The tracer on main does the same; on 3.8 to 3.11 it writes one.
First times are not affected, but it counts double against `calls_per_function`.

## The harvester side (claude/sink-functions-harvest)
- **The chain step** (`harvest/chainstep.py`, `vexds seed verify-chain`): when sink-find's effect
  came from a library function that is not a root cause (the innermost frame `found.sink`), it
  writes that function as `sink.sink_functions` and the call on that line as `sink.harmful_calls`,
  both verified by the run. `sink.reached` is `later` when the root cause was involved by
  `returned` or `output` (not on the effect's stack). Otherwise it writes the call the root cause
  made, as before. A frame in a nested function (`<locals>`) is not written.
- **`vexds seed sink-functions`** writes the same two fields from a sink found without a run
  (`<sink-from>/<seed>/found.json`, the form of #190's static check). They are drafts: by auto,
  not verified, and `sink.sink_functions` is listed in `unverified` (it is now a draftable field
  of seed.yaml), so the build refuses the seed until a run verifies the chain.
- **chain-check** looks for hop 2's sink in the seed's `sink_functions` first, then in
  `found.json`. The entry frame still comes from `found.json`.
- On copies of Jawed's 73 seeds (2026-12-28, `~/vexds-work/run-sinkfuncs73`): 13 of the 14 were
  written, each with his sink function. glances CVE-2026-33641 was skipped: its line
  `subprocess.run(...).stdout.decode()` has several calls, and with no run there is no event to
  tell which one is the harmful call. All 73 validate, and chain-check (ast) finds hop 2 in all 13
  from the seed alone.

## See also
- [[2026-12-21-vdyn-chain-observations]]: the chain, and the sink outside F_c
- [[vdyn-flow]]: what counts as the sink having run (`harmful_calls`)
- [[mutation-vcca]]: the harmless run must execute a harmful call
