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
  (old board https://claude.ai/artifact/5TGNF2Yiyypsrb5SEbQaht links to it). Decision page written.
- Tracer tools compared on five draft chain seeds: https://claude.ai/artifact/6G6z4auX3YodrH54mZBDmW, local copy
  `/home/user/Documents/Vex-DS/callgraph-tools-2026-12-21/` (has a 60-line stdlib tracer, `std_tracer.py`).
- WP1 (tracer) and WP2 (observations, rows) merged. WP3 (integration) done on `vex-ds-v4-hs/vdyn-chain`
  (2026-12-21): V_dyn runs P through `chain/bootstrap.py` + the tracer, one `RunRecord` per run (x_a, x_h),
  admission is `rows.check`; refusal before any run (`chain_incomplete`, `no_row`); the #188 audit and the fixed
  run read the observations; sample.json / verdict / DB store `VDynResult.to_dict()` (causes + every run's
  observations); readers refuse a pre-chain build ("built before the chain trace; rebuild"); `verify/probes/`,
  `probes.yaml`, coverage.py, the nonce, parent_output and VCCA's D6/P8 file shipping removed. Also: the sink
  names its own functions apart from F_c, and the `file_delete` witness (Jawed 12-21, later). `make test` green;
  slow suite run under the Docker lock (see the WP3 report).
- Next: WP4 review. Jawed is preparing correct chain seeds (6 repo seeds are `chain_incomplete` today).
- 2026-12-23 (PR #189, after Jawed's blame decision and Copilot's review; not pushed):
  - **Blame table corrected** (decision page, 12-23 row). `x_a:Pass_c_P/api_c/F_c/H_c[_order]` with no effect
    → PoC (feedback names the missed step: `POC_CALL_NOT_REACHED`, `POC_ROOT_CAUSE_NOT_REACHED`,
    `POC_SINK_NOT_REACHED`); with an effect → app (as 456aeb5a). One table: `BLAMED_BY_CAUSE` with
    `<cause>+effect` keys, read through `rejection.blamed_by(cause, effect)` and `rejection.deciding_cause`
    (x_h:Ok before a PoC fallback, after Client / x_h:notEff) by blame(), retry_feedback() and synth_cause.
    `x_h:Pass_c_P/api_c` → app with `APP_SKIPPED_CALL_HARMLESS`; Client not measured + effect → PoC,
    `POC_CAUSED_EFFECT`. `report paper`: Blamed on = PoC for those rows, the caption says an effect makes it
    the consumer's.
  - **Refusals** (`chain_incomplete`, `no_row`): blame() → `TARGET_SEED`; two_call_loop records the attempt
    (rej_cause the refusal, rej_blamed seed) and stops the seed, no retry. synth_cause names no_row too.
  - **PoC retry prompt** shows the last rejected poc.py under its feedback (PROMPT_VERSIONS poc 9).
  - Copilot: fs_region keeps an unreadable file as an event (empty preview); Args vectors carry the c_P
    function (swapped values across two wrappers differ); the tracer's whole repr fails at the depth limit
    (`_TooDeep` → hash None → Args not measured).
  - Tests: one parametrized over every BLAMED_BY_CAUSE key (test_retry_feedback.py
    `test_blame_and_feedback_follow_the_table`).
  - Unit suite green (3408 passed, 4 skipped). Slow suite not run: cancelled on purpose, #189 gets one slow
    run after it merges main (the seed-lock branch goes into main first).
- 2026-12-23, later (Catherine's review of 770bf80e and Jawed's two 12-23 decisions; not pushed, no Docker):
  - **Exploit's order** (e6757fb4): ε_c's time is the first effect event; an effect before every sink fails
    `x_a:Pass_eps_order` even when a later one follows a sink. An unknown-time effect leaves it not measured
    unless a known effect already fails the order.
  - **Halt** (618d9c63): after site_t no step of σ_c runs anywhere in the run: [c_P,] api_c, F_c, H_c for
    CNP/VCNIEP, H_c for VCNP (`steps.halted`); eps stays out. New cause `Blocked_halt_F_c`. The first step that
    ran is named; a not-measured step loses to a later one that ran. A VCNIEP F_c/H_c the tracer cannot locate
    is now "not measured" (unlocated rule unchanged). The 12-22 RQ1 rerun's stored observations
    (`exec` = whole run) meet it: CNP 50/50, VCNIEP 68/68, VCNP 68/68 still admitted, no unresolved point in
    any VCNIEP run; the 68 admitted affected x_a also hold the first-effect rule (offline re-judgement
    `/home/user/Documents/Vex-DS/rerun-chain-2026-12-22-final/rejudge_12_23.py`, output `rejudge-12-23.txt`).
  - Tracer: an entry point resolved at run time (`safe_load = _inst.load`) is traced from its first call on
    every version (every call checks whether the object at a pending fq_call appeared; 3.12+ DISABLEs nothing
    while one is pending and calls `restart_events()` after a resolution; c7c30754). The whole repr prints
    cycles as `repr` does and has no depth cap (RecursionError → None; a 500000-item budget stops a shared
    subvalue at every level; 55777ddd). `__repr__` runs once per object and call, the capped repr is the whole
    one when nothing is elided (35efc303). A set's items are hashed in repr order (d8f5392e). Errors written
    are marked, not kept (d0c9f707). `_thread.start_new_thread` is traced up to 3.11; native threads are not
    (91cb0494).
  - Args (c62fb893): VCCA's Args_eq_x_a also compares the constructor calls of c_P's class
    (`consumer_ctor`, vectors named `<Head>.__init__`). No admitted VCCA of the RQ1 rerun recorded one.
  - Effects: fs_region emits every path inotify saw ∪ the scan (dirs, deleted files, paths under a dir P made
    000; `kind`, content "" when unreadable), unlocks the dirs before the scan, and a reset that cannot empty
    the dir gives no reading (2df162f5). file_delete is timed by an inotify watcher on the marker's folder,
    the audit events only say how (3fa5b475): a shell `rm` now has a time.
  - Predicates: CNP's uninstall removes only Lib's roles (entry, root_cause, sink; 8cd90fc3); a transitive
    c_P not located on Lib@fix is `delivery_not_recorded` (ee85f819).
  - Tests: the tracer's version tests fall back to `python3.X` on PATH and `sys.executable` (cccf14e0). There
    is no CI workflow in the repo: they run in `make test` only. Unit suite: 3468 passed, 4 skipped, tracer
    tests on 3.8-3.13.

- 2026-12-24 (Mohannad's review and update, Catherine's approval; Jawed approved the fixes; not pushed, no Docker).
  Decision page, rows 12-24; one commit per item on this branch:
  - Tracer: a sink is hit at its call (790dd6ab; `_call_forms`, `_Watch`), a generator catching throw() is one
    call (1020906e), a pending entry point is looked for at Lib's code only (7e7a79ce), an object's data replaces
    the address in its repr (a4143747). A `resolve` with `found: false` and no `pending` now means "cannot be
    traced" (a C function, an object put there outside Lib's code); `pending: true` is also on the exit event.
  - Judging: `x_*:Pass_<step>_unlocated` blames the seed for api_c, F_c and H_c (8b256dcd; `rejection.seed_cause`
    before V_spec), the app for c_P = M.f (feedback `WRAPPER_NOT_A_FUNCTION`), Halt after
    a CNP site (d8b4b787), a failed install is not measured (6dad9211), the affected harmless run is Pass(api_c)
    (d24a2df5; `x_h:Pass_F_c` / `x_h:Pass_H_c` and their feedback are gone).
  - Build and audit: VCCA with M in the workdir (bbf083cc), Client on Lib@fix (1b068910), version 0.2.1 (0844afff).
  - VCNIEP with M in the workdir (its site is inside M, so M.f = c_P has run) is admitted since Mohannad's approving
    review: Halt after a VCNIEP site forbids api_c, F_c and H_c, as for CNP, and the cause `Blocked_halt_c_P` is gone.
    The chain's names are the paper's api_c, F_c, H_c (Jawed, 12-24).
  - `/home/user/Documents/Vex-DS/freeze-test/docker-fresh.sh` still matches `v0-2-0`: change it before the slow run.
  - Offline re-judgement of the 12-22 rerun: 313 stored verdicts, 2 change (both PyYAML CVE-2020-14343 parents are
    admitted). Sinks were recorded per line there, so the call rule needs a new run.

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

`sink` is `"entry"` (entering a root-cause function is the sink) or `{"functions": [{file, function}],
"calls": [callee text, ...]}`: the sink lines are the call lines inside the sink's functions whose callee text
is listed, found with `ast` in the installed file; the sink's functions need not be root causes (Jawed 12-21,
later: mlflow's `_send_artifact` is not in `_create_model_version`). `seedchain.tracer_config` maps today's
`harmful_calls` to `functions` = the root-cause functions. A sink function that is a feature-off stub resolves
`stub: true`; one found with no such call `holds_none: true`. Optional `delete_canary` (paths): removals of the
`file_delete` marker are `audit` events with `delete: true`. Sites: the lines
`raise NotImplementedError("feature disabled")` in `site_files` (WP3: P's own .py files that hold it, a wrapper M
staged in the workdir among them, and the stubbed root-cause files for VCNP, `dyn.site_files`).

**Tracer output** `_vexds_chain.jsonl`, one object per line, every one with `seq` (int, from 0) and `t`
(`time.time_ns()`):

| `ev` | fields |
|---|---|
| `start` | `py` ("3.11.9"), `lib_found` (bool: `importlib.util.find_spec(lib_top)` is not None, nothing imported) |
| `call` | `role` (`entry` / `root_cause`), `fn` (qualname as configured), `id` (int), `args` ({name: repr}) |
| `return` | `id`, `role`, `fn`, `result` (repr) |
| `raise` | `id`, `role`, `fn`, `exc` (type name), `msg` (capped) : the call left by an exception |
| `line` | `role` (`sink` / `site`), `file`, `line`, `fn` : every hit up to `calls_per_function` (WP3; then one `cap` event with `file`, `line`) |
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
  sys.modules; since c7c30754: at the first call of any code once the object is at fq_call) or, at exit,
  `found: false` "not seen at run time" (then the last one written). **Per (role, fn) the last resolve decides.**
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
  `pickle.find_class`, and (WP3) the removal of a `delete_canary` (`os.remove`, `os.rmdir`, `shutil.rmtree`,
  `delete: true`); caps 100 (app), 50 more for via_lib, 10 each for P's own and Lib's canary opens, 10 for removals.
- (WP3) `status` (`code`) and `run` (`app`, `transport`) events, from the bootstrap (`record_status`,
  `record_run`): the http statuses P sent, and the moment P's code starts (Recv's `started` for a CLI).
- (WP3 review) `call` events also carry `arg_sha` ({name: sha256 of the whole repr, by reprlib with no
  limits and sorted sets; null when that repr raises}) and `args_short` (the names whose capped repr was
  shortened): Args = Args(P,x_a) compares the hashes; a shortened argument is never a VCCA literal.
- (WP3 review) Config `lib_dist`: Lib's files for `via_lib` are its distribution's RECORD (#105, namespace
  packages); with no RECORD, its top package's folders, and a `resolve` (role `lib`, `found: false`) says so.
- (WP3 review) Sites_t follow today's structural rule (one copy, `tracer.off_raises`): the single
  statement of a guard's `else:` (`if False` / `if x is not None`), of an `except ImportError:`, or a def's
  whole body (a VCNP stub).
- (12-24: replaced, a sink is hit at its call) (WP3 review) A sink call inside a list/set/dict comprehension is registered on the comprehension's own
  code up to 3.11, whose entry line event is no hit (`gens=[]` gives none). Limit: from 3.12 comprehensions
  are inlined and a one-line comprehension is hit once it starts, whether it iterates or not.
- (WP3 review) Forks: events are read in (`t`, `pid`, `seq`) order; calls end by (`pid`, `id`); the last
  resolve per (role, fn) decides in each process, P's own (the `start` process) over a child's.
- (WP3 review) The bootstrap also writes an error escaping the app's module (all but SystemExit) with
  `via: excepthook`, so an app that replaced `sys.excepthook` keeps Err; each exception is written once.
- `end` (`dropped`: {"role fn": n}) at atexit only: absent after os._exit or a kill, which lose nothing else
  (each event is written when it happens).

- (12-22) **The consumer call c_P** (decision page 12-22). Config `consumer_call` [fq, ...] = `Chain.c_p`:
  `[entry.fq_call]` for a direct seed, whose calls are then recorded once, under `entry` (no second role, so no
  duplicate events; `Chain.consumer_role` says which role to read); the `reach_via` wrappers (dotted, from M's
  top package) for a transitive one, recorded under the role `consumer_call` with `args`, `arg_sha`,
  `args_short`, resolved like the entry point (static in site-packages, else at run time from sys.modules: a
  wrapper staged beside app.py, as the pyyaml transitive fixture's `config_ingest`). Request window and cap as
  api_c (`observe.args`). Args_eq_x_a and VCCA's constant (`build.run.parent_sink_calls(v, seed)`, qualname
  = the seed's `Head.name` for api_c, the wrapper's dotted name for M.f) read c_P; "api_c in/not in Exec" stay
  on api_c. A c_P not located with no call: Args not measured. A transitive seed without `reach_via` has no
  c_P: `seed_chain` raises ValueError (the gate already refuses it before).
- (12-22, RQ1 rerun) **The receiver's constructor**: config `consumer_ctor` [Head, ...] (`Chain.c_p_heads`, the class
  each c_P may be a method of); a Head that resolves to a class has its constructor's calls recorded under the role
  `consumer_ctor` (args, hashes, D6/P8 copies; a base class's constructor only when called on Head);
  `parent_c_p_calls` hands them to VCCA's mutator as `<Head>.__init__` (dulwich: `d = ProcessMergeDriver(command=
  ...)`, then `d.merge(path=x)`). `blame()` reads `BLAMED_BY_CAUSE` for the deciding cause
  (`rejection.first_v_dyn_cause`) after V_spec, V_stat and an app that never started.
- (12-22) **D6/P8** (`capture_args`, set by the driver on the harmless run only): at a recorded c_P call, an
  argument that is a string naming an existing regular file (D6) or an http(s) URL on 127.0.0.0/8, ::1 or
  localhost (P8), or such a string-keyed entry of a dict argument (first 50), is copied beside the trace as
  `_vexds_arg_<sha256><ext>` (at most 1 MiB, else `too_big`), event `arg_file` {role, fn, id, arg, key?,
  saved_as, size, sha256, ext | too_big | fetch_failed; url, source_url for a URL}. The URL is fetched once per
  process at c_P's entry (no proxy, 5 s, a redirect followed only to loopback, else `fetch_failed:
  redirect_off_loopback`); the tracer's own opens and connection are no audit events; a read canary or
  delete marker is never copied. Only `str` values (a bytes or PathLike path is no plain literal: VCCA refuses
  it anyway). `observe.args` puts the copies on the call (`files`, `entry_files`); `parent_sink_files` reads
  them and the VCCA mutator ships `data_<sha256[:12]><ext>`. Admission reads none of it.

**Table 2 over the chain** (Jawed, 2026-12-22, decision page "12-22: written over the chain", 064066d1;
`verify/chain/steps.py`, `rows.TABLE2`). σ_c = (recv, c_P, api_c, F_c, H_c, eps); a direct seed has no c_P step
(c_P is api_c). Step times: recv = `request_t` (http) or the `run` event (cli), only when Recv holds; c_P /
api_c / F_c = call (or cap) events of their roles, one activation sharing its first time across roles; H_c =
sink lines (with `harmful_calls: entry`, non-stub root-cause entries); eps = effect events; site = a line of
Sites_t. cut(t) = c_P (CNP, VCNIEP), F_c (VCNP); σ_t = σ_c up to the step before cut(t), then site
(`steps.steps_t`). `passes(r, chain, s[, cls])` = Pass(P,x,s) (renamed from Reach, 94ae7d22: the paper's Reach(P) is V_stat's): greedy earliest execution at or after the previous step's (eps
strictly after). `halt(r, chain, s, cls)`: Pass(s) and the next step of σ_c (after site: api_c, F_c and H_c for CNP/VCNIEP,
H_c for VCNP; 12-23 and 12-24, decision page) has no execution in the whole run (unlocated: only CNP/VCNP's removed points count as not run,
else not measured). `blocked(r, chain, cls)` = Halt(site) ∧ Err ⊆ Sites_t (a start-up site does not count).
`exploit()` = Pass(eps) ∧ Client, for the #188 audit's reference run; its fixed-image "api_c ran" is
Pass(api_c). Rows: affected (Exploit | Pass_H_c, Ok, notEff; the harmless Pass_H_c is tentative, floor
Pass_api_c); VCCA (Pass_H_c, notEff | Pass_H_c, Ok, notEff, Args_eq_x_a); VCNP (Blocked, notEff | notEff,
Blocked_or_noSite); VCNIEP (Blocked, notEff | Blocked, notEff); CNP (Blocked, notEff | Blocked, notEff,
Lib_absent) (d6789699). Blocked is Blocked(P,x,t), t the class (the paper's Blocked_t(P,x); 6e1a4987).
Blocked_or_noSite (VCNP only): Blocked when a site ran, else Ok and H_c never ran.

**Rejection causes** (12-22): Pass: `<run>:Pass_<step>` (never ran), `..._order` (ran, never in order).
Exploit: its Pass cause, or `Client` (right after `Pass_recv`). Blocked: `Blocked_<step>[_order]` along σ_t
(`Blocked_recv`, `Blocked_c_P`, `Blocked_api_c`, `Blocked_site`), `Blocked_halt_<step>` (`api_c`, `F_c`, `H_c`:
a step after the site ran), `Blocked_err`; VCNP's clean branch `noSite_Ok`, `noSite_H_c`, `noSite` (Sites_t not
readable). A step that cannot be read names the step (reason `not measured: ...`). Any other
predicate: its own name. `rows.causes_of`, `rows.affected_causes` (the SYNTH order, copied in
`store.rejection.V_DYN_CHECKS`).

Old -> new (affected row, SYNTH blame unchanged): `x_a:Recv` -> `x_a:Pass_recv` (PoC); `x_a:Exploit_no_effect`
-> `x_a:Pass_eps` (PoC, also when its time is not measured); `x_a:Exploit_poc_acted` -> `x_a:Client` (PoC);
`x_a:Exploit_no_sink_before_effect` -> `x_a:Pass_eps_order` (consumer); `x_a:api_c_in_Exec` ->
`x_a:Pass_c_P[_order]`, `x_a:Pass_api_c[_order]` (consumer); `x_a:F_c_before_sink` -> `x_a:Pass_F_c[_order]`,
`x_a:Pass_H_c[_order]` (consumer); `x_h:Recv` -> `x_h:Pass_recv` (PoC); `x_h:api_c_in_Exec` ->
`x_h:Pass_c_P[_order]`, `x_h:Pass_api_c[_order]` (consumer); new `x_h:Pass_F_c[_order]`,
`x_h:Pass_H_c[_order]` (PoC: the harmless input misses the chain). Feature-off rows (no SYNTH blame): `Recv` ->
`Blocked_recv`; 12-21 `Blocked_t` -> `Blocked_site[_order]`, `Blocked_err`;
`api_c_notin_Exec` (x_a) -> `Blocked_halt_api_c`; `api_c_in_Exec` (VCNP x_a) ->
`Blocked_api_c[_order]`, `Blocked_c_P[_order]`; `H_c_notin_Exec` -> `Blocked_halt_H_c` (x_a; x_h when a site
ran) or `noSite_H_c`; `api_c_notin_Exec` (VCNIEP x_h) -> `Blocked_halt_api_c`; `Blocked_t_or_noSite_and_Ok` ->
`Blocked_*` (CNP, VCNIEP: always; VCNP: when a site ran), else `noSite_Ok` / `noSite` (VCNP). VCCA `H_c_in_Exec`
-> `Pass_H_c[_order]`; VCCA x_a `api_c_in_Exec` -> `Pass_*` up to `Pass_H_c[_order]`. A 12-21
name raises OldVerdict in `report paper`.

**Run record** (WP2 defines it in `chain/record.py`, WP3 builds it):
`RunRecord(run: "x_a"|"x_h", image: "vuln"|"fix", driver: DriverRecord(started, delivered, status, exit_code,
answer), chain: list[dict] | None, effects: list[EffectEvent(channel, t, detail)] | None,
poc_actions: list[dict] | None)`; `None` = that collector gave nothing.

## Gotchas / do not repeat

- Same files as #188 (`verify/probes/registry.py`, `resources/probes.yaml`, `store/rejection.py`,
  `verify/audit.py`, `tests/unit/test_benign_run.py`): #188 is still open; stack, do not edit them on #188's branch.
- A new rejection cause also goes into `store/rejection.py` (`V_DYN_CHECKS`, `BLAMED_BY_CAUSE`) or reports show `other`;
  `test_blame_and_feedback_follow_the_table` then needs its verdict (blame and feedback must agree with the table).
- Do not branch on causes in blame() or retry_feedback(): a cause whose blame depends on the effect gets a
  `<cause>+effect` key in `BLAMED_BY_CAUSE`.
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
