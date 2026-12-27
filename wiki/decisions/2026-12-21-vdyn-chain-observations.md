---
title: V_dyn reads the paper's observations from one chain trace
type: decision
status: stable
sources: [../../src/vexds/verify/dyn.py, ../../src/vexds/resources/probes.yaml, ../../src/vexds/verify/audit.py, 2026-12-17-fixed-run-audit.md, ../suggestions/vdyn-attribution-f4-f5.md]
updated: 2026-12-24
updated_by: claude (vex-ds-v4-hs)
---

V_dyn stops being a list of 20 probes. One tracer inside the program records the vulnerability chain
(**c_P → api_c → F_c → H_c → ε_c**: P's call, the vulnerable API, the vulnerable functions, the harmful calls, the effect; the
paper's names, Jawed 2026-12-24, from Mohannad's #189 review section 5, row 12) in time order, and V_dyn computes from it the **observations of
the paper's Def. "Run"** (`formalization.tex`, `def:run`), one function per observation. The class rules are
the rows of the paper's Table `tab:roles`, written over those observations, with two derived predicates:
`Blocked_t` (as in the paper) and `Exploit` (new). Decided by Jawed on 2026-12-20 and 2026-12-21 while working
through the "V_dyn Chain Redesign" whiteboard (https://claude.ai/artifact/YZYHtjTjTizxfCYmWi7XWb). Implemented
on branch `vex-ds-v4-hs/vdyn-chain`, stacked on PR #188 (issue #186). Replaces the open probe clean-up handoff
`handoff/2026-12-20-probe-cleanup.md`.

## Decisions (Jawed)

| Date | Decision |
|---|---|
| 12-20 | The probe system is cleaned in its own PR, stacked on #188; new instrumentation is allowed. |
| 12-21 | One chain trace per run. Each check is a function of the paper's observations; no reading beside them. |
| 12-21 | Args stays at the entry point api_c (VCCA changes the consumer's argument there). Args is recorded at every chain level, with the result, for RQ4. |
| 12-21 | Recv on every run of every class, the affected one included. |
| 12-21 | The effect must come after the sink and not from the PoC: both go *under the effect*, as the derived predicate Exploit. ¬Eff stays strict (no effect event at all). |
| 12-21 | Blocked_t is kept exactly as the paper defines it; "the chain up to the site" is written as Exec predicates in the class row. |
| 12-21 | Root cause not executed on an affected sample's attack run → the sample is rejected; RQ4 discusses those cases. |
| 12-21 | No per-seed exception for any predicate (the `library_reach` exception for utcp-cli goes). A seed whose chain cannot be checked is fixed or rejected. |
| 12-21 | No dead code: every probe, hook and table that the observations replace is removed in the same PR. |
| 12-21 | The nonce check is dropped (it proves nothing the trace does not). `VEXDS_NONCE` was added on 2026-09-30 (`73865cb3`) and was never read back. |
| 12-21 | Transform dispatch is out of scope. The #188 harmless audit stays as it is; the chain input/output is a record for RQ4. |
| 12-21 (later) | The sink H_c need not lie inside the root cause F_c: the assumption is dropped (mlflow: `_send_artifact` is not in `_create_model_version`). The sink names its own function(s) and the calls in them. Said in the PR text and sent to Mohannad (Def. 3.1). |
| 12-21 (later) | Each chain part is given at function level: the entry point as `module:qualname` (public import path), the root cause as `file: qualname`, the sink as its function plus the callee names. Line numbers and code snippets are trace evidence, not input: lines differ between Lib@vuln and Lib@fix, and `ast` finds the call lines on each release. |
| 12-21 (later) | A new effect, `file_delete`: a marker file in the watched directory must disappear (gitpython CVE-2026-44243 deletes a file; no witness saw a deletion). |
| 12-21 (later) | The seed format is Catherine's and is not final: this PR reads today's fields through the one accessor `verify/chain/seedchain.py`; a clean chain-first seed format is proposed to her separately (`wiki/suggestions/`), and the root-cause list stays as drafted until that is agreed. |
| 12-22 | **The consumer call c_P**: the call P itself makes, which the mutations change: api_c for a direct seed, the `reach_via` wrapper M.f for a transitive one (Table 2's V_spec column already says "a call of api_c or of M.f"). The chain is c_P → api_c → root cause → sink → effect (c_P = api_c when direct). Args(P,x) and VCCA's constant are read at c_P; "api_c ∈ / ∉ Exec" stay on api_c. |
| 12-22 | **D6/P8 come back in the tracer**: at c_P only, an argument that is an existing file path (D6: ply, monai, snorkel) or a loopback URL (P8: SSRF seeds) has its bytes recorded (capped, hashed) in a side file; the VCCA mutator ships them and points the constant at the shipped copy. Mutation input only; admission does not read it. |
| 12-22 | **A failed Exploit names its reason**: `x_a:Exploit_no_effect` and `x_a:Exploit_poc_acted` blame the PoC; `x_a:Exploit_no_sink_before_effect` blames the app (the program made the effect without Lib's sink); a not-measured Exploit keeps `x_a:Exploit`. (Names in the code since the 12-22 table: `x_a:Pass_eps`, `x_a:Client` and `x_a:Pass_eps_order`; a not-measured Exploit names its step, e.g. `x_a:Pass_eps`.) |
| 12-23 | **Halt forbids the whole rest of the chain** (Catherine's #189 review, point 8): Halt(P,x,s) = Pass(P,x,s) and no execution step of σ_c after s runs anywhere in the run, not only the next one. So Blocked for CNP and VCNIEP also needs api_c, F_c and H_c ∉ Exec (before: c_P only); VCNP unchanged (H_c). ε_c stays out of Halt: ¬Eff remains its own predicate in Table 2 (Jawed). In the 12-22 RQ1 rerun every admitted CNP (50), VCNIEP (68) and VCNP (68) run already meets it. |
| 12-23 | **Exploit's order: a sink before the first effect** (Catherine's point 7; Jawed chose the 12-21 rule): in Pass(ε_c), ε_c's time is the first effect event, so an effect before every sink call fails Exploit (`x_a:Pass_eps_order`) even when a later effect follows a sink. |
| 12-23 | **Blame of the chain stopping inside P** (corrects 456aeb5a): the attack stops at c_P, api_c, F_c or H_c (or out of order) with **no effect** while V_spec and V_stat find P sound → the **PoC** (its input fell short; the feedback names the step it missed). With an effect → the app (unchanged). `x_h:Ok` → the app, decided before any PoC fallback (not before the PoC acting itself or a harmless input with the effect). `x_h:Pass_c_P`/`Pass_api_c` → the app; the harmless input not delivered or missing F_c/H_c (no longer required since 12-24) → the PoC. Client not measured with an effect → the PoC. A refusal before any run (`chain_incomplete`, `no_row`) blames the seed (`TARGET_SEED`) and stops its SYNTH, recorded with the refusal as its cause. One table, `store/rejection.py` `BLAMED_BY_CAUSE` (`<cause>+effect` keys), read by blame(), the feedback and the reports. rej_cause is the cause that decided the blame (`deciding_cause`), not always the first failed check, so rej_cause and rej_blamed agree (Jawed, 12-23). |
| 12-24 | **The affected harmless run requires Pass(api_c), not Pass(H_c)** (Jawed, 2026-12-24, from Mohannad's #189 review section 1; "for now"; replaces the choice of 12-22, kept 12-23). The harmless input is a control: it must enter Lib by the same API with ordinary data. Whether it also runs F_c depends on the chosen input and on where F_c is drawn (plain YAML does not reach PyYAML 2020's F_c), and an input picked to reach it can be refused by Lib@fix, which breaks the audit. VCCA keeps Pass(H_c) on both runs, so a parent whose harmless input stops at api_c is admitted, its VCCA mutant is rejected by its own row (`x_a:Pass_F_c`), and its VCNP mutant takes the "no site" branch. The causes `x_h:Pass_F_c`, `x_h:Pass_H_c` (and `_order`) no longer exist for SYNTH. |
| 12-24 | **A sink is hit when its call happens** (Jawed, 2026-12-24, from Mohannad's #189 review, section 2), not when its line starts: at the call instruction (3.12+: the `sys.monitoring` CALL event; 3.8 to 3.11: settrace's opcode event, since its call event misses a C callee such as `pickle.loads`). `f(a) if a else None`, a call after `and`/`or`, a one-line `if` and a comprehension over nothing are no hit. The instruction is found by compiling the source again with each sink call on a line of its own. Code that does not match its source keeps the line rule, so no call is missed. Replaces the 12-22 limit on 3.12 comprehensions. |
| 12-24 | **After a CNP site, Halt forbids Lib's steps only** (Jawed, 2026-12-24, from Mohannad's #189 review, section 3a): api_c, F_c and H_c. CNP removes Lib, not M: when M imports Lib inside M.f, M.f starts before the `except ImportError` site around P's call raises. A direct seed is unchanged (c_P is api_c). VCNIEP kept c_P forbidden here; the next row changes it. |
| 12-24 | **After a VCNIEP site too, Halt forbids Lib's steps only** (from Mohannad's approving #189 review, point 1): api_c, F_c and H_c, Table 2's "api_c ∉ Exec". When M is a folder beside app.py (`datasets/paper10`), the mutant guards the call of api_c inside M.f, so M.f = c_P starts before the site, and `Blocked_halt_c_P` rejected both runs. That cause no longer exists. A direct seed is unchanged. For an M packaged under `shared/deps` the site is in app.py; no mutant admitted before is rejected now. What the row no longer rejects by itself: M.f run by a path the guard missed (a `getattr`, an alias, another function of M) without reaching api_c on either input, and an M.f that cannot be located. The parent's own row still refuses the second (`Pass_c_P_unlocated`). |
| 12-24 | **VCCA rewrites P's call of M.f, also when M is a folder of the workdir** (Jawed, 2026-12-24, from Mohannad's #189 review, section 3b; `datasets/paper10`'s snorkel): the constant and the Args check are both read at c_P. An M packaged under `shared/deps` was already handled so. The other forms still rewrite a loose M. |
| 12-24 | **Args compares an object's data, not the address in its repr** (Jawed, 2026-12-24, from Catherine's #189 review, point B, in the stricter form of Mohannad's 3c): where a repr holds ` at 0x...`, the address is dropped and the object's `__dict__`, `__slots__` and contents (a container subclass's items, an in-memory stream's bytes, a bound method's object) are hashed, read without running a property or `__getattr__`. An object with nothing to read (a function, a lock, a C object) keeps its repr without the address. The mismatch names only the arguments that differ. |
| 12-24 | **A pending entry point is looked for at Lib's code only** (Jawed, 2026-12-24, from Catherine's #189 review, point A): when code of its own top package (M's, for a pending consumer call) starts, and when a module body or `__getattr__` of it ends. An object with no Python code (a C function), or put at fq_call outside Lib's code, is not measured instead of "never made". |
| 12-24 | **api_c, F_c or H_c with no point in Lib blames the seed** (Jawed, 2026-12-24, from Mohannad's #189 review, update 3): Pass is not measured there, cause `<run>:Pass_<step>_unlocated`, and SYNTH stops (`rejection.seed_cause`, before V_spec). For a transitive seed's c_P the same cause (`<run>:Pass_c_P_unlocated`) blames the app: c_P is M.f, SYNTH writes M, so an M.f with no Python code to trace (a C callable, a `functools.partial`, an object bound outside M's code) is regenerated with the app. One located point is enough to measure the step; an entry point still pending at the end stays "never executed". |
| 12-24 | **A trace whose tracer failed to install is refused** (Jawed, 2026-12-24, from Mohannad's #189 review, update 4): a `start` event with `error` makes every observation of it not measured, with the reason. |
| 12-24 | **The audit applies Client on Lib@fix too** (Jawed, 2026-12-24, from Mohannad's #189 review, section 4): an effect with Client false, or not measured, gives no verdict, cause `no_reading` (image `fixed`), not `effect_persists`. |
| 12-24 | **IMAGE_VERSION is v0-2-1** (Jawed, 2026-12-24, from Mohannad's #189 review, section 4; the package version it follows is 0.2.1): coverage.py left the images, so older ones must not be reused. |
| 12-24 | **A generator that catches a `throw()` is one call on 3.8 to 3.11** (Jawed, 2026-12-24, from Catherine's #189 review, nit), as on 3.12. |
| 12-21 | The audit's attack on Lib@vuln (the reference run) decides Exploit, so the reference checks the chain too. |

## The chain of a seed

Read from the existing seed fields through one accessor (no seed format change in this PR; the rename is
`handoff/2026-12-14-seed-format-cleanup-185.md`'s):

| Chain role | Paper | Seed field today |
|---|---|---|
| vulnerable API ("entry point" in the older rows here) | api_c | `sink.fq_call` (only its own qualname counts; the constructor only when api_c is a class, as #188 settled) |
| vulnerable functions ("root cause") | F_c | `sink.vulnerable_functions` (`{file, function}` in site-packages) |
| harmful calls ("sink") | H_c | today `sink.harmful_calls`: the calls whose callee text is listed, inside the sink's function(s), which today's format can only place in F_c; `entry` = entering F_c is the sink. The tracer takes the sink's functions separately from F_c, so a sink outside F_c works once the seed can say where it is |
| effect | ε_c | the seed's witness (`fs_region`, `ssrf_canary`, `file_read_canary`) |

A seed with no `vulnerable_functions` or no `harmful_calls` has an incomplete chain and is refused before any
run (cause `chain_incomplete`). Today this includes PyYAML CVE-2017-18342 (only `fq_call: yaml.load`); its
chain is api_c = F_c (`yaml.load`), and the seed has to say so. The sink may lie outside F_c (decided 12-21): today's format cannot write that, so such a seed waits for the new
format.

## Observations: paper definition, how V_dyn computes it, what changes

Collectors: ① the chain tracer in P, ② the effect channels outside P, ③ the PoC tracer, ④ the driver.

| Observation | Paper (Def. run) | Function: what it combines | New definition |
|---|---|---|---|
| Recv(P,x) | P starts and receives x | `recv` (④): http, the accepted-connection count rose while the PoC ran; CLI, P started with the PoC's payload. Replaces `runnable`, `poc_delivered` | unchanged |
| Ok(P,x) | P moreover answers x with no error escaping it and no failure signalled in its answer | `ok` (① ④): no escaping error, no 5xx, exit 0; the answer is returned beside it as a record (#188's `answer_differs`). Replaces `benign_handled`, `feature_off_handled`, `benign_answer` | unchanged; the answer is a record, not part of Ok |
| Eff(P,x) | ε_c occurs during the run (an event outside P, seen without relying on the PoC) | `eff` (②): the witness's events, each with its time. Replaces `fs_region`, `ssrf_canary_hit`, `file_read_canary`, `benign_no_effect`, `fixed_no_effect` | ε_c occurs during the run, **with the time it occurs** |
| Exec(P,x) | the program points of P and E(P) that execute | `exec` (①): the chain functions entered, the sink lines and the sites of t executed, each with its first time. Replaces `library_reach`, `library_not_reached`, `vulnerable_function_reached`, the reach half of `feature_off_reached` | the points that execute, **each with the time it first executes** |
| Err(P,x) | the points where the errors that escape P are raised | `err` (①): the excepthooks, with the raising frame (file, line). Replaces the error half of `feature_off_reached` | unchanged |
| Args(P,x) | the arguments with which api_c is called | `args` (①): arguments and result of every call of a chain function, repr capped. Replaces `poc_sink_args`, `benign_sink_args`, `sink_args_constant` | **Args(P,x,f)** for f in {api_c} ∪ F_c (and the sink calls); Table 2 uses f = api_c only, the rest is the RQ4 record |
| Client(PoC) | the PoC acts only by delivering its inputs through the channel | `client` (③): the PoC wrote no file, started no process, touched no canary itself. Replaces `poc_client` | unchanged; used inside Exploit |
| Lib ∉ E(P) | absence of Lib, observed as a failed import | `env` (①): Lib's top module cannot be found when P starts. Replaces `component_absent` | unchanged |

Derived predicates, no function of their own:

- **Blocked_t(P,x) ⇔ Exec ∩ Sites_t ≠ ∅ ∧ Err ⊆ Sites_t** (the paper's, unchanged).
- **Exploit(P,x) ⇔ Eff ∧ H_c ∩ Exec ≠ ∅ ∧ t(first ε_c event) > t(first sink) ∧ Client(PoC)** (new). The paper's
  prose already says it: "an exploit succeeds only when P, not the PoC, causes ε_c".

Dropped with no replacement: `app_audit` (diagnostic; the raw events stay in the trace file), the nonce check,
`effect_after_sink` and `poc_client` as separate readings (inside Exploit).

## Table 2: the rows V_dyn checks (12-22: written over the chain)

Decided by Jawed on 2026-12-22. The chain predicate is named **Pass**, not Reach: the paper's Reach(P) (l.17, l.458) is V_stat's static reachability and sits in the same Table 2 rows (Jawed, 12-22). This replaces the 12-21 form, which is kept below for the record. The chain
predicates say how far a run got along the seed's chain, in order. Recv, "api_c ∈ / ∉ Exec", the root-cause
check, "H_c ∩ Exec" and Exploit's ordering all become cases of them. Blocked is redefined over the same chain and takes the mutation type as a parameter: Blocked(P,x,t) (Jawed, 12-22; the paper writes Blocked_t(P,x)).

| Symbol | Definition |
|---|---|
| step | a set of events of a run that marks one stage of the vulnerability; a run passes a step at time t when one of its events happens at t |
| **σ_c** (the seed's chain) | ⟨recv, c_P, api_c, F_c, H_c, ε_c⟩: recv = x arrives in P (http: the PoC's first accepted request; CLI: P started with the payload); c_P = a call of P to api_c, or to M.f (the same step as api_c for a direct seed); api_c = api_c entered; F_c = a function of F_c entered; H_c = a call of H_c executed; ε_c = an effect event |
| **cut(t)** | the step of σ_c that transformation t disables: c_P for CNP and VCNIEP (the guarded use or call), F_c for VCNP (the replaced functions); VCCA cuts nothing |
| **Sites_t** | the program points t puts in place of cut(t): the raise that replaces each guarded use or call (CNP, VCNIEP), the stub that replaces each function of F_c (VCNP). This is the paper's own list (l.340–344), tied to a step |
| **σ_t** (the mutant's chain) | σ_c up to the step before cut(t), then site_t, a step passed when a point of Sites_t executes. CNP and VCNIEP: ⟨recv, site_t⟩; VCNP: ⟨recv, c_P, api_c, site_t⟩ |
| **Pass(P,x,s)** | P passes every step of its chain up to s, each at or after the previous one (strictly after it for ε_c); each step's time can be any of its executions, except ε_c: its time is the first effect event (12-23) |
| **Halt(P,x,s)** | Pass(P,x,s), and no execution step of σ_c after s runs anywhere in the run (start-up included); ε_c is not one of them (¬Eff stays its own predicate in Table 2). After site_t: api_c, F_c and H_c for CNP and VCNIEP (not c_P: M.f may have started, 12-24); H_c for VCNP (its site is inside F_c) (12-23) |
| **Blocked(P,x,t)** (the paper's Blocked_t(P,x)) | Halt(P,x,site_t) ∧ Err(P,x) ⊆ Sites_t, for a mutation type t ∈ {CNP, VCNP, VCNIEP}: the site was reached after the input arrived, the chain went no further, and the only error came from the site. It refines the paper's Exec ∩ Sites_t ≠ ∅ ∧ Err ⊆ Sites_t: a site run at start-up, before recv, no longer counts |
| Exploit(P,x) | Pass(P,x,ε_c) ∧ Client(PoC) |

| Class | Attack run x_a | Harmless run x_h |
|---|---|---|
| affected | Exploit | Pass(api_c); Ok; ¬Eff (12-24; Pass(H_c) before) |
| VCCA | Pass(H_c); ¬Eff | Pass(H_c); Ok; ¬Eff; Args = Args(P,x_a) |
| VCNP | Blocked(P,x,VCNP); ¬Eff | ¬Eff; Blocked(P,x,VCNP), or Exec ∩ Sites_t = ∅ and Ok and H_c ∉ Exec |
| VCNIEP | Blocked(P,x,VCNIEP); ¬Eff | Blocked(P,x,VCNIEP); ¬Eff |
| CNP | Blocked(P,x,CNP); ¬Eff | Blocked(P,x,CNP); ¬Eff; Lib ∉ E(P) |
| OBF variant | its parent class's row | its parent class's row |

**Notes on the rows:**
- **Shared times:** steps that are the same function may share a time (c_P = api_c; an entry point that is also
  the root cause or the sink; `harmful_calls: entry`).
- **Pass includes Recv:** Pass(·) starts with recv, so Recv is part of every Pass.
- **Implied:** api_c ∉ Exec for CNP (Lib is absent).
- **The affected harmless run requires Pass(api_c)** (Jawed, 12-24, from Mohannad's #189 review section 1). This
  rule is new: §3 of the paper asks only Ok; ¬Eff of this run today, and its "same entry point of P" (l.169–170) is
  where the input enters P, which Recv covers, not api_c. After the merge §3 will add "the harmless input reaches
  api_c".
  - History: Pass(H_c) was required from 12-22 and kept on 12-23 after the RQ1 rerun, where the two differ only on
    PyYAML CVE-2020-14343, whose 2 parents (direct and transitive) were rejected. They are admitted under Pass(api_c).
- **Stricter than the 12-21 form:**
  - VCCA's harmless run reaches the root cause before the sink.
  - Blocked_t requires the site after recv and the chain halted there.

**Settled from the paper's build (Jawed, 12-22):**
- **VCCA's attack run requires Pass(H_c).** The attack still runs the vulnerable code up to the sink, and
  only the constant argument keeps the effect away.
- **Pass(recv) is dropped from the feature-off harmless runs.** It is redundant: Blocked_t starts with recv,
  and Ok implies that P received x.
- **CNP and VCNIEP harmless runs require Blocked_t only.** Their site replaces c_P (for VCNIEP with M in the
  workdir, the call of api_c inside M.f), which the harmless input also calls. In all-repack-35c01bab, every CNP and VCNIEP harmless run hit its site:
  28 + 35 admitted samples, 37 + 59 OBF.
- **VCNP keeps the no-site branch.** Its harmless input may never enter F_c: 7 admitted samples (+10 OBF)
  took it, namely PyYAML CVE-2020-14343 direct and transitive, and 5 real-world apps on GHSA-wf5f-4jwr-ppcp.
  These PyYAML parents failed Pass(H_c) on the affected harmless run (rejected in the 12-23 rerun); since 12-24
  they pass, and the branch is used again.

**Rejection causes:** a cause names the run, the predicate and the step that failed, e.g. `x_a:Pass_F_c` or
`x_a:Blocked_halt_H_c`. Blame keeps the 12-22 split:
- a missing effect blames the PoC;
- an effect before the sink blames the app;
- `Client` blames the PoC;
- a harmless input that misses the chain blames the PoC (12-24: it needs to reach api_c only; not reaching it blames
  the app);
- (12-23) the attack's chain stopping inside a sound P with no effect blames the PoC, with an effect the app.

The 12-21 form, kept for the record:

Bold = new compared with the paper (head e148422). "before" is time order, not call nesting (mlflow's root cause
runs in an earlier request than its sink).

| Class | Attack run x_a | Harmless run x_h |
|---|---|---|
| affected | **Recv**; **Exploit**; api_c ∈ Exec; **F_c ∩ Exec ≠ ∅, first entered before the first sink** | **Recv**; Ok; ¬Eff; **api_c ∈ Exec** |
| CNP | Recv; ¬Eff; Blocked_t; api_c ∉ Exec | **Recv**; Blocked_t, or Exec ∩ Sites_t = ∅ and Ok; Lib ∉ E(P); **¬Eff** |
| VCNP | Recv; ¬Eff; Blocked_t; **api_c ∈ Exec; H_c ∩ Exec = ∅** | **Recv**; Blocked_t, or Exec ∩ Sites_t = ∅ and Ok; **¬Eff; H_c ∩ Exec = ∅** |
| VCNIEP | Recv; ¬Eff; Blocked_t; api_c ∉ Exec | **Recv**; Blocked_t, or Exec ∩ Sites_t = ∅ and Ok; **¬Eff; api_c ∉ Exec** |
| VCCA | Recv; ¬Eff; api_c ∈ Exec | **Recv**; Ok; **¬Eff**; Args = Args(P,x_a); H_c ∩ Exec ≠ ∅ |
| OBF variant | its parent class's row | its parent class's row |

Not written because implied: api_c ∉ Exec for CNP (Lib is not installed); api_c ∈ Exec on VCCA's x_h (Args equals
x_a's, which is not empty). Every predicate in a row is required; a predicate that cannot be evaluated rejects
the sample and the rejection names the class, the run and the predicate.

Sites_t, by mutation (unchanged from today: `raise NotImplementedError("feature disabled")`): VCNIEP, under
`if False:` around each call of api_c; CNP, under `if lib is not None:` or in `except ImportError:` at each use of
Lib; VCNP, the stubbed functions of F_c (the `door` case when api_c is itself in F_c); VCCA, none.

## The #188 audit with the observations

| Run | Decides | Recorded only |
|---|---|---|
| Lib@vuln, x_h | Ok, else `affected_run_failed` | Args at every level |
| Lib@vuln, x_a (reference) | **Exploit**, else `effect_not_reproduced` | Args at every level |
| Lib@fix, x_h | Ok, else `program_broken`; the answer comparison and its flags as #188 | Args at every level; Exec on both images; F_c ∩ Exec on Lib@fix |
| Lib@fix, x_a | Eff ∧ Client → `effect_persists`; Eff without Client → `no_reading` (12-24); ¬Eff with Recv and api_c ∈ Exec → `blocked`; else as #188 (`attack_not_delivered`, `delivery_not_recorded`, `no_reading`) | Args at every level: how the fix stopped it (the root cause raised or returned safely, the sink not reached) |

## The tracer (collector ①)

Own module, Python standard library only, so nothing is added to E(P) (seeds run Python 3.8 to 3.12; VizTracer
1.x needs 3.10+, python-hunter 3.9+). Measured on five draft chain seeds on 2026-12-21
(https://claude.ai/artifact/6G6z4auX3YodrH54mZBDmW): setprofile, settrace and sys.monitoring give the same call
tree; 1.1 to 2.6 times the run time when tracing every call, and this tracer follows only a few functions.

- Python 3.8 to 3.11: `sys.settrace` alone; its global function returns a local tracer only for the chain
  functions and the code objects that hold a sink call (opcode events there, 12-24) or a site (line events). Not
  setprofile as first planned: it cannot tell which exception a call left with, and both hooks together cost
  more (4.1x against 2.4x for a no-op settrace on a call-heavy benchmark, Python 3.8; WP1, 12-21).
- Python 3.12+: `sys.monitoring` (`PY_START`, `PY_RETURN`, `PY_UNWIND`; `CALL` set locally on the code
  objects that hold a sink call (12-24), `LINE` on those that hold a site; `DISABLE` returned for every other code object).
- Functions are matched by file and def line, resolved from the library's source with `ast` at start, without
  importing anything (co_qualname exists only from 3.11).
- `sys.addaudithook` for the file-read canary and for the PoC's own actions (③, kept); `sys.excepthook` and
  `threading.excepthook` (and the framework's error handler where the runner already hooks it) for Err.
- One output, `_vexds_chain.jsonl`: one JSON object per line with `seq` and `t` (`time.time_ns()`); events
  `start` (python version, Lib's top module found or not), `call` / `return` / `raise` (role, function, args or
  result as capped repr), `line` (role `sink` or `site`, file, line; first hit), `error` (escaping error, raising
  frame), `audit` (canary and app events).
- Effect events carry their own time: the watched file's `st_mtime_ns`, the canary service's receive time, the
  file-read canary's audit event. Container and host share the kernel clock.
- The driver (④) merges ①②③ and its own records into one run record; every observation is a pure function of
  that record, unit-tested without Docker.

## Removed in the same PR

The 20 probe classes and `resources/probes.yaml`; coverage.py in the runner and the harness exclusions for it
(`build/manifests.py` `HARNESS_DISTS`, `sandbox/docker.py`); the setprofile sink hook and `_SinkImportWatch`; the
runner's own copy of the raise-line scan (the tracer finds the sites with one stdlib scan); the per-seed probe exceptions; `BENIGN_ROLES`,
`JUSTIFICATION_BENIGN_ROLES`, `FIXED_ROLES` and `must_measure`; the nonce check (and `VEXDS_NONCE` with it). Stored builds made before this PR are
not read by the new code, and no name map is kept: they are rebuilt with the corrected chain seeds (Jawed,
12-21). Until then, old stores are reported from a checkout of #188's head.

## Settled during the code review (12-21)

- **What ran during the request.** On a run, the predicates "… ∈ Exec", Exploit and "F_c before the sink" count
  only what ran after the input arrived (http: from the PoC's first request; CLI: the whole run), as #188 already
  does for Args; the tracer records every hit of a sink line up to the cap, not only the first. Exploit holds when
  a sink hit during the request comes before the first effect event. The "… ∉ Exec" and "H_c ∩ Exec = ∅"
  predicates count the whole run, startup included (stricter).
- **A chain point the tracer cannot locate** counts as not executed only where the mutation removes it (CNP: Lib
  is absent; VCNP: the stubbed root cause and its sink lines). Anywhere else it is not measured, and the row
  rejects naming the predicate: a wrong `fq_call` can no longer make VCNIEP's "api_c ∉ Exec" hold.
- **Args = Args(P,x_a)**: the sets of argument vectors of api_c's calls are equal; a run that reached the call cap
  is not measured.
- **Order.** "F_c first entered before the first sink" allows equal times (sink `entry`); Exploit's "after" is
  strict.
- **Ok**: no 5xx except 501, which http.server sends by itself for a method the handler lacks (today's rule).
- **Client** keeps the 2026-11-05 native-load rule (an allowed native load needs an app audit event via Lib).
- **A class with no row** in Table 2 (IMAE, which `check_before_call` / `insert_sanitizer` can build but no paper
  seed declares) is refused before any run, cause `no_row`.

- **Accepted from the code review (12-22)**: the watched-directory effect is timed by the inotify event (fallback
  max(mtime, ctime)), not `st_mtime_ns`, since mtime can lag or be backdated; Blocked_t reads "a site ran" in the
  request window and Err over the whole run; `VEXDS_NONCE` is removed entirely (nothing read it); on Python 3.12+ a
  sink call inside a comprehension is counted on the enclosing line (comprehensions are inlined), a documented
  limit (gone since 12-24: a sink is hit at its call); the sites are today's structural rule (guard `else`, `except ImportError`, stub), one copy, in the tracer;
  `via_lib` uses the distribution's RECORD (#105); Args compares sha256 of the full argument repr, and a shortened
  repr is never used as a literal.

## For the paper (to send Mohannad)

1. Def. run: Exec and Eff carry the time of each occurrence (Reach may use any of them); Args is read at the consumer call c_P (api_c, or M.f
   when transitive) and recorded per chain function.
2. A derived predicate Exploit next to Blocked_t.
3. Table `tab:roles`: the bold cells above.
4. Def. 3.1 defines H_c as calls within F_c: drop that, H_c is a set of calls of E(P) (the vulnerable code is never in P, l.179), reached after F_c, and F_c
   need not contain them (mlflow).
5. A fourth effect kind, a deleted file (`file_delete`).

## See also
- [[2026-12-17-fixed-run-audit]] - the audit this PR keeps and re-expresses
- [[vdyn-attribution-f4-f5]] - the 2026-10-07 draft (effect with Lib on the stack, a nonce) this grows from
