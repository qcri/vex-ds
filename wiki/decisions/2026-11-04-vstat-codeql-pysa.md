---
title: V_stat runs CodeQL and Pysa; at least one must follow the label
type: decision
status: draft
sources: [../../src/vexds/verify/stat.py, ../../src/vexds/verify/stat_pysa.py, ../../src/vexds/resources/rules/pysa/sources.pysa, ../raw/2026-11-04-vstat-pysa-joern/README.md]
updated: 2026-11-04
updated_by: claude
---

Decided by Jawed on 2026-11-04 (#78): V_stat asks one question, reachability, with two engines,
CodeQL and Pysa. Joern (CodeBadger) was the other candidate and is not used. Draft until Mohannad and
Cathrine have reviewed it on the PR.

## Why Pysa, not Joern

On the 42 samples of 2026-11-01 they score alike (Joern 31, Pysa 30, CodeQL 40), but CodeBadger's Joern
query matches sources and sinks by short call name: `json.load(body)` counts as a path to `yaml.load`,
and `from yaml import load as parse_config` hides the sink. Pysa resolves the call's real target, as
CodeQL does. Evidence: [raw/2026-11-04-vstat-pysa-joern](../raw/2026-11-04-vstat-pysa-joern/README.md).

## The rule

V_stat passes when **at least one** engine gives the verdict the label expects: a path for an affected
parent, no path for a not_affected mutant. component_not_present expects a path (the library leaves the
image, the app keeps its call), and so does VCNP's call-kept case. Both verdicts and whether they agree
are recorded in the result (`raw`: `codeql_ok`, `pysa_issues`, `pysa_ok`, `engines_agree`). A Pysa run
with no verdict (pyre missing, a failure, a timeout, or a sink query that matched nothing) never decides.

| sample | label expects | CodeQL | Pysa | V_stat |
|---|---|---|---|---|
| affected parent | path | path | path | pass |
| dead guard `if False:` | no path | no path | path | pass, disagreement recorded |
| constant argument | no path | no path | no path | pass |
| CNP | path | path | no path | pass, disagreement recorded |

Consequence: the second engine can only add samples. It cannot hold back a mutant CodeQL already calls
"no path", so the recorded disagreements are what to read for wrong labels. This replaces the 10-29
decision rule in #78, which moved a second engine into V_stat only if it caught such a wrong label.

## What each engine is given

| | the same for every seed | per seed (generated) | per sample |
|---|---|---|---|
| CodeQL | `VstatTaint.ql` (direct) / `boundary.ql` (transitive), `RemoteFlowSource` | `seedSink` = `fq_call` | database over app.py (+ M + the closure, transitive) |
| Pysa | `taint.config`, `sources.pysa` (`http.server` rfile, Flask's `request`) | `seed.pysa`: the sink query on `fq_call` (and where it is defined), the Xi_cwe sanitizers | app.py (+ local packages M, transitive); search path = the installed packages it imports |

Seeds on the `semgrep` and `codeql` engines both run this pair; `bandit` (the pyyaml CLI fixtures) is
unchanged. The Semgrep presence check is gone from V_stat (#78 point 3).

## Open

- Pysa leaves the re-labeler list for samples built this way (`relabel/independence.py` still lists it).
  Whether independent re-labeling stays is a separate question.
- Pysa's sources cover `http.server` and Flask. A FastAPI, Starlette or Django app gets no Pysa source,
  so its parents rest on CodeQL alone.
- The gate keyword of a gated sink (`yacc.yacc(picklefile=...)`) was in the Semgrep pattern; neither
  engine checks it yet (#78's template has it as a slot).
