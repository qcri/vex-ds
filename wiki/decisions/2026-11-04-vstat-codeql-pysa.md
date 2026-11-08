---
title: V_stat runs CodeQL and Pysa; either finds a path, CodeQL decides "no path"
type: decision
status: draft
sources: [../../src/vexds/verify/stat.py, ../../src/vexds/verify/stat_pysa.py, ../../src/vexds/resources/rules/pysa/sources.pysa, ../raw/2026-11-04-vstat-pysa-joern/README.md]
updated: 2026-11-05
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

The rule is asymmetric (changed 2026-11-05, after the review of #103):
- **A path is expected** (an affected parent; component_not_present, where the library leaves the image
  and the app keeps its call; VCNP's call-kept case): V_stat passes when **either** engine finds one.
- **No path is expected** (the other not_affected mutants): **CodeQL decides** when it gives a verdict.
  Pysa's "no path" counts only when CodeQL gave none (it failed or timed out).

Why: Pysa's "no path" is cheap. It also comes from a call Pysa lost (`try: import yaml / except
ImportError: yaml = None`, which LLMs often write) or a source it does not model (a FastAPI app). Under
the first rule (at least one engine follows the label), such a mutant passed V_stat even when CodeQL found
the path. On the 42 samples Pysa never rescued a sample CodeQL got wrong, so the change costs nothing
there.

Both verdicts and whether they agree are stored: `raw` (`n_taint`, `codeql_ok`, `pysa_issues`,
`pysa_ok`, `engines_agree`) crosses the container hop and goes into the DB evidence (`v_stat.engines`)
and the witness (`v_stat_alerts[].engines`). `engines_agree` is set only when both engines gave a verdict.
An engine with no verdict never decides: for Pysa that is pyre missing or unable to start, a non-zero exit,
output that is not a list of issues, a timeout, or a sink query that matched nothing.

| sample | label expects | CodeQL | Pysa | V_stat |
|---|---|---|---|---|
| affected parent | path | path | path | pass |
| dead guard `if False:` | no path | no path | path | pass, disagreement recorded |
| constant argument | no path | no path | no path | pass |
| CNP | path | path | no path | pass, disagreement recorded |
| a missed call behind a guarded import | no path | path | no path | **refused**, CodeQL's path holds it back |
| any mutant, CodeQL timed out | no path | none | no path | pass, Pysa decides |

Consequence: for parents the second engine can only add samples; for mutants it can only stand in when
CodeQL has no verdict. The recorded disagreements are what to read for wrong labels. This replaces the
10-29 decision rule in #78, which moved a second engine into V_stat only if it caught such a wrong label.

## What each engine is given

| | the same for every seed | per seed (generated) | per sample |
|---|---|---|---|
| CodeQL | the c.loc-boundary query (`verify/boundary.py`), `RemoteFlowSource`; direct seeds add three steps (below) | the sink, inline: `translate_sink(module, fq_call)` | database over app.py (+ M + the closure, transitive) |
| Pysa | `taint.config`, `sources.pysa` (`http.server` rfile, path and headers; Flask's `request`) | `seed.pysa`: the sink query on `fq_call` (and where it is defined), the Xi_cwe sanitizers | app.py (+ local packages M, transitive); search path = the installed packages it imports |

**Direct seeds use the boundary query too** (2026-11-05, #103 review). `VstatTaint.ql` read a dotted
sink as `module.member`, so `Prompt.text`, `Prompter.render`, `ChatWorkflow.chat`, `LabelModel.load`
and `yacc.yacc` (via `from ply import yacc`) matched nothing: 6 of the 10 paper10 direct parents had no
CodeQL path (4/10 passed). A direct seed's database is app.py alone, with no library code to follow,
so its query adds three things: the receiver of a sink method is a sink (`Prompt(body).text()` takes
no argument), taint passes through a call into the seed's library (arguments to result), and data
written to a temp file taints that file's path (`mkstemp`, `write(raw)`, `LabelModel().load(tmp_path)`:
monai, ply, snorkel). On the paper10-direct programs, run in the harness image:

| | parents with a path | not_affected mutants with a path |
|---|---|---|
| `VstatTaint.ql` (before) | 4 / 10 | |
| boundary sink alone | 5 / 10 | |
| boundary + the three direct steps | **10 / 10** | **0 / 84** (VCCA, VCNIEP and VCNP, obfuscated ones included) |

Transitive seeds' queries are byte-identical to before. Evidence:
[raw/2026-11-05-vstat-direct-sink](../raw/2026-11-05-vstat-direct-sink/README.md).

Pysa runs under the verify container's user (checked 2026-11-05 on this branch's harness image with
`isolation_args`' flags: host uid 1000, which has no passwd entry there, `--read-only`, `HOME=/tmp`,
`USER=vexds`, `--cap-drop ALL`, no network): it finds the path of a tainted `yaml.load`. `USER` and
`LOGNAME`, which every container gets, are enough for pyre.

Seeds on the `semgrep` and `codeql` engines both run this pair; `bandit` (the pyyaml CLI fixtures) is
unchanged. The Semgrep presence check is gone from V_stat (#78 point 3).

## Open

- Re-labeling: since 2026-11-05 `run_tool` refuses a Pysa or CodeQL rater on a sample whose verdict
  rule is `codeql+pysa:*` and allows Semgrep/OpenGrep there; samples built before #78 keep the old
  rule. `relabel/independence.py` says the same. So samples built after #78 have no disjoint static
  re-labeler for the transitive cohort (Semgrep CE cannot trace cross-file taint). Whether
  independent re-labeling stays is a separate question.
- Pysa's sources cover `http.server` and Flask. A FastAPI, Starlette or Django app gets no Pysa source,
  so its parents rest on CodeQL alone (its mutants already do, under the rule above).
- The gate keyword of a gated sink (`yacc.yacc(picklefile=...)`) was in the Semgrep pattern; neither
  engine checks it yet (#78's template has it as a slot).
