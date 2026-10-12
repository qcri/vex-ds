---
title: VCNIEP mutation (vulnerable_code_not_in_execute_path): a dead guard or a dead function
type: concept
status: draft
sources: [../../src/vexds/build/mutate.py, ../../src/vexds/verify/spec.py, ../../datasets/paper10-direct/pyyaml-cve-2020-14343/]
updated: 2026-10-12
updated_by: claude
---

**Question:** can the app ever reach the vulnerable code? The VCNIEP mutant keeps the vulnerable call
in the app's code but puts it where no execution can reach it. Two forms (decided 2026-10-12, Jawed):
a **dead guard** and a **dead function**. Each applicable form is its own sample. Part of [[mutations]].

## Form 1: dead guard, with the names bound
The statement holding the call goes under a statically false condition, and every name it assigns
gets a value in the `else`, so the lines after it still work:
```python
if False:
    result = yaml.load(body, Loader=yaml.Loader)
else:
    result = None
```
Today's `_apply_dead_guard` (`build/mutate.py:390-465`) has no `else`: in `paper10-direct`, 7 of 10
dead-guard mutants raise `NameError` on every request (ai-prompter, banks, giskard-agents, pyjwt,
pyyaml, terminal-controller, utcp-cli; checked 2026-10-12 with an AST scan of the committed mutants).

Evidence: every call to the sink is dominated by a constant-false predicate (V_spec today,
`verify/spec.py` VCNIEP branch).

## Form 2: dead function (the "dummy function")
The vulnerable call moves into a function defined in `app.py` that nothing calls; the route uses a
stub, so the feature is off but the code is still shipped:
```python
def _legacy_parse(body):                       # defined, never called
    return yaml.load(body, Loader=yaml.Loader)

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/parse':
            result = None                       # stub: the feature is off
            ...
```
Evidence: no call path from any entry point (the HTTP handler, `main`, module top level) reaches the
function in the app's call graph; the sink call exists only inside it. A different kind of evidence
from form 1 (call graph vs constant condition), so a tool cannot pass with one pattern.

## What "the vulnerable code" means
The part the CVE's fix changes, recorded per seed, not the API name (Mohannad on #16): `yaml.safe_load`
calls `yaml.load` internally, so "the app never calls `yaml.load`" is not the criterion; "the app
never reaches the FullConstructor registrations" is. Both forms keep the sink call itself unreachable,
so they satisfy either reading.

## Paper seeds
Both forms apply to all 10 (the sink call is a statement inside a request handler in every paper app).
Form 1 needs the `else` fix; form 2 is not built.

## Dropped (2026-10-12)
- **Safe-API swap** (today's `_apply_remove`, labelled VCNP): a drop-in for the app's call exists for
  only pyyaml (`yaml.safe_load`) and ply (drop `picklefile=`); the other 8 swaps crash or return
  nothing. "Drop-in" in #29's harvester means inside the library (banks' `SandboxedEnvironment` is the
  2.4.2 fix), which is not a replacement for the app's `Prompt(body).text()`. #38's relabel becomes
  "retire the swap".
- **Module never imported:** same evidence as the dead function, but needs multi-file apps.

## To do
- [ ] `_apply_dead_guard`: bind the guarded statement's targets in an `else` (`None`, or a
      type-appropriate empty value), including tuple targets and `with ... as x`.
- [ ] New transformer: the dead function (extract the statement into a module-level function, replace
      it with a stub assignment of the same names).
- [ ] V_spec for form 2: no reachable caller in the app's call graph.
- [ ] Benign-response check on both forms.
- [ ] Retire `_apply_remove` and its `vcnp_*` seed entries with Cathrine (#38).

## See also
- [[mutations]] - shared rules and the summary tables
- [[mutation-vcca]] - where the code still runs but gets no attacker data
