---
title: VCNIEP mutation (vulnerable_code_not_in_execute_path): a dead guard or a dead function
type: concept
status: draft
sources: [../../src/vexds/build/mutate.py, ../../src/vexds/verify/spec.py, ../../datasets/paper10-direct/pyyaml-cve-2020-14343/]
updated: 2026-10-22
updated_by: claude
---

**Question:** can the app ever reach the vulnerable code? The VCNIEP mutant keeps the vulnerable call
in the app's code but puts it where no execution can reach it. Two forms (decided 2026-10-12, Jawed):
a **dead guard** and a **dead function**. Each applicable form is its own sample. Part of [[mutations]].

## Form 1: dead guard (current, 2026-10-21): the `else` raises the feature-off error
```python
if False:
    result = yaml.load(body, Loader=yaml.Loader)
else:
    raise NotImplementedError("feature disabled")
```
Every guarded statement gets that `else`, whether it binds a name or not, so nothing after it runs
on a value that was never computed. The feature is off on purpose, and the verifier accepts the error
only where it was raised: `feature_off_reached` (the PoC run reached the raise) and
`feature_off_handled` (in the harmless run the raise ran and no unhandled error came from anywhere
else). See [[2026-10-21-feature-off-expected-error]]. A sink call outside any function runs at
startup, so the mutation is refused with the reason (ply's app; ply is dropped).
**This replaces** the `_UNSET` placeholder and the `SENTINEL_ERRORS` text check below. It also
replaces option (b) and the "refuse when the result is used later" item: the dead-guard mutants of
banks, ai-prompter and giskard are no longer broken by construction.

**A sink in a compound statement's header (2026-10-22, #57 review, point 6; Jawed):** a sink in an
`if`/`elif`/`while` test, a `for` iterable, a `with` item, an `except` type, a `match` subject, or a
nested `def`'s decorator or default guards the whole statement (`if False: <the whole for loop>
else: raise ...`); the `else:` raises, so nothing the statement binds is read afterwards. At module
level it is refused as before. A check on the mutant refuses it when any sink call is still outside
an `if False:` body (V_spec's own rule), e.g. a `case ... if <sink>` guard.

## History: dead guard with the names bound (2026-10-13 to 10-21)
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

**Built 2026-10-13/14 (option a, Jawed):** `_GuardLocationWithFalse` binds every plain name or
attribute the guarded line assigns (`x = ...`, `a, b = ...`, `self.x: T = ...`, `(y := ...)`) in the
`else`; a line that binds nothing (`model.load(p)`, `d[k] = ...`) gets no `else`. **The value is a
marked sentinel (D4, Jawed 2026-10-14), not `None`:** `_UNSET = object()`, defined once after the
imports (`_UNSET_` if the app already uses the name). It is the common Python idiom for "no value
yet", so it gives a VEX tool reading the mutant no hint, while a misuse fails with an error that
names it: `'object' object has no attribute 'encode'`, `... is not callable`, `object of type
'object' has no len()` (`mutate.SENTINEL_ERRORS`). Printing it (`str(result)`) works. On the 10 paper
apps this removes the NameError everywhere, but the app keeps **running** only where the next lines
do not use the value:

| Works on a benign request | Still fails (the value is used on the next line) |
|---|---|
| pyyaml (`str(None)`), terminal-controller (`if result is not None`), monai, snorkel, ply | banks, ai-prompter (`rendered.encode()`), giskard (`wf._render_messages()`), pyjwt (`client.get_signing_key_from_jwt()`), utcp-cli (`await proc.communicate()`) |

The benign run (decision 22, `benign_handled`) rejects the failing ones **only when the error
escapes the app**. ai-prompter, giskard and pyjwt catch every exception themselves and answer 500 or
200 "Error: ...", so they pass `benign_handled`. With the sentinel, their answer carries
`'object' object has no attribute ...`, which the benign run can match (D4; to wire on
`claude/code-pass`, where the benign-run probes live).

**Option (b), for later: guard the dependent lines too.** Put under `if False:` the sink's line and
every later line of the same block that reads a name it (transitively) binds; give a neutral value
in the `else` only to the names still read after that block, chosen from how they are read
(`.encode()`/`str()` -> `""`, `len()`/`.write()` -> `b""`, an `is not None` test -> `None`), and
refuse the mutant, with the reason, when the use does not say. pyjwt:
```python
if False:
    client = PyJWKClient(jwks_uri)                                   # the sink
    signing_key = client.get_signing_key_from_jwt(DUMMY_TOKEN)        # reads client
    response_body = b'Key fetched: ' + str(signing_key).encode()      # reads signing_key
else:
    response_body = b''                     # still read after the block: len(), wfile.write()
self.send_response(200)                     # reads none of them: stays outside
```
The feature is off and the app answers normally. Not built: it guesses a type for the neutral value,
so it needs the refusal rule and tests on all 10 apps first.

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

**Deferred (Jawed, 2026-10-14): only the dead guard is built for now.** The dead function is still a
good idea (a second kind of evidence, and the natural fix for the 5 seeds whose next line uses the
value), but it needs **a new V_spec check**: today's VCNIEP branch in `verify/spec.py` wants every
sink call under `if False:`, so it would reject this mutant even though it is correct. The check it
needs: find each sink call, find the function that contains it, and require that nothing else in the
app names that function (no call, no use as a value). Conservative: a mention in a dict
(`{"parse": _legacy_parse}`), a callback (`Thread(target=_legacy_parse)`), a decorator
(`@app.route`) or `self._legacy_parse(...)` counts as "could be called" and the mutant is refused.
About 40 lines with the AST plus tests. **Revisit only if needed**, e.g. if option (b) of form 1 is
not enough for those 5 seeds.

## What "the vulnerable code" means
The part the CVE's fix changes, recorded per seed, not the API name (Mohannad on #16): `yaml.safe_load`
calls `yaml.load` internally, so "the app never calls `yaml.load`" is not the criterion; "the app
never reaches the FullConstructor registrations" is. Both forms keep the sink call itself unreachable,
so they satisfy either reading.

## Paper seeds
Both forms apply to all 10 (the sink call is a statement inside a request handler in every paper app).
Form 1 has the `else` (option a): 5 of 10 mutants run on a benign request, 5 need option (b) or form 2;
form 2 is not built.

## Dropped (2026-10-12)
- **Safe-API swap** (today's `_apply_remove`, labelled VCNP): a drop-in for the app's call exists for
  only pyyaml (`yaml.safe_load`) and ply (drop `picklefile=`); the other 8 swaps crash or return
  nothing. "Drop-in" in #29's harvester means inside the library (banks' `SandboxedEnvironment` is the
  2.4.2 fix), which is not a replacement for the app's `Prompt(body).text()`. #38's relabel becomes
  "retire the swap".
- **Module never imported:** same evidence as the dead function, but needs multi-file apps.

## To do
- [x] `_apply_dead_guard`: bind the guarded statement's targets to `None` in an `else` (option a,
      2026-10-13; `tests/unit/test_dead_guard.py`). Not covered: a sink inside a compound statement's
      header (`if (y := yaml.load(b)):`, `with ... as x`) is not guarded at all (unchanged).
- [x] ~~Option (b)~~: not needed since the feature-off raise (2026-10-21).
- [x] The `else:` raises `NotImplementedError("feature disabled")`; `feature_off_*` probes; sink call
      at module level refused (2026-10-21, PR #57; `tests/unit/test_dead_guard.py`, `test_feature_off.py`).
- [x] Errors the app catches itself: the dead guard binds the `_UNSET` sentinel, so a misuse names it
      in the answer (D4, 2026-10-14). **Replaced 2026-10-21 by the feature-off raise.**
- [x] `benign_handled` fails a mutant whose benign answer shows one of `SENTINEL_ERRORS` and the
      parent's does not (C1, PR #42; the list lives in `verify/probes/rerun.py`).
- [x] ~~Later (D4): refuse the mutant at build time when a name bound to the sentinel is
      used as an object afterwards~~ (not needed since 2026-10-21) (`x.attr`, `x()`, `x[...]`, `len(x)`, iteration), with the reason
      recorded: decided before anything runs, and no marker needed at all.
- [ ] (Deferred 2026-10-14, revisit only if needed) New transformer: the dead function (extract the
      statement into a module-level function, replace it with a stub assignment of the same names).
- [ ] (Deferred with it) V_spec for form 2: the sink only inside functions nothing in the app names.
- [ ] Benign-response check on both forms.
- [x] Retire the swap (`_apply_remove`): `retired` in Cathrine's profiles PR #41 (refused, no
      fallback). Its `vcnp_*` seed entries go with the VCNP patch flow.

## See also
- [[mutations]] - shared rules and the summary tables
- [[mutation-vcca]] - where the code still runs but gets no attacker data
