---
title: Feature-off mutations raise a deliberate error; the verifier accepts it only where it was raised
type: decision
status: stable
sources: [../sources/2026-10-21-vcnp-target-test.md, ../../src/vexds/build/mutate.py, ../../src/vexds/verify/dyn.py]
updated: 2026-10-25
updated_by: claude
---

**Decision (Jawed, 2026-10-21).** The mutations that turn the app's feature off now fail on purpose,
with one neutral error:
- dead guard (VCNIEP);
- CNP (`uninstall_from_image`);
- VCNP (the renamed dummy on fq_call, see [[mutation-vcnp]]).

The verifier accepts that error only when it comes from the line the mutation wrote. The mutations
that keep the feature working are unchanged: VCCA, and IMAE when it is built.

**Why.** Today the dead guard and CNP bind the skipped call's result to an `_UNSET = object()`
placeholder. The app then carries on and fails by accident:
- `200 <object object at …>` (pyyaml);
- `'object' object has no attribute 'encode'` (ai-prompter, banks);
- or it claims a success it did not have: snorkel answers `200 Model loaded successfully` with
  nothing loaded.

The checks (#42's `benign_handled` plus the `_UNSET` error texts) can only recognise these failures
by their text. And `benign_handled` sees only crashes the app does not catch, which is the case
Mohannad reopened #49 for: a mutant that catches its own crash and answers 500 is admitted. A
deliberate error, identified by where it was raised, removes both problems.

## The two groups
| Group | Mutations | Harmless request |
|---|---|---|
| Feature off | dead guard (VCNIEP), CNP, VCNP | answers with the deliberate error (500, or no answer if the app does not catch it) |
| Feature on | VCCA (built), IMAE (parked) | must work like the parent: `benign_handled` now, plus HTTP status codes (#49 point 1) |

## The raise (the same line for all three)
```python
raise NotImplementedError("feature disabled")
```
- **Dead guard:** `if False: <the sink's statement>` / `else: raise NotImplementedError(...)`, for
  every guarded statement, whether or not it binds a name.
- **CNP:** `if <name> is not None: <statement>` / `else: raise NotImplementedError(...)`.
- **VCNP:** the whole body of the renamed def in the library ([[mutation-vcnp]], built in PR #57 on 2026-10-22).
- Neutral on purpose: no class or message that names the mutation. It is told apart by its
  location, not by its type.

## The check (the same for all three)
| Run | Question | Must be |
|---|---|---|
| PoC run | effect happened? | no |
| PoC run | did the raise line run? (coverage) | yes: the attack reached the point where the feature is off |
| PoC run | was any uncaught crash raised somewhere other than the raise line? | no (since 2026-10-22, Jawed: the same rule as the harmless run) |
| harmless run | did the raise line run? (coverage) | yes |
| harmless run | was any uncaught crash raised somewhere other than the raise line? | no |

- **VCNP dummies deeper than the app's call (2026-10-25,
  [[2026-10-25-vcnp-vulnerable-functions]]).** When no dummy is fq_call's own def, a harmless run
  that did not reach them passes if nothing failed at all (the mutant answers like the parent).
- **Unmeasured rejects (2026-10-22, #57 review, point 5).** For these three mutations a harmless run
  that measured nothing (no connection, no trace, a PoC without `--benign`) rejects the mutant; it
  used to be dropped, so the PoC run alone could admit it. Other harmless readings still abstain.
- **Crashes in threads** the app started are recorded too (`threading.excepthook`, 2026-10-22).

- **Where an uncaught crash comes from.** The runner's crash hook records `(type, file, line)`, read
  from the traceback's innermost frame, not only the type name as before. A `NotImplementedError`
  from anywhere else (a library's abstract method, the app's own code) has another `(file, line)`
  and is rejected.
- **The app catching our error is fine.** The line still ran (coverage), and nothing uncaught is
  left. The answer's text and status are not read.
- **Finding the raise line.** The runner parses the program it is actually running, so obfuscated
  copies and replays need no stored line numbers:
  - in `app.py`, the `else:` of an `if False:` (dead guard) or of an `if <name> is not None:` (CNP)
    whose body is exactly that raise; for a transitive seed also in the wrapper M, where its
    mutations put the guard (`VEXDS_FEATURE_OFF_FILES`, located as V_spec locates it; 2026-10-22,
    #57 review, point 1: every transitive dead-guard and CNP mutant was rejected before);
  - in the library (VCNP), `harness.json` names the file and the function (`vcnp`, passed to the
    runner as `VEXDS_FEATURE_OFF_DEFS`),
    because a body that only raises `NotImplementedError` is common in real libraries (abstract
    methods).

## Rules that follow
- **A sink call at module level (it runs at startup) is refused** for the dead guard and CNP, with
  the reason. The raise would kill the app on start. Only ply's app did this, and ply is dropped.
  Recorded for #8.
- **CLI apps.** A non-zero exit is accepted when every uncaught crash was raised at the raise line.
  No paper seed is a CLI app; covered by a unit test.

## What this replaces
- `_UNSET` (`SENTINEL_NAME`, the `else_value` of `_GuardCallsOnAbsence`, the `= object()` line), in PR #57.
- `SENTINEL_ERRORS` and the `_UNSET` text check in `benign_handled` (`verify/probes/rerun.py`, on
  main since #42).
- #49 point 3's "refuse to guard a statement whose result is read later": no longer needed, because
  nothing after the raise runs. Dead-guard mutants that were rejected for this (pyyaml, ai-prompter,
  banks, 2026-10-20) become possible again.
- For VCNP: the `VexdsVcnpRemoved` class and its message, the runner's search for it, and the
  `vcnp_dummy_reached` / `vcnp_handled` probes (replaced by the `feature_off_*` probes, 2026-10-22).

## Result on the 4 admitted parents (2026-10-21)
The parents are pyyaml, banks, ai-prompter and snorkel, from the 2026-10-20 builds. The run used
the pipeline's own `apply_mutation` and `verify`, with the harmless run and the parent's answer.

| Seed | Dead guard | CNP |
|---|---|---|
| pyyaml | admitted | admitted |
| banks | admitted | admitted |
| ai-prompter | admitted | admitted |
| snorkel | admitted (answer `500 Error: feature disabled`) | admitted |

- In each mutant, the PoC had no effect, the raise was reached in both runs, there was no foreign
  error, and for CNP `component_absent` held.
- Under `_UNSET` (2026-10-20), the pyyaml, ai-prompter and banks dead guards were rejected as broken.
- **The first run caught a real CNP bug.** CNP guarded only the sink's line, so in banks,
  ai-prompter and snorkel the line before it (`p = Prompt(body)`) called the uninstalled library as
  `None`. The app caught the crash and answered 500, and the raise never ran.
  - The new check rejected those mutants. The old one would have admitted them (#49's case).
  - Fixed: CNP now guards every line that uses the guarded import, as its docstring said.
- `make test-slow` on fresh images: 1326 passed, 4 skipped.
- Outputs (git-ignored): `results/feature-off-2026-10-21-r2/` (after the CNP fix) and
  `results/feature-off-2026-10-21/` (before).

### With VCNP (2026-10-22)
The same 4 parents, with all three feature-off forms: **12 of 12 admitted**
(`results/feature-off-2026-10-22-r3/`, git-ignored).
- **In every mutant:** the PoC had no effect, the raise was reached in both runs, and there was no
  foreign error.
- **VCNP's V_spec** ran library-first in the container, e.g. "library: `Prompt.text` renamed to
  `Prompt.text_v2`, `Prompt.text_v2` is a dummy; app: 1 call(s) to `Prompt.text_v2`".
- **Both build paths** produce VCNP mutants: `vexds build` (`build/run.py`) and `vexds run`
  (`cli._run_pipeline`).
- **`make test-slow` on fresh images:** 1335 passed, 4 skipped.

## Agreement
This changes #49's definition ("a complete response that is not a server error") for feature-off
mutants. It is proposed on #49 to Mohannad and Cathrine, and is not merged before they agree.

## See also
- [[mutation-vcniep]], [[mutation-cnp]], [[mutation-vcnp]], [[mutations]]
- [[2026-10-21-vcnp-target-test]]: the test that led here
