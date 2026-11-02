---
title: Labelling a real-world case: one test per question, in a fixed order
type: suggestion
status: draft
sources: [transitive-crawl.md, ../sources/2026-10-14-transitive-pilot-ply.md, ../sources/2026-10-15-transitive-pilot-torch.md, ../sources/2026-10-15-transitive-pilot-weasyprint.md, ../sources/2026-10-15-transitive-pilot-pyyaml.md]
updated: 2026-10-21
updated_by: claude
---

How a real app P, reaching a vulnerable library L through a package M (or directly), gets its VEX
label: by a fixed sequence of questions, each answered by a named test, never by reading code and
judging. Proposed by Cathrine and Claude, 2026-10-21, for the transitive crawl
([[transitive-crawl]], stage 5) and Jawed's layered CodeQL (stage 4); not yet agreed with the team.

## Before the procedure
Only maintained projects are labelled. The rule (Mohannad, #65, 2026-11-02; it replaced the stars bar proposed on
#23 on 10-21): a commit on the default branch within 183 days, 5+ commits in 12 months not made by bots, not
archived, not a fork; stars are recorded, not required. An unmaintained project is discarded, whatever its label
would be. Until step 6 passes, a case that passed steps 1-5 is an **`affected` candidate**, not `affected`.

## The procedure
Ask in order; the first "no" gives the label.

| # | Question | Test | Tool | Label on "no" |
|---|---|---|---|---|
| 1 | Is L installed? | install the app as locked in a container; list what is installed | SBOM (Syft, pipdeptree) | CNP |
| 2 | Is the vulnerable code in the installed L? | the functions the advisory's fix changes, compared with the same version's PyPI release | file hash, function body diff | VCNP |
| 3 | Can it run in this app? | static: a path from an app entry point through M's public function to L's; dynamic: ordinary requests to every route, tracing whether L's function is entered, or whether the call to it is reached and a check right before it stops it (see the IMAE rule) | CodeQL by layers; a call trace (`sys.setprofile`) | VCNIEP |
| 4 | Does an attacker control its input? | marker test: the same request twice, a different harmless marker in each input field; record the argument L's function receives (or, when a check stops the call, the argument at that call site) | the trace, recording arguments | VCCA |
| 5 | Is there no check that stops it? | the input reaches M, a check runs, and L's function is not entered | the trace | IMAE |
| 6 | Otherwise | a PoC that fires in vex-ds (Mohannad's rule, #23) | V_dyn | `affected` |

## Rules
- **VCNP vs VCNIEP is one question: is the code in the installed files?** VCNP is checked on the
  files (a backported fix under the same version, a vendored copy without the function); VCNIEP on
  what runs. A lock pinning an affected version normally has the code, so the crawl rarely finds VCNP.
- **VCNIEP needs both "no static path" and "never entered".** A trace alone may have missed the
  request that reaches it; a static "no path" alone is what CodeQL gets wrong across packages
  (Jawed, 2026-10-21). A static path that no run reaches is **unknown**.
- **VCCA vs affected is decided by the argument, not by whether user input exists.** If the value
  L's function receives is the same whatever the input (a constant, the app's own file), it is VCCA:
  ply's `pickle.load` reads abjad's own cache file, whatever the request says. If the marker shows up
  in it, it is a candidate `affected`. The marker also survives a file in between (written, then
  read), which static taint loses.
- **IMAE vs VCNIEP:** in IMAE the path is reachable and a check on the input or the environment
  blocks it (transformers 4.52's `check_torch_load_is_safe` on LocalAI); in VCNIEP nothing reaches it.
  A check that stops the call means L's function is never entered, so steps 3 and 4 cannot wait for
  that: they use the call site instead. Step 3 passes when the trace reaches the line that would
  call L and the check runs there; step 4 records the argument at that line; step 5 then gives IMAE
  (#65 review). Only a path on which nothing, not even the check, is reached stays VCNIEP or unknown.
  A runtime patch that disables the code (`pyarrow-hotfix`) is IMAE, not VCNP: the code is present.
- **Configuration decides some cases.** python-multipart's bug runs only with `UPLOAD_KEEP_FILENAME`;
  hard-coded off is VCNIEP, read from the environment is unknown (it depends on the deployment).
- **"No M calls it" (stage 2b) is a VCNIEP candidate, not a label:** the app may import L itself
  without declaring it, or load it dynamically.
- **Unknown is a result.** Each label is stored with the test that decided it, its trace or diff, and
  what was not covered (routes not exercised).

## The pilots under this procedure
| Case | Label | Deciding test |
|---|---|---|
| SAP invoice validation -> WeasyPrint 60.2 -> fontTools 4.40 | VCNIEP | 3: no call into `fontTools/subset/svg.py` (2026-10-18 run) |
| whispers -> PyYAML | VCNIEP (M only) | 3: M calls only `safe_load`; no app found |
| peddie-hacks-2024 -> abjad -> ply | VCCA | 4: `pickle.load` runs on abjad's own cache file in every request (trace, 2026-10-14); marker test not yet run |
| LocalAI -> transformers 4.52 -> torch | IMAE | 5: `check_torch_load_is_safe` raises, `torch.load` never called (2026-10-18 run) |
| RWS, resume-analysis -> transformers -> torch | `affected` candidates | 6 not done (disclosure, #23) |

## Matches the mutations
The synthetic samples draw the same lines: VCNP's dummy function removes the code from the image,
VCNIEP's dead guard keeps it and never calls it, VCCA's `constant_arg` replaces the argument with the
value the benign run passed (the same idea as the marker test).

## See also
- [[transitive-crawl]] - stages 4 (CodeQL, Jawed) and 5 (the run) that apply this
- [[vdyn-attribution-f4-f5]] - F4, whether the PoC's nonce reached the library: the marker test's idea on the affected side
- [[2026-10-14-transitive-pilot-ply]], [[2026-10-15-transitive-pilot-torch]], [[2026-10-15-transitive-pilot-weasyprint]]
