---
title: V_dyn attribution - who caused the effect (F5), and who to blame when there is none (F4)
type: suggestion
status: draft
sources: [../decisions/2026-10-07-alignment-code-pass.md, ../decisions/2026-09-30-synth-targets.md, ../../src/vexds/verify/dyn.py, ../../src/vexds/verify/probes/generic.py, ../../src/vexds/build/run.py]
updated: 2026-10-07
updated_by: claude
---

Design note for follow-ups F4 and F5 of the alignment review (handoff
`2026-10-01-align-with-cathrine.md`). Not implemented: the code pass records the design only
(question Q3 of `handoff/2026-10-07-code-pass.md`).

## The two problems

**F5. `library_reach` proves the function was entered, not that the dangerous path ran.** In the
2026-10-04 transitive run it read *true* on every failed attempt: ai-prompter's `render()` ran on
an empty template (the wrapper passed the wrong keyword), terminal-controller's async
`execute_command` was entered only to build a coroutine that was never awaited. With
`require_library_reach` now true by default (P5), a weak signal decides more verdicts.

**F4. The retry loop blames the PoC for app defects.** `build/run.blame` returns the PoC whenever
V_spec, V_stat, `runnable` and `poc_client` pass but no effect appears. All 30 failed transitive
attempts were blamed on the PoC, so the loop regenerated three correct PoCs per broken wrapper.

## What V_dyn already has

- The **app audit** (`_COVERAGE_RUNNER`, `dyn.py:300-330`) hooks the app's process and records
  `subprocess.Popen`, `os.system`, `os.exec*`, `pickle.find_class`, `socket.connect`.
  Supporting only today.
- **Coverage** of the library's files, used by `library_reach`.
- **`VEXDS_NONCE`**: a fresh per-run nonce the PoC receives in its environment. Nothing uses it
  since the payload-token substitution was removed in phase C.

## Proposal for F5: the effect happened while library code was on the stack

At the moment the app performs the effect's primitive, look at the Python stack:

| Witness / class | Primitive the audit hook sees |
|---|---|
| filesystem, command injection | `subprocess.Popen` / `os.system` / `os.posix_spawn` |
| filesystem, deserialization | `pickle.find_class` or the spawn its gadget makes |
| filesystem, template injection | the spawn or the `open(..., "w")` the rendered code makes |
| ssrf_canary | `socket.connect` to the canary port |

In the existing hook, for those events only, walk `sys._getframe()` and record whether a frame
whose file matches `library_reach_file` is on the stack (and which function). New reading
`effect_from_library`: true when at least one effect primitive fired with library code on the
stack. It is what F5 asks for: not "the function was entered" but "the dangerous action ran
inside the library". It needs no per-seed data beyond `library_reach_file`, and the hook
already exists (one `open` event for writes would have to be added, filtered to the watched
directory).

Cost: a stack walk per flagged event (rare events; the hook already filters). Risk: a library
that hands the work to a thread or a subprocess loses its frames; the spawn itself is still seen
with the library on the stack, which covers the paper's seeds.

Role: start as `supporting` beside `library_reach`, compare on the 3-seed rebuild, then make it
the attribution probe where `require_library_reach` is set.

## Proposal for F4: did the attacker's input reach the library?

When no effect appears, the question is whether the PoC's input reached the sink. If it did and
nothing happened, the payload is wrong (the PoC's fault). If it never got there, the app is wrong.

1. The PoC prompt asks the script to put `VEXDS_NONCE` (read from its environment) inside the
   attacker-controlled part of its payload, e.g. as part of the command, template text or
   pickled string. One shared POC rule; a payload that carries it is still a valid exploit.
2. The coverage runner records, for calls into `library_reach_function`, whether the nonce
   appears in the repr of any argument (a `sys.setprofile` call hook, limited to the library file).
3. `blame`: no effect, nonce reached the library function -> PoC; nonce never reached it -> app;
   no nonce in the payload at all -> PoC (it ignored the rule).

The transitive failures would then be blamed correctly: ai-prompter's wrapper passed the input
under a keyword `**kwargs` swallowed, so the nonce never reached `render`'s template; the
terminal-controller coroutine was never run, so no call with the nonce happened.

## Open questions

- F5: per-class primitive table, or "any audited primitive with library code on the stack"
  (simpler, slightly weaker)?
- F4: the nonce rule changes the PoC prompt (one rule, a version bump under P11). Acceptable?
- Order: F5 first (it also strengthens the affected verdict), F4 after, both before the paper
  numbers of step 10, or after?
