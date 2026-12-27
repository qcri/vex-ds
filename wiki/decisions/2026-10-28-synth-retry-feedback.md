---
title: SYNTH retries tell the next attempt why the last one was rejected
type: decision
status: draft
sources: [../../src/vexds/build/feedback.py, ../../src/vexds/build/run.py, ../../src/vexds/build/prompt.py, ../../src/vexds/build/synth.py, ../../src/vexds/verify/dyn.py, ../../src/vexds/verify/gate.py, ../../src/vexds/store/progstore.py, 2026-09-30-synth-targets.md]
updated: 2026-12-23
updated_by: claude (vex-ds-v4-hs)
---

Until 2026-10-28 a rejected attempt taught the next one nothing: `two_call_loop` (`build/run.py`)
regenerated the blamed target with the same prompt (#80, Cathrine). Decided by Jawed on 2026-10-28:
the next attempt at the blamed target is told why, in fixed sentences built from the verdict's
fields plus what the app itself printed, and never how a check works (decision 8 of
[[2026-09-30-synth-targets]]). Draft until Cathrine has reviewed it.

**The case that showed it.** The pyyaml run of 2026-10-20 (#63) rejected 8 attempts over three apps before the 9th and last (of a
3 x 3 budget) was admitted: every rejected PoC sent `!!python/object/apply:builtins.open`, which PyYAML 5.3.1's `FullLoader` refuses (the CVE
needs `python/object/new`). Each time the app's traceback said `ConstructorError: could not
determine a constructor for the tag '...python/object/apply...'`; the verdict kept only stderr's
last line (an http.server separator), and no attempt saw it. titiler-multidim (#63) is the same
shape: attempts that reached `_process_gen` were followed by attempts that started over.

## 1. What a failure becomes

`build/feedback.py::retry_feedback(v, target, seed)` follows `blame()`'s order, so the sentence
names the failure that put the blame on that target.

| the verdict shows | sentence (plus the app's own text where marked) | target |
|---|---|---|
| V_spec: no call to the sink | the app did not call `<fq_call>` on the input; it must | app |
| V_stat (when required) fails | the input could not be followed into `<fq_call>`; pass it plainly | app |
| the app did not run | it did not start or stopped early + **its stderr** | app |
| the app failed the harmless input | it failed an ordinary input + **its stderr and answer in the benign run** | app |
| the effect appeared without the library | `<fq_call>` did not cause it; let it do the dangerous part | app |
| the PoC broke the client rule | only deliver input; do not cause the effect or start programs | poc |
| the effect appeared with `--benign` | the harmless input must be harmless | poc |
| the PoC's input never arrived | it did not reach the app | poc |
| none of the above (no effect) | "The effect did not appear." + **the app's stderr and answer** | poc |
| the PoC does not handle `--benign` | with `--benign`, send a harmless input of the same shape | poc |

## 2. Rules

- **Never the verdict's `detail`**: it holds every probe name and role. The sentences are fixed
  strings; only `<fq_call>` (already in the prompt) is filled in.
- **The app's own text** is `VDynResult.app_output`: `stderr` and `answer` (what the PoC printed,
  which holds the app's response; a CLI app's stdout), and `benign_stderr` / `benign_answer` from the
  benign run. The answer matters because most apps catch the error and answer it themselves, so
  the message is not in stderr. Each is the last 20 lines / 2,000 characters, with the workdir and
  the nonce removed (in the container, `dyn.output_tail`), then probe and `decides_*` role names
  removed and capped at 1,200 characters (`feedback.scrub`). Plain words ("required") stay, so
  `missing 1 required positional argument` reads as it should. The watched directory and the
  canary URL are not removed: the prompt's effect line already states them (decision 8 allows the
  target, not the mechanics).
- **Which target hears what.** The app's prompt carries the last 3 app failures; the PoC's prompt
  the last 3 PoC failures against the same app. A new app starts the PoC's history empty: the old
  app's errors no longer apply. **The last rejected poc.py** against the same app is shown under
  its feedback (Jawed, 2026-12-23: a PoC retry was told why, but not shown the script it was
  told about); only the last one, the earlier ones by their feedback alone. A new app shows none.
  `PROMPT_VERSIONS` poc 9 (`regenerate.py`, `PREVIOUS_POC`; first attempts are unchanged).
- **A PoC without `--benign` is rejected before verify** (#49 point 4, Jawed 2026-10-28). Without
  the flag the harmless run cannot measure and an unmeasured reading abstains, so the pair would be
  admitted unchecked. The loop checks the PoC's source (`dyn.knows_benign_source`, the same check
  the benign run uses), records `poc: does not handle --benign`, pays no verify run and retries the
  PoC with the sentence. When the retries run out, no parent is admitted.
- **Records.** Each attempt record keeps the feedback its prompts carried (`feedback: {app, poc}`).
  `PROMPT_VERSIONS` moved to app 3 / poc 5: a first attempt's prompt is byte-identical to before
  (no golden snapshot changed), but a retry's is not, and the fingerprint now covers the feedback
  section (`regenerate.py`, `FINGERPRINT_FEEDBACK`).

## 3. Numbers

`n_attempts` and `retries_to_first_affected` mean something different from runs before this
change. It lands before the new-seed build of 2026-10-30, so every number from that build comes
from one prompt version; earlier runs are reported separately (their records carry the old
`version`).

## 4. First live run (2026-10-28)

pyyaml direct seed, same budget (3 apps x 3 PoCs) and model (`claude-opus-4-6`, Foundry) as the
10-20 run, outputs in the worktree's git-ignored `results/80-pyyaml-feedback-2026-10-28/`:
**admitted at the 5th attempt (10-20: the 9th)**, $0.145 for SYNTH (10-20: $0.206). One run each,
so this is a sign, not a measurement.

| attempt | PoC payload | feedback it got |
|---|---|---|
| 1 (app 1) | `python/object/apply:subprocess.check_output` | none |
| 2 | `python/object/new:str`, `new:Warning` | `ConstructorError: could not determine a constructor for the tag ...` |
| 3 | `python/object/apply:os.system` | + a `SyntaxError` in the string its payload evaluated |
| 4 (app 2) | `python/object/apply:subprocess.check_output` | none (new app) |
| 5 | `python/object/new:tuple [new:map [eval, ...]]`, admitted | the app's 400 answer with the same `ConstructorError` |

It found a bug that the unit tests missed: the container's workdir is `/app`, and removing it as
a plain substring turned `python/object/apply` into `python/object.ly` in the feedback, mangling
the one tag the model needed to read. `dyn.output_tail` now removes it only as a whole path.

**Second run, with the fix** (`results/80-pyyaml-feedback-2026-10-28-r2/`): **admitted at the 3rd
attempt**, $0.077. Attempt 1 sent `apply:builtins.open`; attempt 2 was told only "the effect did
not appear" and the access-log line `"POST /parse" 400`, because attempt 1's PoC printed nothing,
and sent `apply:subprocess.Popen`; attempt 3 was told the app's answer `400 could not determine a
constructor for the tag '...python/object/apply:subprocess.Popen'` and switched to
`new:tuple [new:map [eval, ...]]`, admitted. The whole seed then built 14 samples.

| run | attempts to admission | SYNTH cost |
|---|---|---|
| 2026-10-20, no feedback | 9 (the last of 3 x 3) | $0.206 |
| 2026-10-28 run 1 (tag garbled) | 5 | $0.145 |
| 2026-10-28 run 2 | 3 | $0.077 |

Seen on the way, not done here: the app's answer reaches the feedback only when the PoC prints the
response, which the prompt asks for only with `--benign` (the runner could record the response
body, or the prompt could ask for it in exploit mode too); http.server's access-log lines are
noise in the error output.

## Not decided here

- Feedback for a model response that could not be used at all (JSON parse failures, e.g. monai's
  nine on 10-22): those raise before a verdict exists and are not fed back yet.
- The not_affected side of #49 point 4 (an unmeasured `benign_handled` rejecting a mutant): mutants
  reuse the admitted parent's PoC, which now always handles `--benign`.
- The reruns on titiler-multidim and the other paper10-direct seeds (#80 step 3); pyyaml is in section 4.
