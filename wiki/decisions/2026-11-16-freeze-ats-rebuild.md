---
title: The freeze's ATS entry is rebuilt from the seed at a71381d
type: decision
status: draft
sources: [../../datasets/realworld-transitive/spec/seeds/ats-resume-analyzer-d9700a1-ghsa-wf5f-4jwr-ppcp-transitive/, https://github.com/qcri/vex-ds/pull/130]
updated: 2026-11-16
updated_by: claude (for Cathrine)
---

The November freeze (tag `freeze-2026-11-11`, cef9009) built ATS-Resume-Analyzer with no sample. #130 changes that
seed (only the seed, no framework code), and the freeze dataset's ATS entry is rebuilt from the seed at **a71381d**,
not from the tag. Asked by Jawed on #130 so the freeze stays reproducible; agreed there on 2026-11-16.

## Why the freeze run gave no sample

The freeze run's 8 PoC attempts all failed. The freeze README blames the PoC writing the pickle itself
(`poc_client`). Rerunning the app with an admitted PoC showed three seed problems behind it:

1. **Start-up.** The app answers about 7.3 s after Python starts, without coverage tracing. Under V_dyn's tracing that
   is past the default `start_timeout_seconds` of 8 s, so the harmless (`--benign`) run saw "Server not reachable".
2. **Gemini offline.** `/predict` calls Gemini; with no network the client retries for about 10 minutes, so the
   harmless run timed out.
3. **VCCA stays exploitable.** The VCCA mutant's constant `uploads/resume.pdf` is the path where the PoC's own upload
   lands, so the mutant still ran the pickle (`fs_region: pwned`), as titiler's constant URL did.

## What #130 changes (seed only)

- `verification.yaml`: `start_timeout_seconds: 60`, as for dtale.
- `app/app.py` (deployment glue): `GenerativeModel.generate_content` raises `ConnectionError` at once, as a
  deployment without a route to the API would. The app's own code catches it (`ats/app.py:224`).
- `mutation.yaml`: VCCA skipped, with the reason above.

`git diff cef9009 a71381d -- src configs pyproject.toml` is empty: the framework is the freeze's.

## The rebuild

| | |
|---|---|
| commit | a71381d, dirty 0 (branch `claude/ats-offline-gemini`) |
| where | crimv3srv025, 2026-11-12 14:53 to 15:12, exit 0 |
| command | `vexds build --seeds-dir datasets/realworld-transitive/spec/seeds --seeds ats-resume-analyzer-d9700a1-ghsa-wf5f-4jwr-ppcp-transitive --reuse-app <dir>` |
| app + PoC | `--reuse-app`: the app staged from the seed's `app/`, plus the PoC SYNTH wrote and admitted on 2026-11-06 (attempt 3 of 8, code 4920a60). No new SYNTH call, $0. |
| result | 9 samples: affected 1, not_affected 2 (VCNP, VCNIEP), held_out 6 (6/6 preserved), 0 disagreements, fixed run clean |

The reused PoC is a SYNTH output, not hand-written; it is the same file as that 2026-11-06 build's `shared/poc.py`
(md5 d6da74d5). Re-verified under the new seed, it passes the same gate as any other sample.

## Consequences

- The freeze dataset's realworld-transitive part takes ATS from this rebuild. Its row in the freeze README should
  cite this page, not the tag.
- Anyone reproducing it checks out a71381d (or main after #130), not `freeze-2026-11-11`, for this one seed.
- ATS is a live app: it stays on the private-disclosure list.

## See also
- [[2026-11-10-realapp-mutants]] - the VCCA rule this skip is an exception to
