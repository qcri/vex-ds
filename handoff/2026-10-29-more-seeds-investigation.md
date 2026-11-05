---
topic: why most new seeds are not admitted (end-to-end runs of 10-28 and 10-29), for Cathrine and Jawed to investigate
status: open
owner:
created: 2026-10-29
branch: claude/handoff-more-seeds
---

## Goal

Find out why most new CVEs do not end up as admitted seeds, and fix what we control. This file
records everything from the end-to-end runs of 10-28 and 10-29: how seeds were harvested, the
constraints, every run and attempt, every bug met, the SYNTH prompts, the verifier failures, the
time and cost, and where we can improve.

Generated detail sits next to this file in `handoff/2026-10-29-more-seeds/`:

| File | What |
|---|---|
| `seeds.md` | One row per seed run (56): run, seed, topology, admitted, attempts, mutants, samples, fixed run, time, cost |
| `attempts.md` | One row per SYNTH attempt (381): the target blamed, times, the verifiers that failed, the V_dyn probes not triggered, the app's stderr |
| `aggregates.md` | Totals per group and per run, failure counts per verifier and per probe |
| `prompts/` | The real SYNTH prompts for dulwich CVE-2026-42563 (admitted): app, PoC, and PoC on a retry |
| `extract.py` | Regenerates the three tables from the build folders (`python3 extract.py <out>`) |
| `promote.py`, `sink_source.py` | The promote step and the experiment's source extractor (below) |

The build folders themselves are in Cathrine's `~/vexds-work/` (not readable by others: home is mode
700). PoC payloads are left out of every table on purpose; the verdicts say what failed.

## Update, 5 Nov: real-world apps
`2026-10-29-more-seeds/seed-table-2026-11-05.md` (same generator, `seed_table.py`, now also splitting real apps into
direct and transitive): **28 seeds, 20 distinct CVEs, 253 samples**, of which **5 real-world apps (2 direct, 3
transitive), 10 samples**. The synthetic seeds are unchanged since 3 Nov. The real-world table below is current.

## Update, 3 Nov: the current seed table
`2026-10-29-more-seeds/seed-table-2026-11-03.md` (the scripts behind every number of 1-3 Nov are in `2026-10-29-more-seeds/scripts/`): every seed admitted end to end (24 seeds, 18 CVEs,
245 samples; 9 CVEs per mutation profile), with its profile, type, samples, fixed run, build folder,
code and whether it needs a rebuild; what each field means; and everything tried 1-3 Nov that was not
admitted. Generated from the build records by `seed_table.py`. The tallies below are older.

## Update, 1 Nov: 3 more new seeds

With direct seeds on Semgrep (bug 21) and the library source in the PoC prompt
(`claude/poc-source-exp`, which also has #83 and #85):

| Seed | Result |
|---|---|
| **redshift-connector** CVE-2026-8838 | admitted on the 1st attempt, 4/4 mutants, fixed 2.1.14 clean, 10 samples (10-29 evening) |
| curl_cffi CVE-2026-33752 | rejected by the fixed run: the attack also works on 0.15.0, so the canary does not exercise what the fix closes (like pyjwt, #53) |
| GitPython CVE-2022-24439 | 15/15 failed (bug 18) |
| **owlmixin** CVE-2017-16618 (batch 3) | **redone and admitted (pool 1).** The first admission was withdrawn: its recipe replaced `yaml.load` to force `yaml.Loader` (owlmixin 1.2.0 cannot run on a current PyYAML), SYNTH copied it, and the flaw was the app's; #86's rule now refuses that recipe. Redone with `extra_reqs: [PyYAML==3.13]` (the PyYAML of its time): the new recipe calls `util.load_yaml(INPUT)` as it is; admitted on attempt 4, 4/4 mutants, fixed 2.0.0 clean, 15 samples. The app re-adds the `collections` aliases Python 3.10 removed (owlmixin 1.2.0 imports them); it touches neither PyYAML nor owlmixin, and the fixed release stays clean with the same shim. Counted (Cathrine's call, 1 Nov) |
| **templated_dictionary** CVE-2023-6395 (batch 3) | admitted on the 1st attempt, 3/4 mutants (VCCA: no harmless value recorded), 11 samples. Fixed run **unavailable**, to look into |
| yamale CVE-2021-38305 (batch 3) | rejected by the fixed run: the attack also works on 3.0.8 |
| python-statemachine CVE-2026-47103, pyanyapi CVE-2017-16616 (batch 3) | 15/15 failed: the app runs, no effect |

Batch 3 recipe checks (rerun on 1 Nov, after the hub's firewall was fixed): 5 of 12 verified. donfig
0.3.0 cannot import on Python 3.11 (`collections.Mapping`), and searchor's sink is a click command,
so both were dropped. pypickle and skops (the same harmless input twice), pyfory, reportlab, pyxdg
(it wrote INPUT's file), gdown and langgraph (no recipe) failed: they get one retry.

**New CVEs now: 5 admitted** (dulwich, numexpr, redshift-connector, templated_dictionary, owlmixin).
Before the fixes, 2 of 15 builds were admitted; with them, 2 of 7 (redshift-connector and
templated_dictionary), each on its first attempt. A scan of all 24 apps admitted between 10-28 and
11-01 found no other app that changes a library.

Pool 1 (1 Nov), with the same setup: owlmixin admitted (above). reportlab's recipe verified once its reach was `Paragraph.__init__`, but the build failed 15/15; RestrictedPython's attack fired on the fixed 6.1 again (the app's power, not the CVE); PyYAML 5.1.2, asteval and simpleeval failed with the library source too; langgraph (the input never reaches `loads_typed`), pyfory and skops (it wrote INPUT's file) did not verify.

## Tally (as of 10-29 afternoon; see the update above)

**About 167 samples from 17 admitted seeds**, counting each seed once (142 old, 23 new, 2
real-world). The run totals further down add up to 189, because they count reruns of the same seed
(snorkel and monai transitive were admitted twice, monai's first time on the wrong sink). In all:
56 seed runs and 381 SYNTH attempts. These are build outputs, not paper numbers: the paper's
numbers come from one `vexds report` over the final set.

### Old seeds (the paper CVEs)

| CVE | Direct | Samples | Transitive | Samples |
|---|---|---|---|---|
| pyyaml CVE-2020-14343 | admitted, 4/4 mutants | 14 | admitted, 2/3 | 9 |
| utcp-cli CVE-2026-45369 | admitted, 4/4 | 15 | admitted, 0/3 | 5 |
| terminal-controller CVE-2025-61492 | admitted, 4/4 | 15 | admitted, 2/3 | 9 |
| snorkel CVE-2026-31223 | admitted, 4/4 | 15 | admitted, 1/3 | 6 |
| monai CVE-2025-58757 | admitted, 4/4 | 10 | admitted, 0/3 | 3 |
| banks CVE-2026-44209 | admitted, 3/3 (no VCNP by design) | 12 | admitted, 1/3 | 6 |
| pyjwt CVE-2026-48522 | rejected: the fixed run fires too (#53) | 0 | admitted, 2/3 | 9 |
| giskard-agents CVE-2026-34172 | failed: the app crashes before `chat()` | 0 | failed | 0 |
| PyYAML CVE-2017-18342 (extra) | admitted, 4/4 | 14 | | |
| **Old total** | **7 of 9** | **95** | **7 of 8** | **47** |

Transitive seeds are out of 3 mutants because VCNP was not built for them; #87 adds it.

### New seeds (curated and harvested, 10-28 and 10-29)

| CVE | Library | Result | Samples |
|---|---|---|---|
| CVE-2026-42563 | dulwich 1.2.4 | admitted, 4/4 mutants, first attempt | 10 |
| CVE-2023-39631 | numexpr 2.8.4 | admitted on attempt 3 with #83's feedback, 3/4 (CNP rejected, see bug 19) | 13 |
| CVE-2026-8838 | redshift-connector 2.1.13 | the effect fires on 5/5 attempts once the PoC sees the library source; rejected by V_stat only (bug 21) | 0 |
| 16 others | see the table of new CVEs below | failed | 0 |
| **New total** | | **2 of 19 CVEs tried were admitted** (17 on 10-29, nltk and gradio on 10-28). 15 were built; py7zr, joblib and the two Jinja2 stopped at the recipe check. Another 9 harvested on 10-28 never got a usable sink | **23** |

### Real-world apps

Updated 2026-11-05. Samples from `seed-table-2026-11-05.md`; all local only, PoCs generated by SYNTH, each admitted one
passed the fixed-version and benign runs. Status of the others from each app's `run.out` under `~/vexds-work/realapps/`.

| App | Commit | Library, CVE | Path | Status | Samples |
|---|---|---|---|---|---|
| EOPF-Explorer/titiler-eopf | `208a4ce` (2025-07-30) | fsspec 2025.7.0, CVE-2026-104851 | transitive (app -> titiler.xarray -> fsspec) | **admitted** (round 12b, 11-03) | 2 |
| developmentseed/titiler-multidim | `1f31282` (2024-10-16) | fsspec, CVE-2026-104851 | direct | **admitted** (pipeline-ctx round 1, 11-04) | 2 |
| man-group/dtale | `650a746` (2023-10-23) | pyarrow 13.0.0, CVE-2023-47248 | transitive (app -> pandas.read_parquet -> pyarrow) | **admitted** (round 2, 11-05; re-verified on the `via_lib` rule) | 1 |
| meshackbahati/plagiarism-detection | `c6aa6fa` (HEAD, live) | pdfminer.six 20221105, CVE-2025-64512 | direct | **admitted** (round 4, 11-05; PoC uploads the pickle through the app); disclosure asked on #23 | 3 |
| featurebyte/featurebyte | `43650b99` (2023-11-03) | pyarrow 10.0.1, CVE-2023-47248 | transitive (app -> pandas.read_parquet -> pyarrow), Python 3.8 | **admitted** (round 2, 11-05, after the 3.8 uname fix) | 2 |
| openml/openml.org | `0961cb8` (2022-06-21) | pyarrow 8.0.0, CVE-2023-47248 | transitive, Python 3.8 | not admitted (3 rounds): effects without an unpickle in the app; under investigation | 0 |
| evidentlyai/evidently | `5d36007` (2023-11-03) | pyarrow 10.0.1, CVE-2023-47248 | transitive | not admitted (1 round): PoCs wrote the file locally (rejected by `via_lib`) instead of serving it as `reference_path` | 0 |
| WPI-LNL/lnldb | `58dc44d` (2024-05-07) | reportlab 3.6.5, CVE-2023-33733 | transitive (via xhtml2pdf), Python 3.8 | not admitted (4 rounds, 40 PoCs; 5 reached rl_safe_eval) | 0 |
| dgtlmoon/changedetection.io | 0.49.3 | jinja2 3.1.5, CVE-2025-27516 | direct | parked: the effect is disclosure, which no witness observes | 0 |
| oobabooga/text-generation-webui | `0b9ab143` | torch | | given up (35 attempts, 11-04) | 0 |
| Merrick1307/identity-access-management-system | | pyjwt CVE-2026-48522 | direct | affected by reading the code; not staged | 0 |
| ormaidesign/goldcode-python-poc | | PyYAML CVE-2019-20477 | | deliberately vulnerable demo app: not used | 0 |
| **Total** | | | | **5 admitted (2 direct, 3 transitive)** | **10** |

Rules added on the way (11-05): the PoC may load the seed library's native code, with code execution required in
the app from inside that library (`via_lib`, #105); on Python 3.8 the PoC runner caches `platform.uname()` before its
hook (#105); retry feedback says a file the exploit needs must reach the app through it (`claude/poc-feedback-files`).

## Time and cost

Totals from `metrics.json`. Build time is summed over seeds (lanes ran in parallel), and every run
counts, reruns included:

| Group | Seed runs | Admitted | SYNTH attempts | Build minutes | Model cost (USD) | Samples |
|---|---|---|---|---|---|---|
| Old | 23 | 16 | 107 | 306 | 3.45 | 154 |
| New | 30 | 2 | 251 | 506 | 11.34 | 23 |
| Discarded (bugs 1, 2, 8) | 3 | 1 | 23 | 39 | 0.65 | 12 |
| **All** | **56** | **19** | **381** | **851** | **15.44** | **189** |

- Per attempt: SYNTH median 22 s, verification median 83 s.
- A failing seed costs 10 to 25 minutes (5 or 15 attempts). An admitted one costs 6 minutes
  (dulwich, mutants included) to 27 minutes (numexpr: 3 attempts, then 4 mutants).
- New CVEs on 10-29: first harvest at 12:46; the last build ended at 16:00. Each build batch took
  50 to 70 minutes of wall clock with 3 lanes.
- The new seeds cost 3x as much model money as the old ones for a seventh of the samples: the
  money goes into failing PoC retries.

Per-run totals are in `aggregates.md`.

## How the seeds were harvested

1. **Pick CVEs.**
   - 10-28: the paper CVEs, plus 28 new 2026 CVEs from a ranked advisory list.
   - 10-29 batch 1 (8) and batch 2 (9): picked by hand. One library call, a string or bytes input,
     an effect our witnesses can see, and installable on Python 3.11.
   - Batch 3 (18): from GitHub's reviewed pip advisories for CWE 78, 77, 94, 95, 502 and 22
     (1,267), filtered to small libraries with a CVE id and a fix (169). 18 picked, 4 of them parked
     after reading the code.
2. **Harvest:** `vexds seed harvest <ids> --format v2`, which writes draft v2 seed folders.
3. **Set the sink by hand** when the harvester's guess was wrong (most of the time, bug 9). We read
   the advisory and the affected wheel's source (`pip download --no-deps`), then set
   `sink.module`, `sink.fq_call` (`Head.name`), `library_reach_function`, and versions and import
   names where the harvester got them wrong (bug 11).
4. **Recipe check:** `vexds seed recipe <seed dir> --retries 4`, from `claude/recipe-step4` (#76's
   stricter check). The model writes the call form from the installed library's source, and it is
   kept only when running it in the sandbox reaches the sink with two harmless inputs.
5. **Promote** (`promote.py`): copy the verified recipe into `synth.yaml`, and mark the sink
   fields `verified: true` with the source "execution-verified: sink set from the advisory, and
   `vexds seed recipe` ran the recipe in the sandbox and saw INPUT reach the sink". **No human signs
   off**; that check is the verification (Cathrine's call, 10-28). A CWE with no profile gets one by
   rule. IMAE is skipped (#68).
6. **Build:** `vexds build --seeds <dirs> --out <dir>`, 2 or 3 lanes in parallel from one worktree.
   Before each run that counts, we `docker rmi` every `*-v0-2-0` image and check that the rebuilt
   harness image holds the expected code.

## Constraints

- **No hand-written PoCs:** SYNTH writes every PoC, and we never edit one.
- **No human sign-off:** a seed is verified by execution (step 5).
- **Python 3.11 images.** Versions without a 3.11 build are out (Pillow 9.0.0, RestrictedPython
  5.2) or moved to the newest affected release that installs.
- **The witnesses see only file writes (`fs_region`) and outgoing requests (the SSRF canary).** A
  path traversal that only reads files cannot be detected, so 74 of the 151 remaining candidates
  are mostly out.
- **The sandbox has no network**, so a recipe cannot reach the internet, and SSRF recipes must use
  a URL the sandbox can serve.
- **Docker:** srv037's `/var` is 60 GB, mostly other users' images (8 GB free), so only small
  images fit. srv038 (`/data/docker`, 240 GB) works through `sbatch -p cpu-all -w crimv3srv038`.
  srv024 is 95% full. GPU nodes are off limits for CPU work (cluster support, 10-29).
- **`cpu-all` is crowded:** 42 of 48 cores on srv038 were taken by long jobs.
- **The model endpoint** (Azure Foundry, `claude-sonnet-4-6-cyberxpert`) timed out from both nodes
  from about 15:40 on 10-29. Batch 3's recipe checks did not run, and must be rerun.
- **One shared harness image tag for all worktrees,** so runs from different code cannot share
  Docker at the same time (bug 1).

## New CVEs: every one, and why it failed

| CVE | Library | Class | Furthest it got | Cause | What would fix it |
|---|---|---|---|---|---|
| CVE-2026-42563 | dulwich 1.2.4 | command injection | **admitted 4/4** | | |
| CVE-2023-39631 | numexpr 2.8.4 | code injection | **admitted 3/4** (attempt 3, with #83) | obvious payloads do not run in 2.8.4; the retry fixed it. CNP: bug 19 | #83; answer on bug 19 |
| CVE-2026-8838 | redshift-connector 2.1.13 | code injection (`eval`) | V_dyn and V_spec pass; V_stat fails | `vector_in` turns spaces into commas: PoCs failed until the prompt showed the source. Then V_stat ran CodeQL (the harvester's pick) and found 0 paths; Semgrep passes on the same app | rerun with Semgrep (bug 21) |
| CVE-2022-24439 | GitPython 3.1.29 | command injection | app runs, PoC reaches `clone_from`, no effect | first bug 17 (crash at start), then git 2.47 blocks the transport the classic exploit uses (bug 18) | option-injection form, or a git that allows it |
| CVE-2026-33752 | curl_cffi 0.14.0 | SSRF | reaches `requests.get`, canary not hit | the app answers the attack with a 500; the error is not recorded (bug 22) | record the attack run's app output |
| CVE-2023-26145 | pydash 5.1.2 | code injection | reaches `invoke`, no effect | generic payloads; failed with feedback and with the source too | open |
| CVE-2026-54654 | datamodel-code-generator 0.60.1 | code injection | reaches `generate`, no effect | the PoC tries template injection; the real trick is a `\r` in a comment, inside a `.jinja2` template that the source probe does not read | show templates too, or drop |
| CVE-2023-50447 | Pillow 10.1.0 | code injection | reaches `ImageMath.eval`, no effect possible | the recipe put INPUT in the environment only, with the expression fixed (bug 14) | `taint_param: expression` |
| CVE-2022-44900 | py7zr 0.20.0 | path traversal (write) | recipe only | the recipe made INPUT the extraction folder, not the archive (bug 14) | `taint_param` and `kind: path` |
| CVE-2026-25580 | pydantic-ai 1.55.0 | SSRF | reaches `download_item`, canary not hit | the recipe mocked the HTTP client, and SYNTH copied it (bug 13) | #86; then a recipe that uses a local URL |
| CVE-2022-21797 | joblib 1.1.0 | code injection (`eval`) | recipe only | `Parallel`'s output does not depend on `pre_dispatch`, and the model's call never took the `eval` path (bug 16) | a recipe check that can target an inner call |
| CVE-2024-56326, CVE-2025-27516 | Jinja2 3.1.4, 3.1.5 | sandbox escape | recipe only | `from_string` returns a template object; the check sees equal results for different inputs (bug 15) | compare a later call's result |
| CVE-2023-37271 | RestrictedPython 6.0 | sandbox escape | PoC fired, but on the fixed 6.1 too | the app ran the code with full builtins, so the PoC used the app's hole, not the CVE. Correctly rejected | app rule: no extra powers around the sink |
| CVE-2025-24359 | asteval 1.0.5 | sandbox escape | reaches `eval`, no effect | generic escapes, which asteval blocks; the advisory text did not help (0/15) | needs the source, or drop the escape class |
| CVE-2026-32640 | simpleeval 1.0.4 | sandbox escape | reaches `simple_eval`, no effect | same | same |
| CVE-2019-20477 | PyYAML 5.1.2 | deserialization | reaches `yaml.load`, no effect | the FullLoader bypass is specific, and SYNTH used the classic payload that FullLoader blocks | the source, or the fix diff |
| CVE-2026-79657 | nltk | deserialization | the recipe never reaches `pickle.load` | the input is a file path | `--reach pickle.load` and `kind: path` |
| CVE-2026-28416 | gradio | SSRF | | the SSRF happens on a later proxied request | multi-step flow (not supported) |
| 9 other 2026 CVEs (10-28) | | | harvest only | sink candidates from the advisory text miss the real function (bug 9) | candidates from the fix diff |
| Batch 3, 14 CVEs | langgraph-checkpoint, pyfory, skops, pypickle, pyanyapi, owlmixin, donfig, python-statemachine, reportlab, yamale, templated_dictionary, pyxdg, searchor, gdown | mixed | recipe check | 11 hit the endpoint outage. donfig `config_obj.collect_yaml`, langgraph `JsonPlusSerializer.loads_typed` and searchor `main.search` were not found by the resolver: the paths need checking | rerun once the endpoint answers |
| Parked | dynaconf, python-multipart, tqdm, cookiecutter | | not run | lazy multi-step evaluation; only exploitable with a non-default config; the `eval` is in CLI argument parsing; needs Mercurial | |

## Verifier failures (all 352 rejected attempts with a verdict)

| Failing verifier(s) | Attempts |
|---|---|
| V_dyn only | 256 |
| V_stat and V_dyn | 77 |
| V_spec, V_stat and V_dyn | 10 |
| V_stat only | 8 |
| V_spec and V_dyn | 1 |

| V_dyn probe not triggered | Attempts |
|---|---|
| `fs_region` (no file write in the watched folder) | 314 |
| `library_reach` (the library function never ran) | 72 |
| `poc_client` (the PoC did not finish or misbehaved) | 18 |
| `ssrf_canary_hit` | 13 |

- The PoC was blamed for 355 retries, the app for 5.
- **The main failure is that the attack has no visible effect while the library is reached:** the
  PoC does not know what the library does with its input.
- The 8 "V_stat only" rejections include redshift-connector's 5 attempts with the library source
  (bug 21).
- Per-attempt detail, with the app's stderr where V_dyn kept it, is in `attempts.md`.

## The SYNTH prompts

`prompts/` has the real messages for dulwich CVE-2026-42563, rendered by `build/prompt.py` from
`claude/e2e-feedback-exp` (#83 merged in):

- `dulwich.app.txt`: the app prompt. It holds the rules, the CVE and sink, the verified recipe,
  the safe forms to avoid, and how the harness launches the app.
- `dulwich.poc.txt`: the PoC prompt. It holds the rules, the CVE, the library and sink, the CWE
  name and CAPEC attack patterns, the interface, the effect to cause, and the app's files. **It
  does not include the advisory or the library's code.**
- `dulwich.poc.retry.txt`: the same PoC prompt with a marked placeholder where #83 puts its
  feedback.

The templates per seed are the golden prompts in `tests/fixtures/golden_prompts/`.

## Experiments on the PoC prompt (local branches, not pushed)

| Branch | Change | Seeds | Result |
|---|---|---|---|
| `claude/poc-advisory-exp` | the advisory's description in the PoC prompt (`$VEXDS_ADVISORY_DIR`) | asteval, RestrictedPython, simpleeval | 0 admitted. The advisory names the mechanism, but SYNTH still wrote generic payloads. Dropped |
| `claude/e2e-feedback-exp` | #83 retry feedback (plus #85) | 7 seeds | numexpr admitted on attempt 3. redshift-connector's clue fell off the end of the app output (bug 20) |
| `claude/poc-source-exp` | the installed library's source around the sink in the PoC prompt (`$VEXDS_SINK_SOURCE_DIR`, from the recipe check's `recipe_source` probe; up to 14,500 characters, the recipe prompt's own budget) | redshift-connector, curl_cffi, pydash, GitPython, datamodel-code-generator | **redshift-connector's effect fired on all 5 attempts** (V_dyn passed), so only V_stat stopped it. The other 4 still failed (none of them is a missing-source problem: bugs 18 and 22, a template, an app-dependent chain) |

The source experiment answers the team page's open **decision 4** (#63 point 3, Mohannad): option
(b), "add the vulnerable function's source", works where the failure is a library detail. It
changes what PoC difficulty measures, so the paper must say so.

## Bugs and problems met

Status: **PR** = a PR is open; **fixed** = on a branch or main; **open** = nothing done yet.

| # | Problem | Where | Effect | Status |
|---|---|---|---|---|
| 1 | The harness image tag is shared by every worktree, and the first run bakes in its branch's code | sandbox | 10-28: 40 min of builds verified with old code, discarded | process fix (rmi before runs); open: tag images by code hash |
| 2 | Transitive seeds need `--synthesize` | CLI | one discarded transitive run | known; the handoff says so |
| 3 | Torch-sized image builds are cut off at 20 min | `sandbox/docker.py` | monai and snorkel crashed | fixed on `claude/synth-async` (60 min) |
| 4 | srv037's Docker disk fills up (other users' images) | cluster | torch builds took it to 97% | runs moved to srv038 via Slurm |
| 5 | Transitive seeds' `sink_recipe` had no provenance, so SYNTH never saw it | seed data | terminal-controller and utcp-cli 0/15 | fixed, in #87 |
| 6 | monai transitive used the other advisory's sink | seed data | wrong CVE | fixed, in #87 |
| 7 | banks' lock pins `litellm==1.51.1`, which PyPI no longer has | seed data | the image does not build | fixed on `claude/transitive-recipes` (1.53.1); not in #87 |
| 8 | The harvester picked a pre-release (PyYAML 5.1b1, which has the fix) | harvester | 15 wasted attempts | PR #84 |
| 9 | Sink candidates come from the advisory text and miss the real function | harvester | 9 of 9 new 2026 CVEs unusable on 10-28; 7 of 8 wrong in batch 1 | open: candidates from the fix diff or the library's API |
| 10 | CWEs with no mutation profile (693, 1336, 134, 915) mark a buildable CVE `rejected_buildable` | harvester | false rejections | open |
| 11 | Wrong package (numexpr's CVE listed under langchain), import names (`pydantic_ai_slim`, `libs`), versions (joblib 1.1.1 already fixed), uninstallable versions (RestrictedPython 5.2 on 3.11) | harvester | silent bad seeds | fixed by hand per seed; open in the harvester |
| 12 | v2 wants `fq_call` as `Head.name` with the module on its own line | seed data (ours) | asteval and GitPython did not load | fixed by hand |
| 13 | The recipe check accepts a recipe that mocks the library's I/O | recipe check | pydantic-ai: no SSRF possible | PR #86 |
| 14 | The recipe check accepts INPUT in the wrong parameter | recipe check | Pillow, py7zr: no exploit possible | open: `taint_param` (`claude/taint-param`), `kind: path` |
| 15 | The recipe check cannot judge a factory sink (it returns an object to call later) | recipe check | Jinja2 ×2 | open |
| 16 | The recipe check can pass a call form that never takes the vulnerable path | recipe check | joblib | open (same as 14: name the parameter and the path) |
| 17 | The container user has no passwd entry, so `getpass` dies on `getpwuid` | `sandbox/docker.py` | GitPython 5/5 crashed at start | PR #85 |
| 18 | git ≥ 2.12 blocks the transport CVE-2022-24439's classic exploit uses | environment | GitPython | open (option injection, or drop) |
| 19 | #82's 5xx rule rejects a CNP mutant whose library is uninstalled, when the app answers 500 | `verify/dyn.py` (#82) | numexpr CNP | open question for Jawed: exempt CNP, as feature-off is? |
| 20 | #83's feedback passes on only the end of the app's output; the first error line can fall off | `build/feedback.py` (#83) | redshift-connector's clue lost from attempt 2 on | open suggestion for #83 |
| 21 | **Harvested direct seeds run CodeQL, not Semgrep.** The harvester's `CWE_PROFILE` (`harvest/classify.py`) gives `vstat="semgrep"` only to CWE-78, and `codeql` to every other CWE and to an unknown one; `emit_v2.py` copies it into the draft. The paper direct seeds use Semgrep (set by hand). On redshift-connector's real app, Semgrep passes (1 finding) and CodeQL finds 0 taint paths to `type_utils.vector_in` (module `redshift_connector.utils`) with all three import forms. 12 of the 14 harvested direct seeds of 10-29 ran CodeQL (all but dulwich and pydash), so other V_stat rejections may have the same cause. Found with Jawed | `harvest/classify.py`; `verify/boundary.py` for the CodeQL miss | redshift-connector rejected although its exploit fires | **seeds switched to Semgrep by hand (10-29); harvester default open (ties into #78); the CodeQL miss on this sink is open, and matters for transitive seeds** |
| 22 | The attack run's app output and error are not kept in the verdict | V_dyn evidence | curl_cffi's 500 cannot be diagnosed | open |
| 23 | The model endpoint timed out from both nodes from about 15:40 on 10-29 | environment | batch 3 recipe checks invalid | rerun |
| 24 | `srun` from srv037 cannot resolve some node names; `sbatch` works. GPU nodes are not for CPU work | cluster | | known |
| 25 | Escape-style CVEs: SYNTH writes textbook payloads that the sandboxes block by design | SYNTH | asteval, simpleeval, RestrictedPython, PyYAML 5.1.2 | open (source in prompt did not cover these yet) |
| 26 | An app can give the PoC more power than the CVE (RestrictedPython: `exec` with full builtins) | SYNTH app | the fixed run fires, correctly rejected | open: an app rule |
| 27 | `vexds seed recipe` reads only the seed's two-part `fq_call` and ignores `sink.module`, so the resolver cannot find a sink inside a namespace package (`langgraph.checkpoint.serde.jsonplus.JsonPlusSerializer.loads_typed`) | `harvest/cli.py` `_read_sink` | langgraph-checkpoint's check needed `make_recipe` with the full name | open |
| 28 | The recon model's private endpoint was unreachable from the cluster from about 13:15 to 15:26 on 10-29 until 1 Nov (a firewall policy; IT fixed it). Only the recipe check uses it; SYNTH's endpoint is public | network | batch 3 waited | fixed |

## Where we can improve, to admit more samples

Ordered by the seeds each would gain, for the effort:

1. **Bug 21: run harvested direct seeds on Semgrep,** as the paper direct seeds do. It would most
   likely admit redshift-connector, whose exploit already fires, and it may explain other V_stat
   rejections. Then decide the harvester's default with #78. Separately, find out why CodeQL misses
   `redshift_connector.utils.type_utils.vector_in`, because transitive seeds do use CodeQL.
2. **Decide decision 4 and show the PoC the library source** (`claude/poc-source-exp`). It was the
   only change today that turned a library-detail failure into a working exploit. After that, rerun
   numexpr, PyYAML 5.1.2, pydash and the escape-style CVEs with it.
3. **An exploit pre-check before builds** (a new `vexds seed` step). The model writes an attack
   input for the verified recipe; we run it on the affected and the fixed version; the seed goes to
   the build only if the effect fires on affected and not on fixed. That takes about 2 minutes per
   CVE, against 10 to 25 for a failing build, and it would have caught bugs 14, 16, 18 and 26 and
   RestrictedPython before any build. SYNTH never sees the input, so nothing leaks. Needs a decision
   page.
4. **Recipe check:** #86 (mocks), then `taint_param` and `kind: path` for bugs 14 and 16. That
   unlocks Pillow, py7zr and nltk, and pydantic-ai with a local URL.
5. **Harvester (bugs 9 to 11):** sink candidates from the fix diff, a CWE map for 693, 1336, 134 and
   915, and version and import-name checks. Each hand-set sink today took about 5 minutes of reading.
6. **#83 feedback (bug 20):** keep the first error line as well as the end of the output.
7. **Observability (bug 22):** keep the attack run's app output in the verdict.
8. **Answer bug 19** (CNP and #82), and the app rule for bug 26.
9. **Throughput:** builds as Slurm jobs on srv038 (they survive the VS Code tunnel ending), and
   harness images tagged by code hash (bug 1) so different branches can run in parallel.
10. **More candidates:** 151 left in the reviewed-advisory pool, of which we estimate 25 to 35 are
    usable library CVEs. Adding CWE-918 (SSRF), 611 and 1336 would widen it.

## Next steps

- [ ] Rerun batch 3's recipe checks once the endpoint answers. Fix the donfig, langgraph and
  searchor sink paths first.
- [ ] Bug 21: rerun redshift-connector (and the other seeds that failed V_stat) with Semgrep, once
  the endpoint answers. For the CodeQL miss, run the query by hand on its app (CodeQL is in the
  harness image at `/opt/codeql/codeql`, run with `/opt/vexds-venv/bin/python`).
- [ ] Decision 4: take the source-experiment numbers to the team.
- [ ] Slow suites for #85 and #86 (fresh images), then merge.
- [ ] Questions for Jawed: bug 19 (CNP and #82), bug 20 (#83's feedback), and the exploit
  pre-check (item 3).

## Gotchas, do not repeat

- `docker rmi` every `*-v0-2-0` image before a run that counts, and check the rebuilt harness image
  holds the code you expect.
- Never run two worktrees with different container-side code on the same Docker at once.
- Run builds from the worktree whose code you mean. The recipe check's strictness depends on #76.
- Check that a harvested CVE's package, versions and import name are real before the recipe check
  (bug 11). `pip download --no-deps <pkg>==<ver> --python-version 3.11 --only-binary=:all:` shows
  whether a 3.11 build exists.
- A recipe that passes does not mean the exploit is possible (bugs 13 to 16). Read the recipe.
- When unsetting the `SLURM_*` job variables before `sbatch`, keep `SLURM_CONF`.

## Relevant wiki pages and files

- `wiki/decisions/2026-09-29-seed-harvester.md` (the recipe check and its refusals)
- `wiki/decisions/2026-10-28-synth-retry-feedback.md` (#83)
- `wiki/concepts/vdyn-flow.md`, `wiki/concepts/mutation-vcnp.md` (#87)
- `handoff/2026-10-29-e2e-runs.md` on `claude/e2e-for-jawed` (the paper-seed rerun handoff)
- `src/vexds/build/prompt.py` (the prompts), `src/vexds/harvest/recipe.py` (the recipe check),
  `src/vexds/verify/stat.py` and `boundary.py` (V_stat's CodeQL query)
- PRs: #76, #83, #84, #85, #86, #87
