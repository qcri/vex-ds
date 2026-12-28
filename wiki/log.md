# Wiki log

Append-only. One line per operation, newest at the bottom.
Format: `## [YYYY-MM-DD] <ingest|query|lint|decision|setup> | <topic> | <who>` then optional bullets.

## [2026-09-27] setup | wiki created from vex-ds-v3 (df81e2e) clean copy | claude
- Created SCHEMA, index, log, folder layout.
- Added suggestions/repo-restructure.

## [2026-09-27] setup | moved docs/ to raw/v3-docs, rewrote repo-restructure as a target layout | claude
- apps/ and seeds/ deletion deferred: tests read four seeds and the banks fixture app.

## [2026-09-27] setup | removed seeds (except CWE taxonomy), apps/, examples/ | claude
- Repo now has no dataset-specific input. 22 tests fail and 3 error out for missing fixtures; see index Open issues.

## [2026-09-27] query | tool kinds, docker usage, configs/ contents | claude
- Added three sections to repo-restructure.

## [2026-09-27] decision | src/vexds layout + single vexds CLI implemented | claude
- Added decisions/2026-09-27-src-layout (path map, behaviour changes, open items); marked suggestions/repo-restructure superseded.
- Test fixtures restored under tests/fixtures; all tests pass.

## [2026-09-27] ingest | paper-10 transitive rerun with Opus 4.6 synthesis | claude
- Added sources/2026-09-27-paper10-synth-rerun (per-seed results, failure causes, mutation coverage); updated index open issues.

## [2026-09-28] ingest | paper-10 direct-import rerun with Opus 4.6 synthesis | claude
- Added sources/2026-09-28-paper10-direct-rerun; updated index open issues.

## [2026-09-28] lint | wiki + code/docs consistency pass | claude
- Checked the wiki's numbers against datasets/paper10* (samples, metrics): they match.
- Fixed: synth costs on both rerun pages (the build used a $15/$75 placeholder; Opus 4.6 is $5/$25), stale SCHEMA examples.
- Recorded the code follow-ups (replay base tag, required --dataset/--seeds-dir, cost default) in decisions/2026-09-27-src-layout; added the remaining items to index open issues.

## [2026-09-28] ingest | real-app triage for issue 12 (py-reach results) | claude
- Added raw/py-reach/2026-09-27-vex-bench-NOTES.md and sources/2026-09-28-real-app-triage.
- VEX-Bench's 6 Python cases set aside (CWEs have no category or V_dyn witness); kubectl mcp_server route likely not controllable, minimal_wrapper route affected.

## [2026-09-28] query | how a dataset is stored per pipeline step; cleaner layout | claude
- Added suggestions/dataset-layout (option B, flat lineage-named folders), with the paper10 duplication counts, code touch points and migration plan.

## [2026-09-28] decision | dataset layout by program lineage implemented | claude
- Added decisions/2026-09-28-dataset-layout; marked suggestions/dataset-layout superseded; updated the paper10 source page and index.
- Migrated datasets/paper10 and paper10-direct with `vexds migrate-layout`: 1832 -> 584 files; all 84 + 112 samples identical to the committed originals except the new `provenance.origin` and the corrected V_stat engine; every code file byte-identical.
- `vexds replay` reproduced the verdict of 6 migrated programs (synth, mutant, obfuscation in each dataset) and of 2 programs from a fresh build; a fresh build of the pyyaml transitive fixture admits 8 of 8 (same as the src-layout baseline).
- `make test-slow`: 147 passed on freshly built images.

## [2026-09-29] ingest | V_dyn flow and the MobileCybench probe paper | claude
- Added sources/2026-09-29-mobilecybench-probes (arXiv 2609.23980, read from the arXiv HTML), concepts/vdyn-flow (current V_dyn + PoC flow traced from the code), suggestions/vdyn-probes (draft design with review questions).
- Noted: transitive fixtures' poc.py start their own app.py beside V_dyn's runner; V_dyn ignores the VEXDS_HIT content they write.
- Handoff handoff/2026-09-29-vdyn-probes.md opened for a review pass before implementation.

## [2026-09-29] query | splitting the V_dyn rework into PoC, synth and probe pieces | claude
- Added suggestions/poc-form (PoC becomes an executable `poc.py` client; `PocSpec.transport` splits into `app.launch` + the script) and suggestions/synth-targets (one seed-driven synthesizer; `app` and `poc` as independently requestable targets).
- Added a partial Review section to suggestions/vdyn-probes from the synth/PoC side: two of its Known risks (response plumbing, nonce reaching the PoC) are removed by poc-form; suggested inverting §A to explicit per-seed probe lists with CWE profiles as a later defaulting layer; answered Q3/Q6/Q7. Q1, Q2, Q4, Q5 left open.
- Design correction recorded in synth-targets §C: the synth prompt states the CVE's *expected effect* and never the observable the verifier checks, so the generator is not handed its own rubric. The affected/not_affected differential is the strongest existing anti-gaming guard and was previously uncredited in both proposals.
- Verified while drafting: `synth.prompt_template` has exactly one consumer (`synth.py:244`); `run.py:402` already adapts the transitive output to `SynthOutput`; the `poc.py` mechanism already exists in `dyn.py:416-424` and in `progstore.POC_SCRIPTS`, gated to `app:` seeds.
- Four handoffs open and unclaimed: fixture-poc-double-launch (standalone bugfix), poc-form, synth-targets, and the existing vdyn-probes. Dependency: poc-form blocks synth-targets; poc-form and vdyn-probes can run in parallel.
- Field names in both new pages are provisional, pending a colleague's split of the seed YAML into app / poc / verifier files. The field-to-file table is in synth-targets.

## [2026-09-29] fix | transitive fixture poc.py are clients, not drivers | claude
- Removed the `subprocess.Popen(['python','app.py'])` launch and its teardown from both transitive fixtures' `poc.py` (pyyaml-cve-2020-14343, banks-cve-2026-44209). V_dyn already launches `app.py` under `_COVERAGE_RUNNER`, so two instances existed and the fixture's copy lost the port bind; the samples passed by accident. Health-wait loops kept, `requests` replaced with `urllib.request` (stdlib-only rule), exploit and payload unchanged.
- Verified through the real Docker gate: both fixtures admitted with `side_effect_observed=True`. banks reports `library_function_reached=True` under its `require_library_reach: true`; pyyaml reports `location_reached=True` at `yaml/__init__.py::load`, and `library_function_reached=True` when the measurement is enabled (its seed leaves `library_reach_*` unset, so False there means "not measured").
- `make test-slow`: 147 passed, 0 failed, on freshly rebuilt images (the 7 Docker-marked tests ran, not skipped). No integration test covers the transitive fixtures, so the fixture evidence above came from a direct `verify(expect_affected=True)` run.
- Recorded in concepts/vdyn-flow: a new "poc.py client contract" section and two new findings — `library_file_reached` is always False on the Docker path (`progstore.py:100` does not serialise it and `gate.py:144` does not read it back), and banks' `requirements.lock` pins `litellm==1.51.1`, which is gone from PyPI, so that closure image can no longer be built from scratch.

## [2026-09-30] fix | poc.py becomes the one V_dyn delivery path | claude
- Design point 3 of 5 (`wiki/suggestions/poc-form.md`), V_dyn side only, branch `claude/poc-form`. V_dyn now runs a `poc.py` **client** for every seed: the app's own script for `app:` seeds (never overwritten), otherwise `dyn._GENERATED_POC_CLIENT` written into the workdir from the stored payload + transport. The four delivery branches at the old `dyn.py:420-470` are gone.
- `stdin` moved to **launch wiring** beside `argv`/`env`/`file`: the pipe belongs to V_dyn's own `Popen`, so only V_dyn can write it. That is the same split `poc-form` §B draws between how the app starts and how it is attacked, reached from the implementation side.
- Captured what the PoC saw (`poc.stdout`, `poc.stderr`, `poc.nonce` in the workdir) and added `VEXDS_NONCE`, a fresh per-run nonce the client substitutes for `__VEXDS_NONCE__`. **Nothing reads either back yet** — that is `vdyn-probes`' check/verdict side. Both were listed as costs on that page and are now paid.
- `spec/models.py` untouched (frozen for the seed-file split), so `app.launch` — phase 2 — is not done and the string-PoC machinery (`poc_builder`, `_run_poc_builder`, `poc_kind`, `PocSpec.transport`) is still there. The seed's delivery fields are read through one accessor, `dyn._delivery_declaration()`, which is the seam phase 2 replaces. `_extract_ssrf_port` and `runnable` deliberately untouched.
- **Parity: identical.** All 112 `paper10-direct` programs replayed twice via `vexds replay`, pre-change and post-change code in the container, on branch-unique image tags. 108/112 admitted both rounds, 0 errors, and `admitted`, `v_spec_ok`, `v_stat_ok`, `v_dyn_ok`, `side_effect_observed`, `location_reached`, `library_function_reached`, `runnable` all identical on all 112. The 4 known pyjwt `obf-alias_imports` non-admissions reproduced in both rounds, so the comparison discriminates.
- `make test-slow` on freshly built images: **159 passed, 1 skipped, 0 failed** (was 147 passed). 9 of the 10 `slow` tests ran; the skip is the banks transitive case, for the litellm pin.
- Closed the integration gap that let the double-launch bug through: `tests/integration/` had never mentioned "transitive". `tests/integration/test_poc_client.py` now drives the pyyaml P->M->L fixture through the real gate, plus fast AST tests that every `poc.py` (generated and fixture) is a client and not a driver — text matching gave a false positive on the fixtures' own docstrings, which is why the check is over the AST.
- **Both transitive fixtures verified before AND after** through the real Docker gate, not just the suite: pyyaml admitted both times; banks admitted both times with `library_function_reached=True` under its `require_library_reach`. Banks needed a workaround for the dead `litellm==1.51.1` pin; the repeatable recipe is now in `concepts/vdyn-flow`, so that fixture is testable against any commit instead of only against whatever a surviving image happens to hold.
- Reconfirmed, not fixed (belongs to `vdyn-probes`): `library_file_reached` is always False on the Docker path.

## [2026-09-30] verify | vdyn-probes: parity, library_file_reached, test-slow | claude
- Verified the probe refactor on `claude/vdyn-probes` (code by an earlier session that stopped before verifying). No framework code changed in this pass.
- **Parity: identical.** All 112 `paper10-direct` programs replayed via `vexds replay`, pre-change (`82e73d4`) then post-change (`154d1ba`), sequentially, each from a `git archive` export with its own `IMAGE_VERSION` suffix (`-vdppre` / `-vdppost`) and its base image checked for the intended code. 108/112 admitted both rounds, 0 errors; `admitted`, `v_spec_ok`, `v_stat_ok`, `v_dyn_ok`, `side_effect_observed`, `location_reached`, `library_function_reached`, `runnable` equal on all 112 (896 values, 0 differences). The 4 known pyjwt `obf-alias_imports` rejections reproduced in both. pyjwt (the `ssrf_canary` seed) bound its canary on 9302 for all 12 programs, so dropping `_extract_ssrf_port` is parity-neutral here.
- **`library_file_reached` fix proven end to end** through the real Docker gate (pyyaml stdin seed): `yaml.load` app -> True (pre-fix code: False beside `library_function_reached=True`); app without yaml -> False. In the replay, 76 True / 36 False, never False where the function flag is True.
- `make test-slow` on freshly rebuilt `*-v0-2-0` images: **212 passed, 1 skipped, 0 failed** (159 + the 53 new `tests/unit/test_vdyn_probes.py` tests; skip = banks, dead litellm pin). `tests/integration/test_poc_client.py` 12 passed, 1 skipped.
- Stale `-vdpa` / `-vdpb` images from the earlier session's aborted attempt were deleted unused; `src/vexds/__init__.py` never changed on the branch.
- Not covered: the transitive `paper10` dataset (84 programs, the `app:`-seed path) was not replayed.

## [2026-09-30] query | synth-targets review pass: claims re-verified, Q2/Q3/Q4 recommended, interface-derivability risk checked | claude
- Re-verified every code line reference in `suggestions/synth-targets.md` against `claude/poc-form` tip (`46220e3`): `synth.py`, `synth_transitive.py`, `run.py` are untouched by poc-form, so nothing moved.
- Found (pre-existing, not caused by this proposal): `spec/models.py::Provenance` has no `model_config`, so pydantic's default `extra="ignore"` silently drops unmodeled provenance fields — confirmed `synth_backend` is already dropped from every committed `sample.json`. This bounds how Q4 (per-target `prompt_id`) can land: the field has to be added to `Provenance` itself, not just to the dict `make_sample` builds.
- Recommended, pending user decision: Q2 yes (PoC prompt sees the whole app dir, wrapper included — withholding it removes the PoC synthesiser's only view of the transitive sink); Q3 keep `canonical_payload` as a hint (removing it now confounds "PoC arm is a strict test" with "PoC arm can't solve pickle/SSTI gadgets from a plain effect description," with no baseline yet to tell them apart); Q4 additive provenance fields, not a breaking nested map, and flagged that touching `Provenance` may or may not fall under the `spec/models.py` freeze — a one-line check with the seed-file-split owner, not assumed either way.
- Decision page's open risk (can `app.launch` be derived for all 20 seeds without hand-authoring): **yes**, checked against all 20 `paper10`/`paper10-direct` seeds plus the 5 `tests/fixtures/seeds/` (the only non-HTTP-transport examples) — every field is already structured YAML (`synth.expected_port`, `synth.poc.*`), never prose.
- Correction, same day: the first Review version was wrong in four places (it claimed `canonical_payload` never names the observable, gave "6 of 20" for gadget-needing seeds instead of 14, cited a seed-split grep that was never run, and called the whole app interface derivable). Rewritten. Q3 answered by the user: **no reference payload**, since the PoC is a script. Q2, Q4 and "is the body format part of the declared interface" stay open for the user. New finding: 4 transitive seeds' `canonical_payload` targets `/tmp/vexds_pwned` while their verifier checks `/tmp/vexds_hit_f7_N`.

## [2026-09-30] decision | synth targets: PoC view, no reference payload, declared interface, provenance shape | claude
- User answered the remaining [[synth-targets]] questions: the PoC prompt sees the whole app dir (Q2); no reference payload, since the PoC is a script (Q3); per-target provenance is a nested `synth: {app, poc}` map replacing the flat keys (Q4); the body format is the app's own choice, so the declared interface is port/transport/method/path/content-type, derivable for all 20 seeds. `spec/models.py` may be edited for this work. Recorded in `decisions/2026-09-30-synth-targets.md`, with three implementation details still open for the user.
- Closed the three implementation questions the decision page left open: the synth prompt names no marker path and a watched-region probe judges the filesystem effect (honouring §C, the sub-question vdyn-probes handed over); a provenance target entry not generated this run is a plain `staged`/`reused` marker; each entry holds `prompt_id` + `model` only. Recorded as decisions 5 and 6 in `decisions/2026-09-30-synth-targets.md`.
- Further user answers, same day, recorded as decisions 5 and 7-11: the synthesiser stops reading `prompt_template` and `sink_recipe` (the fields stay in the model); §C is reworded to "name the effect and its target, never the check's mechanics"; the region probe watches a dedicated directory, and `fs_marker` stays as a supporting (recorded-only) probe for now; probes are typed by their existing roles (liveness / required / attribution / supporting) and need no construction probe; the effect line lives in `probes.yaml` because it depends on the seed; "the library must do it" stays a construction rule in the app prompt; the golden prompt snapshots are kept and documented. Also found: V_dyn overwrites any `poc.py` for non-`app:` seeds (`verify/dyn.py:459-462`), so it must change for a synthesized PoC to run on the direct arm.
- Last two open items answered by the user: `expected_effect` stays in the prompt as the vulnerability class; the watched directory is `/tmp/vexds_watch/` (decision 12). Design closed; coding starts.

## [2026-09-30] code | synth-targets: the watched-directory probe | claude
- Added `fs_region` (`verify/probes/fs.py::DirNewFileProbe`): the required filesystem witness, a directory V_dyn empties before each run (`/tmp/vexds_watch/`). `fs_marker` is kept beside it as supporting; `ssrf_canary_hit` unchanged. Each witness probe now carries an `effect:` line in `resources/probes.yaml`, filled per seed by `registry.effect_for(seed)` for the synth prompt. New `tests/unit/test_region_probe.py` (13 tests). Offline suite: 242 passed, 10 deselected (Docker), 0 failed.
- Recorded decision 13 (user): old datasets are not kept admissible on replay. Updated `concepts/vdyn-flow` §6.

## [2026-10-01] code | synth-targets: two-call synthesis wired through the pipeline | claude
- `build/prompt.py` is now what the pipeline calls. `synth.synthesize(seed, target)` makes one model call for `app` (from the seed alone) or `poc` (given the whole app dir); the PoC is a `poc.py` client script. `run.py::two_call_loop` serves the direct and transitive paths, blames each rejection on one target and regenerates only that one; budgets `--retry-app` / `--retry-poc`; metrics split by target. New `vexds synth --target app|poc --app-from`.
- V_dyn runs any `poc.py` in the workdir for every seed (was `app:` seeds only), replacing the template left by the previous program; the script is stored in `shared/poc.py`.
- `sample.json` provenance is the per-target `synth` map (staged / reused markers, not the frozen run's model); `rq1` reads both shapes. `canonical_payload` is no longer read. Fixtures and Docker tests now target `/tmp/vexds_watch/`.
- Offline suite 461 passed. Docker tests updated, NOT run. Old synth code left unreferenced pending the user's sign-off to delete (list in decision 14 / "What remains open").
- Deleted the old synthesizer at the user's request: `build/synth_transitive.py` and, from `build/synth.py`, `run_synth`, `_build_messages`, `SynthOutput`, `_run_poc_builder`, `PocBuilderError`. `test_synth_backend.py` ported to `synthesize()`. The seed-schema fields they read stay (seed split) with comments marking them unread.

## [2026-10-01] code | synth-targets: CLI payload builder, PoC audited at run time | claude
- `poc.py`'s role (client vs payload builder) is now fixed by `spec.models.poc_role(seed)`, read by both the prompt builder and V_dyn, closing the mismatch found in review where a CLI seed's PoC prompt described itself as an HTTP client. For stdin/argv/file/env, V_dyn runs the script BEFORE the app exists and places its stdout bytes into the app's stdin/argv/file/env.
- Added a `poc_client` probe: every `poc.py` run goes through an audit-hook runner (`sys.addaudithook`) that flags a file write, process spawn/exec or native-code load -- a dynamic check, not a source scan, so it catches a write hidden inside `exec()`. `blame()` sends a flagged script back to the PoC.
- Phase A of decisions 15/16, `8e85327`. Offline suite 505 passed. Phase B (rewrite the Docker CLI tests, run make test-slow) and phase C (delete the string machinery) need Docker.
- Review pass, same day: rewrote the handoff from a dated log into the current state (its top said "Nothing changed" and its Next steps held obsolete items from before the work), and brought `concepts/vdyn-flow` §0, §3 and §6 up to date with the builder role, the audit runner and the `poc_client` probe. Recorded in the handoff what no test exercises: `v_dyn()` itself, the Docker tests, and any live synthesis.

## [2026-10-01] code | synth-targets: the string-payload machinery deleted (phase C) | claude
- Deleted, at the user's request and before the Docker run (so unverified there): the generated client template and the nonce-token substitution, `poc.body` / `shared/poc.txt` and the stdin-style fallback, `has_poc`, `load_poc_body`, the `poc_body` parameters (now `poc_py`), and `--reuse-app` of datasets without `shared/poc.py`. V_dyn only runs the program's own `poc.py`; a program with none has no PoC. `migrate-layout` still carries a v0.2 dataset's `poc.txt` through, under a local name.
- Offline suite 509 passed, 11 deselected (Docker). The Docker tests were rewritten to client/builder scripts; none has run.

## [2026-10-01] decision | poc-form Q2 answered: the PoC may not read the app's source at run time | claude
- The PoC audit runner now also flags a read-mode `open` of any `.py` file under the workdir other than the script and the runner (so also an `import` of the app's modules, and a symlink to them). The synth prompt states it as a rule. poc-form Q2 is closed on the suggestion page. Offline suite 517 passed.

## [2026-10-01] code | synth-targets: the app audit probe (recorded only) | claude
- `app_audit`: the coverage runner now installs an audit hook just before the app runs and records spawn / exec / unpickle / connect events; the probe is `supporting` for every seed, so it can never decide. `socket.connect` is an addition to the user's list. Safety check on the sensitive part: the old and new runner were run on seven apps and wrote identical coverage traces and exit codes with the hook off and on. Offline suite 542 passed. Decision 17. The runner ships in the Docker image, so the images must be rebuilt before `make test-slow`.

## [2026-10-01] code | synth-targets: the benign baseline (recorded only) | claude
- The user chose option A: after a candidate affected program passes, V_dyn re-runs the PoC with its own `--benign` and records whether the effect appeared (`benign_baseline`, decision 18). Recorded-only (`registry.BASELINE_ROLE = supporting`); decisive by flipping that one line, and an unmeasured baseline abstains even then. Blame is the PoC, since the app is never told the watched directory. It runs at the five candidate-admission sites, not on mutants or obfuscations; the two transitive fixtures read unmeasured by design. The `--benign` prompt rule now says what a benign input must be. Offline suite 578 passed; 3 new Docker tests, unrun.

## [2026-10-01] decision | synth-targets: Docker + first live run; handoff closed | claude
- Docker released, Foundry key (claude-opus-4-6) verified. `make test-slow` on fresh images: 591 passed, 1 skip (banks lock rot). First live synthesis (3 seeds) surfaced two fixes (decision 19): APP rule D19 pins the sink call to the seed's exact `fq_call` (pyjwt wrote `jwt.PyJWKClient`, matchers wanted bare `PyJWKClient`); the shared no-spawn PoC rule is now CLIENT-only (it steered the builder to `os.makedirs`, a dir not a file). `test_synth_backend` now clears `ANTHROPIC_FOUNDRY_*`. After the fixes all three seeds admit (30 samples, Y_synth=0.5). `poc_role` clarified as a delivery mode in docs only -- both roles build; constants unchanged (seed-split owns the rename). Dangling links checked: 4 found, all left (vdyn-rework is a lineage split that resolves at merge; three predate this work). Offline 578 passed. Handoff `2026-09-29-synth-targets` set done and archived.

## [2026-10-04] lint | land the V_dyn rework decision page on synth-targets | claude
- Added decisions/2026-09-29-vdyn-rework, verbatim from `claude/dataset-layout` commit `9afe75f` (decided 2026-09-29: two-call synthesis; interface from seed + app source; probe menu with per-seed expectations; no patched-library differential). It was the one page of that branch's three wiki commits missing here; the other two commits' handoffs and pages are already on this branch in later versions. Resolves the dangling `[[2026-09-29-vdyn-rework]]` links from decisions/2026-09-30-synth-targets. Also adds `.claude/worktrees/` to .gitignore from the same commit. Decided in the alignment review with Cathrine's work (handoff 2026-10-01-align-with-cathrine, P18 item 2).

## [2026-10-04] decision | synth-targets: verified LLM recipe and safe-alternatives note in the app prompt | claude
- Decision 20 (revises decision 7 for two fields): the app prompt reads `sink_recipe` only when `sink_recipe_provenance` says LLM-written and run-verified, and Cathrine's `safe_alternatives_note`; the safe-variant rule now covers flags and configurations. Trigger: a transitive live run admitted 1/3 (wrong constructor keyword for ai-prompter, missing `asyncio.run` for terminal-controller). Hand-written paper10 recipes stay unused. 22 golden app prompts regenerated, PoC prompts unchanged, offline 583 passed. Not yet run on Docker or live.

## [2026-09-29] decision | seed harvester ported into vexds.harvest | claude
- Added decisions/2026-09-29-seed-harvester (old->new map, behaviour, fixes) and sources/2026-09-29-paper10-harvest (field-by-field comparison with the hand-written seeds); updated index.

## [2026-10-05] decision | harvester fixes from the PR #27 review | claude
- Updated decisions/2026-09-29-seed-harvester ("Fixed after review"): aliases only, PyPI-first versions, raw sinks not eligible, resolved module must belong to the package, validate on a missing path, token on redirects, cache out of /tmp. Paper-10 rerun: ply and utcp-cli drop from eligible to rejected_buildable (raw-sink picks); nothing else changes.

## [2026-10-01] lint | vexds report rq1 found no samples in lineage-layout datasets | claude
- `load_samples` globbed `<seed>/*.json`; since the dataset-layout change samples are at `<seed>/<lineage>/sample.json`, so the report counted 0 and crashed (ZeroDivisionError). It now reads both layouts. On copies of the committed datasets: paper10 N=84 d=0%, paper10-direct N=112 d=3.57%, matching the rerun source pages. Regression test: tests/unit/test_rq1_report.py.

## [2026-10-07] fix | synth-targets: fixes from the PR #33 review | claude
- Decision 21 in decisions/2026-09-30-synth-targets: the PoC audit flags a connection to the SSRF canary (a PoC could fake pyjwt's SSRF); the benign run no longer overwrites the exploit run's audit records; `--benign` read from code; model file names checked; an infra error retries the same pair then stops the seed; `with` for the candidate context; no host paths from `--reuse-app`; PoC rules say "below" (22 golden PoC prompts).
- Recorded: `poc_client` is decisive (the PR text said recorded-only); RQ1 attempt counts change meaning; the paper10 datasets replay from `05e1120`.
- Offline suite 641 passed.

## [2026-10-07] fix | synth-targets: one source for the PoC's time limit | claude
- The client prompt said "stopped after 20 s"; V_dyn stopped clients at min(seed timeout, 20) = 10 s. `spec.models.poc_time_limit` is now read by V_dyn and the PoC prompt; a test pins them together. Decision 21. Offline suite 667 passed.

## [2026-10-07] code | code pass phase A: P8 two-part fq_call, CodeQL head fix | claude
- New decisions/2026-10-07-alignment-code-pass. 10 seed files moved to `Head.name` (not 3: the transitive seeds had bare class names too); `VulnLocation` rejects a one-part `fq_call`; `translate_sink` no longer repeats the head (4 seeds had impossible chains such as `yaml.yaml.load`); rule D19 dotted only.
- Offline suite: 705 passed, 2 failed (`test_harvest.py`, waiting for `claude/v2-align`'s two-part emitter).

## [2026-10-07] code | code pass phase B: P5 marker path, canary port, reach default | claude
- decisions/2026-10-07-alignment-code-pass, P5 section: SSRF probe's own marker; `side_effect_path` and `canary_port` out of the model; `fs_marker` retired; canary port 9301 for all; `require_library_reach` true by default with a load check, explicit false in 7 seeds; no import-name default for `library_reach_file` (reasons recorded).
- Offline suite 732 passed, 2 failed (the known `test_harvest.py` pair).

## [2026-10-07] code | code pass phase D: P11 provenance shape, P13 temperature | claude
- decisions/2026-10-07-alignment-code-pass, P11 + P13 section: `version`, `prompt_sha`, `temperature` per synth target; template versions guarded by fingerprints in `golden_prompts/VERSIONS.json`; `vexds build --temperature`.
- Offline suite 743 passed, 2 failed (the known `test_harvest.py` pair).

## [2026-10-07] code | code pass: F2 PoC role in sample.json, F3 argv/env coverage | claude
- F2: `poc.role` and `poc.transport` in `sample.json`. F3: argv and env fixture seeds plus 4 Docker tests, all passing. Offline suite 765 passed, 2 failed (the known `test_harvest.py` pair).

## [2026-10-07] fix | synth-targets: PR #33 review round 2 | claude
- Decision 21, round 2: a Docker failure verdict carries `infra_error` and is retried then stops the seed (no app regeneration; OOM stays the app's); the PoC trace is cleared at the start of every `v_dyn` run; `vexds replay` refuses pre-rework programs and names `05e1120`; `paper/README.md` pins it; `reused_from` keeps the dataset name; two text fixes.
- Open: delivery proof for not_affected verdicts (liveness probe with an arrival signal), not implemented. Offline suite 678 passed.

## [2026-10-07] fix | synth-targets: not_affected requires delivery (`poc_delivered`) | claude
- New liveness probe `poc_delivered` (decision 21, round 2): http = the accepted-TCP-connection counter rose while the client ran; CLI = the builder printed a payload. Closes the last blocker of the PR #33 round-2 review (a PoC that raised, posted to a dead port or did not exist confirmed every not_affected mutant).
- Found while testing: reading the connection table after the run misses connections the client resets (urllib closes without reading the body); a counter does not. Offline suite 719 passed.

## [2026-10-08] fix | synth-targets: one definition of "transitive" | claude
- Decision 21, round 2: `is_transitive(seed)` reads the `location.transitive` flag for the prompt builder, parser, gate and V_spec; `Seed` rejects a seed whose `reach_via`, flag and `app:` block disagree; `run_seed` splits `has_app` from `transitive`. All 25 committed seeds pass. Offline suite 750 passed.
- Docstrings: dropped the `wiki/suggestions/...` references and fixed stale file names (PR #33 inline comments).

## [2026-10-11] fix | synth-targets: PR #33 review round 3 (Cathrine) | claude
- Decision 21, round 3: `runnable` is the app's liveness again, not including `poc_delivered` (a regression: it threw a running app away in `blame()` and changed the recorded field); a not_affected verdict requires the required probes to be measured; the PoC audit flags `sqlite3.connect` (stopgap); the pre-rework refusal is in `assemble_context` (export and realism too); the benign run reads its own builder status. Offline suite 758 passed.

## [2026-10-01] decision | issues and board on qcri/vex-ds and qcri project 35 | claude
- Added decisions/2026-10-01-issue-tracking (old-to-new map, conventions, leftovers); archived handoff/2026-09-28-issue-migration.

## [2026-10-04] decision | harvester --resolve runs in the Docker sandbox (#28) | claude
- Updated decisions/2026-09-29-seed-harvester: the three resolver probes run in a container of the per-CVE image (no network, no host mount, non-root, read-only, time limit); every result is cached; no Docker means a clear error, with no host fallback; the venv code is removed.

## [2026-10-11] decision | a failed resolver probe is a gap, not a fact (PR #32 review) | claude
- Updated decisions/2026-09-29-seed-harvester: `probe_failed` status, script hash in the cache key, output cap and shape check, package names validated before the image build; index no longer says `--resolve` is unsandboxed.

## [2026-10-05] decision | schema v2 aligned with the SYNTH and V_dyn rework | claude
- Added decisions/2026-10-05-schema-v2-alignment (P4 no poc.yaml and `app.launch`, P5 no canary, P7 optional `sink_recipe`, P8 two-part `fq_call`); updated index.

## [2026-10-12] decision | an annotated example v2 seed (ply) | claude
- Added tests/fixtures/seeds_v2/ply-cve-2025-56005, the reference seed the harvester's output is measured against (four commented files, buildable), and its tests, including a comparison with the harvester's live draft (8 known gaps); schema v2 now accepts a checked empty `[llm]` list. Updated decisions/2026-10-05-schema-v2-alignment.

## [2026-10-12] decision | harvester: failed fetches not cached, GHSA ids take their CVE dates, CPE names checked (#30) | claude
- Updated decisions/2026-09-29-seed-harvester. Paper-10 rerun: versions and disclosure dates unchanged; ply's PyPI name now comes from the CPE vendor match.

## [2026-10-01] ingest | safe alternatives from each seed's fix (RESCUE experiment and --safe-alt, issue #18) | claude
- Added sources/2026-10-01-safe-alternatives-run: per-CWE (RESCUE) vs per-seed extraction on the 10 paper CVEs; 4 of 5 real fixes have no drop-in function (upgrade is the safe alternative); the note caught monai's wrong c.api. Updated the harvester decision page and index.

## [2026-10-01] decision | exploit labels come from MITRE CWE/CAPEC, not hand-written kind/effect (issue #19) | claude
- Added `vexds seed import-cwe` and resources/cwe_catalog.json (969 weaknesses; CWE 4.20, CAPEC 3.9). Each sample's cve block carries `weaknesses` (MITRE name, Common Consequences, CAPEC patterns) and `weakness_catalog` (versions).
- Dropped `exploit.kind`/`expected_effect` from the seed model, samples, harness.json and the run DB (current-format seed files still load; v2 seeds must drop the `exploit:` block), and from schema v2 and the harvester. SYNTH's PoC prompt names the weakness from MITRE (`build/prompt.py` since #33; catch-all CWEs left out when a specific one is present). The hand-written kind->effect file on branch claude/exploit-kinds was set aside. Added decisions/2026-10-01-mitre-weakness-labels.

## [2026-10-05] ingest | stripped-library experiment on PyYAML; mutation profiles (#16) | claude
- Added raw/2026-10-05-vcnp-strip-experiment (script and output) and suggestions/literal-vcnp-stripped-library: removing the vulnerable constructor and its registration from PyYAML 5.3.1 stops the CVE's exploit and keeps the library working; removing definitions alone breaks import. The paper's PyYAML sample (`Loader=yaml.Loader`, `python/object/apply`) also fires on the fixed 6.0.1.
- Mutation dispatch now reads resources/mutation_profiles.yaml (stage 1 of #16; no behaviour change).

## [2026-10-05] ingest | fixed-version check of the paper10-direct affected samples | claude
- Added raw/2026-10-05-fixed-version-check and sources/2026-10-05-fixed-version-check: 3 samples stop firing on the fixed release (banks, giskard-agents, ai-prompter), 3 still fire (PyYAML: unsafe Loader; utcp-cli: the app re-implements the sink; PyJWT: to examine), terminal-controller has no known fix, ply and snorkel have no later release, monai pending.

## [2026-10-11] decision | justification definitions; mutation profile mapping from #16 | claude
- Added decisions/2026-10-11-justification-definitions (agreed on #16). Updated decisions/2026-10-05-mutation-profiles: Mohannad's CWE mapping, `per_seed` CWEs and the seed's `mutation_profile` field; no built sample changes yet. The relabel itself is not implemented.

## [2026-10-13] decision | mutation forms per justification, with a status | claude
- Updated decisions/2026-10-05-mutation-profiles: Jawed's target table as forms per justification (built / planned / retiring); a mutation may name its form; defaults keep today's transformers.

## [2026-10-14] decision | swap and drop_component retired; IMAE reason; template-injection seeds on unsafe_parser (PR #41 review) | claude
- Updated decisions/2026-10-05-mutation-profiles and decisions/2026-10-11-justification-definitions (CNP keeps the manifest, swap retired, dead function, monai): retired forms are refused with the reason, so no VCNP or CNP samples until strip and the image transformer exist; stricter file checks; `form` and `mutation_profile` checked at seed load.

## [2026-10-13] decision | the benign run decides for not_affected; three runs in the probe menu | claude
- Decision 22 in `2026-09-30-synth-targets`: the benign run now also runs for not_affected mutants; probes `benign_no_effect` (renamed from `benign_baseline`, recorded), `benign_handled` (decisive both ways: a parent or mutant that crashes on the harmless input is rejected), `benign_answer` (recorded; mutant vs parent, decisive for IMAE later). The catalogue lists three runs (exploit, benign, fixed); `fixed_no_effect` waits for phase C (#34). `vdyn-flow` step 7b and the probe registry section updated. PoC prompt version 2 (client prints its benign response).

## [2026-10-13] decision | the fixed run: a parent must not fire on the fixed version (#34) | claude
- Decision 23 in `2026-09-30-synth-targets`: `library.fixed_version` in the seed model (values in `datasets/paper10-direct/spec/seeds`, Cathrine's rule; ply and snorkel null); the fixed run (`verify/gate.py::fixed_run`, second container, V_dyn only, probe `fixed_no_effect`, attribution) checks the final admitted parent once; a parent that fires is rejected with its lineage, no retry; unavailable when no fixed version. Docker test: the `yaml.Loader` fixture app fires on PyYAML 6.0.1 and is rejected. `vdyn-flow` updated. Not done: the dataset subcommand, a live build of the 10 seeds.

## [2026-10-14] decision | library_reach is decided by the probe menu, not by the seed | claude
- Jawed's decision. The seed flag `require_library_reach` is removed from the seed model (ignored with a warning) and from every seed we own; `library_reach` is attribution for every seed except the hand-picked `exceptions: library_reach:` in `resources/probes.yaml` (the 2 utcp-cli seeds, #34). pyjwt (direct) and the 4 pyyaml seeds now name their reach file and function. A seed without them still loads, but `vexds build` refuses it (fixes `test_unknown_advisory_is_not_buildable`). Schema v2 keeps its flag for now (Cathrine's). Updated concepts/vdyn-flow (§4, §5, §6, gotchas).

## [2026-10-14] decision | benign_handled fails a mutant that answers with a misused sentinel (C1) | claude
- `verify/probes/rerun.py`: on the not_affected direction, `benign_handled` fails when the benign answer contains `'object' object` / `type 'object'` and the parent's does not (the dead guard's `_UNSET = object()`, caught by the app and sent back). `SENTINEL_ERRORS` lives here; `build/mutate.py` on `claude/mutation-transforms` should import it after the merge. Also removed a duplicate `benign` field in `ProbeContext` left by the main merge. Updated concepts/vdyn-flow.

## [2026-10-14] decision | the seed carries no prompt_template and no cve.exploit block (P9, after #26) | claude
- Removed `synth.prompt_template` (not read since decision 7) and the `cve.exploit` block (`canonical_payload` not read since the script PoC; #26 had already dropped `kind` / `expected_effect` from the model) from the seed model, the 20 dataset spec seeds and the 7 fixture seeds; old files still load, the keys ignored. The harvester's legacy draft no longer writes either (Jawed: we change it in our PR). Strict loading (unknown keys fail) is a follow-up: recorded `seed.json` files in the committed datasets still carry old keys. PoC prompt version 3 after the #26 merge. Updated concepts/vdyn-flow §5.

## [2026-10-14] decision | schema v2 drops require_library_reach too (#12) | claude
- Cathrine on #12: include it in our PR. `spec/v2.py` `VDyn` loses the flag (v2 refuses it as an unknown key); the ply reference seed drops it. A v2 seed without `library_reach_function` lists it in `unverified`: valid, not buildable, and `vexds seed validate --buildable` names it (test added). Superseded notes on decisions/2026-10-07-alignment-code-pass and the synth-targets probe table; concepts/vdyn-flow updated.

## [2026-10-14] decision | fixed_version: only an advisory-named fix counts (#42 review) | claude
- Cathrine's rule revised at her request (Jawed agreed): no "next or latest release" fallback. terminal-controller (0.1.9, still fires, possibly never fixed) and ai-prompter (0.4.0) become null (unavailable, not blocking), like ply and snorkel. Decision 23 in `2026-09-30-synth-targets` and the seed model comment updated.

## [2026-10-12] query | mutations: one page per justification, the chosen forms | claude
- New concept pages `mutations` (shared rules, order, ownership, Table 1 per seed, Table 2 VCNP techniques) and `mutation-cnp`, `-vcnp`, `-vcniep`, `-vcca`, `-imae`. Decisions by Jawed 2026-10-12: CNP keeps the library in the manifest and removes it from the image; VCNP = T1 strip (version unchanged, so not `fixed`; backports not counted), strip target from the PoC's call stack and the fix diff, not `fq_call`; VCNIEP = dead guard (names bound in `else`) or dead function, the swap and the unimported module dropped; VCCA = a literal from a harvester LLM field; IMAE = CWE pattern + an LLM allowlist, SYNTH told the allowlist. Evidence: the 2026-10-12 read of the paper apps and of the 10 libraries' releases (mutation-transforms handoff); nothing built or run.

## [2026-10-13] decision | mutations: VCCA and IMAE values come from the parent's benign request | claude
- `mutation-vcca`, `mutation-imae`, `mutations` updated: the VCCA constant and the IMAE allowlist are taken at build time from the value the parent's benign request (`poc.py --benign`) delivers to the sink, not from LLM seed fields `vcca_constant` / `imae_allowlist` (decided by Jawed with Cathrine on #16, 2026-10-13: the harvester knows the library, not how a given app uses it). Cathrine's profiles PR goes first; the transformers are built on main after it. Open: how the value is captured (probe on the benign run, or read from the PoC).

## [2026-10-13] code | VCNIEP dead guard binds the guarded names to None (option a) | claude
- `build/mutate.py` `_GuardLocationWithFalse`: `else: <name> = None` for every name or attribute the guarded line binds. On the 10 paper apps: no more NameError; 5 mutants run on a benign request (pyyaml, terminal-controller, monai, snorkel, ply), 5 still fail where the next line uses the value. `mutation-vcniep` records option (b) (guard the dependent lines, neutral value by use) for later, and the gap that errors caught by the app pass `benign_handled`. Tests: `tests/unit/test_dead_guard.py`.

## [2026-10-14] query | mutations: the open decisions for the next forms | claude
- `mutations` gains "Open decisions": D1-D9 (dead function stub, its V_spec check and seeds; app-caught errors in the benign answer; VCCA value capture and path sinks; one-value IMAE allowlist; branch for the CNP/VCNP images; hand-written strip spec), each with options and a recommendation, plus the three still open from 2026-10-12. Not answered yet.

## [2026-10-14] decision | VCNIEP: the dead function is deferred | claude
- Jawed: only the dead guard for now. `mutation-vcniep` form 2 records why (today's V_spec wants `if False:` and would reject a correct dead-function mutant; it needs a "no caller" check, conservative about dicts, callbacks, decorators, `self.`) and that it is still a good idea, to revisit only if needed. D1-D3 on `mutations` marked deferred.

## [2026-10-14] decision | mutations D4-D7 answered; the dead guard binds a sentinel | claude
- Jawed: D4 a marked value for now, under a name that is not obvious (`_UNSET = object()`, the common idiom; a misuse fails with "'object' object ...", `mutate.SENTINEL_ERRORS`), the build-time refusal kept as the recommendation for later; D5 a probe at the sink in the parent's benign run; D6 a benign file (its content captured by that probe); D7 one value. D1-D3 recommendations kept for when the dead function is picked up. `mutation-vcniep`, `mutation-vcca`, `mutation-imae`, `mutations` updated; `build/mutate.py` and `tests/unit/test_dead_guard.py` changed. To do on `claude/code-pass`: `benign_handled` fails on a sentinel error in the benign answer.

## [2026-10-14] decision | mutations: D8 on the code pass; how the VCNP strip is made | claude
- D8 = (a): CNP/VCNP per-mutant images on `claude/code-pass`, like the fixed run. `mutation-vcnp` gains "How the strip is made" (spec, second image, evidence, what the sample keeps; ply example) with D9a-d open.

## [2026-10-14] decision | VCNP strip: V_spec and V_stat read the modified library; the end-to-end flow | claude
- Jawed: V_spec checks the installed (modified) library, not the app; V_stat (b) runs CodeQL over the app and the installed library; functionality is tested per seed (benign answer = the parent's, decisive for strip; a library smoke test). `mutation-vcnp` "How the strip is made, end to end": spec -> patched file from the installed copy -> mutant image -> verify in that image -> what the sample stores. D9a-d and the order still open.

## [2026-10-14] decision | VCNP spec in the seed's mutation file; LLM strip specs later; how IMAE's check is placed | claude
- Jawed: D9a by hand now, the harvester's LLM later (proposal, kept only if running it passes); D9b the `strip:` block lives in the seed's own mutation file (v2 `mutation.yaml` / v1 `mutations:`). `mutation-vcnp` has the example block and why not the profile file. `mutation-imae` "How the check is placed": the tainted argument, the D5 value, `raise ValueError`. `mutations` gains "Decisions so far and recommendations for later", the summary of 10-12 to 10-14.

## [2026-10-14] decision | VCNP is a patch in the installed library (the patch flow); D9's hand-written strip superseded | claude
- Agreed in person by Jawed and Cathrine (#16): the CVE's fix, checked by an LLM, or an LLM-written fix, applied to the installed library at the affected version; a backport counts. Jawed answered Cathrine's Q2 (the patch flow covers deletions) and Q4 (LLM fix for seeds with none, recorded); Q1 (check-only library fixes) and Q3 (checking an LLM fix) go to Mohannad. `mutation-vcnp` gains "The patch flow"; `mutations` notes D9 superseded. Merged `claude/code-pass` into this branch (C6).

## [2026-10-14] code | D5 built: the benign run records the sink's arguments (benign_sink_args) | claude
- `verify/dyn.py` coverage runner: in the benign run only (`sink_capture_env`), a profile hook records the first 3 calls of the sink (`fq_call`'s function, `Head.name` method or constructor, in the library's own files): parameter reprs (capped) and whether each is a literal; armed only once the library's top package has finished importing. New recorded probe `benign_sink_args` (`probes/rerun.py`, catalogue, `benign_run`). Tests: `tests/unit/test_sink_args.py` (real runner, fake library) and two Docker tests (stdin builder; threaded http server). Next: D6 file content for path sinks, then hand the value to VCCA / IMAE. Updated concepts/mutation-vcca, concepts/vdyn-flow.

## [2026-10-14] code | VCCA takes the parent's benign value; a VCCA mutant must still reach the sink | claude
- `build/mutate.py`: `MutationContext.sink_calls`; the VCCA transformer replaces each attacker-controlled argument with the value the parent's benign run recorded for that parameter (fluent constructors via `Head.__init__`, now also captured), refusing when there is none, it is not a literal, or it is a file path (D6). `MutationResult.benign_values` -> sample `mutation.benign_values`. `build/run.py` and the CLI pipeline pass `parent_sink_calls(aff)`. `registry.JUSTIFICATION_BENIGN_ROLES`: `benign_sink_args` is liveness for VCCA mutants (`verify` -> `v_dyn_baselined` -> `_benign_run` carry the justification). Tests: `test_vcca_benign_value.py`, `test_benign_run.py`. Updated concepts/mutation-vcca.

## [2026-10-14] lint | mutation pages brought to the current state for readers coming from #16 | claude
- `mutations` opens with a current-state table (built / agreed / open on #16); Tables 0 and 1 give VCNP as the patch flow and IMAE as open; Table 2 and the backport line marked as history. `mutation-vcnp` leads with the patch flow, the strip design moved under "History"; no recommendation on how to check an LLM fix (Jawed). `mutation-imae` gets a status box: open, the one-value allowlist overlaps VCCA, options (a)-(c). `mutation-vcniep` to-do: C1 and the swap's retirement done.

## [2026-10-14] code | D6: a VCCA mutant of a file-path sink ships the parent's benign file | claude
- Runner: a sink argument that is an existing file has its bytes saved beside the trace under a hash name (<= 1 MiB); the reading keeps name/size/hash. `run.py` reads them once after the parent is admitted (`parent_sink_files`); the VCCA transformer ships them beside app.py (`vcca_benign_<hash><ext>`, a literal relative path) via `file_overrides` (bytes now allowed: staging, `progstore.materialize`), removed after the mutant; obfuscations of a mutant now archive all its files (also fixes CNP's manifest). Tests in `test_sink_args.py`, `test_vcca_benign_value.py` (monai paper app). Updated concepts/mutation-vcca.

## [2026-10-14] code | the harness image has two Python environments (for CNP) | claude
- Jawed: separate environments for our tools. `docker/harness.Dockerfile` installs vexds + analysers (bandit, libcst, semgrep) in `/opt/vexds-venv`; the app, its pinned library, coverage and the PoC use the system Python (`pip`, `python` unchanged on PATH; the venv's bin last). The harness driver runs with `/opt/vexds-venv/bin/python` (`sandbox/docker.py` `HARNESS_PYTHON`, replay Dockerfiles); direct replay images install coverage for the app's Python. Effect: a CNP image can `pip uninstall` any library, PyYAML included, without breaking the oracle; `pip check` on the app's environment is clean (vexds no longer shares PyYAML 5.3.1). Full Docker suite on rebuilt images: 1133 passed, 1 skipped.

## [2026-10-14] code | CNP built: uninstall_from_image | claude
- Jawed's choices: `_UNSET` in the absent path; separate envs for our tools (harness venv); direct seeds use the same requirements.txt the tools see (`progstore.build_manifest`). Transformer `_apply_uninstall_from_image`, form marked built in `mutation_profiles.yaml`; manifest kept and required (V_spec flipped: must still declare); image `ensure_uninstalled_image` (pip uninstall + pip check) used by `vexds build`, `vexds run` and replay; benign-run probe `component_absent` decisive for CNP. Docker test on PyYAML passes. Updated concepts/mutation-cnp, concepts/mutations.

## [2026-10-15] decision | VCNP decided for now, as a test | claude
- Jawed: VCNP uses the CVE's upstream fix when there is one, applied to the affected version (a fix that only adds a check counts: pyjwt, utcp-cli); with no upstream fix (ply, snorkel, terminal-controller) an LLM writes one and Jawed reads each patch by hand. A test, reviewed on its first results; the options not chosen (no sample for check-only fixes; PoC only, or a second payload, to accept an LLM fix) are kept on `concepts/mutation-vcnp.md`. Noted there too: `fq_call` stays present in every case, so V_spec checks the patch is applied, not that the call is absent. Pages: `concepts/mutation-vcnp.md`, `concepts/mutations.md`.

## [2026-10-18] decision | VCNP is a dummy function (a test) | claude
- Jawed, from his supervisor's idea: every function the CVE's upstream fix changes is replaced in the mutant's image by a dummy that raises the library's own error (`VEXDS-VCNP: vulnerable code removed`); no upstream fix, no VCNP for now (ply, snorkel, terminal-controller). Targets in the seed's v2 `mutation.yaml`. Two VCNP-only probes: `vcnp_dummy_reached` (PoC run, coverage) and `vcnp_handled` (harmless run; HTTP or CLI; only the dummy's error is accepted); #42's `benign_handled` / `benign_answer` recorded only for VCNP. Replaces the 2026-10-15 patch-flow test; options not chosen kept. Pages: `concepts/mutation-vcnp.md`, `concepts/mutations.md`.

## [2026-10-18] code | VCNP dummy function built as components | claude
- `build/vcnp_dummy.py` (transformer, libcst, refuses a base error the module cannot see), `verify/vcnp.py` (the dummy's shape, V_spec `dummies_applied`), probes `vcnp_dummy_reached` (PoC run, liveness for VCNP mutants) and `vcnp_handled` (benign run; replaces `benign_handled` as the decisive check for VCNP only), the runner's `_vcnp_dummies` (finds dummies by shape). `v_dyn` now takes the mutant's justification for the exploit run's roles. `strip` renamed `dummy_function` (planned). Not wired: the mutant's image and the build (after #46 step 4). Tests: `tests/unit/test_vcnp_dummy.py`.

## [2026-10-19] decision | #34: the monai seed's sink is pickle_operations (CVE-2025-58757) | claude
- Jawed chose to keep the CVE and move the sink (not re-key to GHSA-89gg-p5r5-q6r4): `datasets/paper10-direct/spec/seeds/monai_cve_2025_58757.yaml` now names `monai.data.utils.pickle_operations` (library reach on it); the old sink `algo_from_pickle` belongs to the other advisory, which is why the parent still fired on 1.5.1. 1.5.1 deletes `pickle_operations`, so the fixed run cannot start the app there and reads "not measured" (recorded, not a pass). VCNP's dummy for monai is the app's own call. Pages: `concepts/mutation-vcnp.md`, `concepts/mutations.md`.

## [2026-10-14] decision | harvester follow-ups from the #39/#40/#29/#32 reviews | claude
- Updated decisions/2026-09-29-seed-harvester: unsettled records refetched after a day, incomplete v2 dates flagged, rejected GHSA aliases excluded, ids checked, bare picks as `<module>.name`, stdlib walks refused, fixes fetched as `.diff`, `--no-cache` reruns the resolver; run batches with `GITHUB_TOKEN`.

## [2026-10-14] lint | handoffs of merged work archived | claude
- Archived seven handoffs whose PRs merged (#27, #26, #29, #32, #41, #39, #40); their still-open items are in handoff/2026-10-14-cathrine-open-work.md. Jawed's kubectl-real-app handoff left as is.

## [2026-10-14] decision | schema v2 takes the mutation profile, not `category` (stage 2 of #16) | claude
- Updated decisions/2026-10-05-mutation-profiles (stage 2, schema v2 part): `mutation_profile` replaces `category` in v2 seeds; an undecided profile makes a draft not buildable rather than invalid; paper-10 v2 drafts 9 of 10 valid (was 5).

## [2026-10-15] decision | #43 review: a bare method found in a class keeps its class; settled() refetch is expected | claude
- Updated decisions/2026-09-29-seed-harvester: the resolver reports `via_class`, and only then the c.api keeps the defining class; a CVE with no GHSA or CWE is refetched daily by design.

## [2026-10-15] decision | harvester: CVE.org/NVD `disputed` tag excludes a CVE | claude
- Updated decisions/2026-09-29-seed-harvester: the tag counts like the `** DISPUTED` prefix; ply's CVE-2025-56005 is tagged on both (question on #46).

## [2026-10-20] ingest | #34 trial rebuilds of pyyaml, utcp-cli, monai | claude
- New sources/2026-10-20-34-trial-rebuilds: 0/45 at first; causes: the PoC created `/tmp/vexds_watch` (36/45 flagged by the PoC audit) and the app could not call the new utcp-cli/monai sinks (#54). pyyaml on PoC prompt v4: parent and VCCA admitted, dead guard rejected (sentinel in the answer, #49).

## [2026-10-20] code | PoC prompt v4: the watched directory exists; the script must not touch it | claude
- `resources/probes.yaml` `fs_region` effect line; `PROMPT_VERSIONS[poc]` 3 -> 4; golden snapshots regenerated (Jawed, option b).

## [2026-10-20] decision | pyjwt stays in the paper set; its parent waits on a file-read witness (#53) | claude
- Jawed. `mutations` and `mutation-vcnp` updated (it had been marked "deferred" without a decision). Sink recipes for seeds whose call form the model cannot guess: #54.

## [2026-10-18] decision | v2 migration: build reads v2 through an adapter, two phases (#46, step 0) | claude
- New decisions/2026-10-18-v2-migration (draft, for Cathrine's review): steps 0-8 with owners (loader and `category` removal: Cathrine; `forms:` done on `claude/v2-mutation-forms`), her #46 field list as the adapter's specification with her gap fixes, direct provided apps refused in phase 1 (point 8), ply (CVE-2025-56005, tagged disputed) dropped from the paper set. Handoff `handoff/2026-10-15-v2-migration.md` updated.

## [2026-10-20] decision | v2 migration page: Cathrine's review applied | claude
- decisions/2026-10-18-v2-migration: steps 1 done (#42, #45 merged), 2 and 3 open as PRs next; step 6 needs both pyjwt seeds to set `mutation_profile` first; what dropping ply touches (Cathrine's PR with #52.4); monai replaces ply as the v2 reference fixture (fixed run reads "unavailable" on 1.5.1; needs a verified sink recipe to build, #54).

## [2026-10-20] lint | duplicated log entry removed; overview handoff brought up to date | claude
- Removed the second copy of "[2026-10-05] decision | harvester fixes from the PR #27 review", brought back by the #28 rebase (86d2c44); the original (9056707) stays. handoff/2026-10-14-cathrine-open-work.md: state after #42, #45, #47 merged and the next steps on Cathrine's side.

## [2026-10-21] decision | Feature-off mutations raise a deliberate error, checked by where it was raised | claude
- Jawed. `decisions/2026-10-21-feature-off-expected-error`; work in `handoff/2026-10-21-feature-off-expected-error.md` (PR #57). Replaces `_UNSET` and `SENTINEL_ERRORS`; to be agreed on #49.

## [2026-10-21] code | Dead guard and CNP raise the feature-off error; `feature_off_*` probes; `_UNSET` and `SENTINEL_ERRORS` removed | claude
- PR #57 branch. `mutation-vcniep`, `mutation-cnp`, `mutations`, `vdyn-flow` updated (the `_UNSET` text kept as history).

## [2026-10-21] code | CNP guards every line using the guarded import; feature-off tested on 4 parents (8/8 admitted) | claude
- Found by the new feature-off check: CNP left `p = Prompt(body)` unguarded (banks, ai-prompter, snorkel). Results on the decision page.

## [2026-10-21] decision | VCNP: renamed dummy on fq_call, app calls the new name; V_spec library first | claude
- Jawed, after the target test (`sources/2026-10-21-vcnp-target-test`): dummy on fq_call, def renamed to `<name>_v2` (neutral, option b) with the library's own references, app rewritten. `mutation-vcnp` updated (the 10-18 fix-diff target kept as replaced; pyyaml and pyjwt fix targets corrected). Components on `claude/vcnp-rename` (`979c1a5`), not wired. All 4 seeds with a parent admitted in the test.

## [2026-10-22] code | VCNP built in PR #57: renamed dummy raising the feature-off error, wired into the build | claude
- Jawed: VCNP goes in #57 with the dead guard and CNP. `dummy_function` built; `feature_off_*` decide VCNP (the `vcnp_*` probes and `VexdsVcnpRemoved` removed); `harness.json` `vcnp`; library-first V_spec; mutant image; archive + replay. `mutation-vcnp`, `mutations`, the decision page updated.

## [2026-10-22] code | #57 review fixes: CNP imports, VCCA keywords, feature-off checks, whole-statement guards, VCNP rename | claude
- Cathrine's #57 review (points 1, 4-7, 9) and three gaps found with #56's recipes: CNP guards every import of the uninstalled package; VCCA replaces taint inside keyword values, refuses an unchanged mutant, V_spec accepts container constants; the runner reads a transitive wrapper's raise; both runs need the raise and no other error, an unmeasured harmless run rejects a feature-off mutant; dead guard and CNP wrap a whole statement whose header holds the site; VCNP rename stays in its class, follows relative imports and module attributes, refuses aliases, hashes the archived library and replays it in its own image. Pages: mutations, mutation-cnp, mutation-vcca, mutation-vcniep, mutation-vcnp, 2026-10-21-feature-off-expected-error.

## [2026-10-22] decision | VCNP without rename: fq_call's body becomes the dummy in place | claude
- Jawed: the renamed dummy (`<name>_v2`, 10-21) is dropped; fq_call keeps its name, the app stays the parent's, the tools get the modified library. Removes the `_v2` mark (#57 review, point 3) and the utcp-cli abstract-method break. V_spec = the library check; V_stat expects the alert. mutation-vcnp, mutations updated.
- `vexds build --reuse-app` also re-stages a direct seed's admitted parent (#57 review, point 8).

## [2026-10-22] code | one seed per profile end to end: VCCA constructor and inherited sinks, recipes, CNP declared | claude
- Runs on unsafe_parser (pyyaml, banks, ai-prompter, snorkel, monai) and sanitizable_input (terminal-controller, utcp-cli): VCCA takes a receiver's constructor value; the harmless run records inherited sinks and constructors (3 calls per name); utcp-cli, monai, terminal-controller carry hand-written, run-checked recipes (decision 20 revised: a verified human recipe is used); terminal-controller pins `mcp<2`; the seeds declare CNP. mutation-vcca, 2026-09-30-synth-targets updated.

## [2026-10-22] decision | v2 migration page: step 4 done (#58), what it does not cover yet | claude
- decisions/2026-10-18-v2-migration: step 4 done; category from the profile; bandit engine still needs its rule; the optional port and `system_deps` refused until #57; `forms:` not read; skip reasons not carried; a v2 seed file passed alone is refused with a hint; the follow-ups after #57.

## [2026-10-25] decision | VCNP replaces the functions the fix changes (`vulnerable_functions`), fq_call's def without them | claude
- Jawed, option (b) of #62 (Cathrine's #46 proposal). `decisions/2026-10-25-vcnp-vulnerable-functions`; `mutation-vcnp` and `2026-10-21-feature-off-expected-error` updated. pyyaml, utcp-cli, monai seeds declare them; the rename code is removed.

## [2026-10-25] code | VCNP refuses async-generator targets; replay checks the file a dummy replaces | claude
- Cathrine's question on #57. `decisions/2026-10-25-vcnp-vulnerable-functions` updated.

## [2026-10-20] decision | harvester: a run-verified sink_recipe (#54) | claude
- Updated decisions/2026-09-29-seed-harvester: `--recipe` and `vexds seed recipe` write the sink's call form with the judge's model and keep it only once running it in the sandbox entered the sink; written with `by: llm, verified: true` for decision 20's reader.

## [2026-10-20] ingest | live sink_recipe runs on utcp-cli and monai (#54) | claude
- Added raw/2026-10-20-sink-recipe-live: three runs; run 3 verified both seeds on the first attempt after two parser fixes and the import paths in the prompt.

## [2026-10-25] decision | the recipe check follows the input, not only the call (#56, #57 review) | claude
- decisions/2026-09-29-seed-harvester: a recipe passes only if the harmless INPUT reaches the reach function's arguments and, when it returns something, its result. Replaying the 20 Oct recipes: utcp-cli (the `{message}` placeholder) now fails, monai passes.

## [2026-10-25] ingest | the recipe generator now writes utcp-cli and terminal-controller itself | claude
- Added raw/2026-10-25-recipe-generation: with the input-following check and prompt v4 (the reach function's and direct callees' source), utcp-cli is verified on the first attempt and terminal-controller on the third; prompt v3 could not do utcp-cli. Updated decisions/2026-09-29-seed-harvester.

## [2026-10-25] update | sink recipe: the check after the #56 review, prompt v5, Jawed's three recipes generated | claude
- decisions/2026-09-29-seed-harvester: two harmless inputs whose results must differ, no error after entering, the sink gets INPUT itself, INPUT read as code, a reach outside the library (`--reach pickle.loads`), the reach named in the prompt.
- Added sources/2026-10-20-sink-recipe-live and sources/2026-10-25-recipe-generation (Jawed's review: no sources page for the two raw folders); raw/2026-10-25-recipe-generation gets the v5 runs: monai, utcp-cli and terminal-controller verified on the first attempt in Jawed's call forms.

## [2026-10-25] code | VCNP: terminal-controller's dummy on run_command, snorkel's named; the decision agreed by Mohannad | claude
- Mohannad on #57: option (b) yes; terminal-controller's `execute_command` only awaits `run_command`, which makes the shell call. `decisions/2026-10-25-vcnp-vulnerable-functions` now stable.

## [2026-10-22] query | how each mutation is applied: strict rules with their edge cases (#57) | claude
- Added suggestions/mutation-rules: rules for every mutation, then per justification what we change, what must hold after, how it is verified and the edge cases from the #57 review (handled, refused, bug, open). Its visual version is a team page that edits itself (Edit, Save, comments per edge case), linked from the README.

## [2026-10-22] ingest | team pages: HTML snapshots of "How VEX-DS works" and the mutation rules page | claude
- Added raw/2026-10-22-team-pages (the HTML of both pages, with their links).

## [2026-10-25] fix | mutation rules brought up to date with #57 at 6d9d07a (#62 review) | claude
- suggestions/mutation-rules: VCNP is option (b) (the seed's vulnerable_functions, pending Mohannad); about a dozen edge cases now handled (CNP compound statements, transitive feature-off, VCCA keyword expressions, partly guarded dead guards refused, replay hashes); new bugs (an alias next to a direct call, non-parameter taint in VCCA, the VCNP fallback breaking the library's own callers); rules 1, 5, 6, 7 and 9 corrected; rule 10 (merge gate) proposed by Jawed; decisions 2 and 3 settled; one list of rules (concepts/mutations.md to point here).

## [2026-10-25] decision | mutation rules: Mohannad's answers on #57 (VCNP (b) and rule 10 agreed) | claude
- suggestions/mutation-rules: VCNP option (b) and rule 10 agreed (rule 10 with his caveat: the gate shows nothing broke, not that labels are right); terminal-controller's VCNP target is `run_command`, not `execute_command` (to change on #57); async generators refused and replay's original-file check (#57, e71eafb).

## [2026-10-25] fix | sink recipe: follow-ups to Jawed's #56 approval | claude
- decisions/2026-09-29-seed-harvester: a reach outside the library counts only inside the sink and on INPUT itself; a third run on the first input tells a result that changes by itself, which falls back to following INPUT into the arguments; recipe prompt v6. The sink-recipe handoff is archived (#56 merged).

## [2026-10-26] fix | sink recipe: the outside reach's known limit recorded (#64 review) | claude
- decisions/2026-09-29-seed-harvester: an outside reach matched on INPUT itself fails closed when the library copies or decodes the input first, or bound the function at import; accepting an equal copy is the follow-up.

## [2026-10-26] ingest | CISA's VEX Status Justifications (June 2022), quoted per justification | claude
- #8: `sources/2026-10-26-cisa-vex-status-justifications`, raw PDF and text; `decisions/2026-10-11-justification-definitions` gains CISA's verbatim definitions next to each mutation and where it departs.

## [2026-10-26] fix | stale text on CNP and IMAE: `mutate.py` docstring, `relabel/independence.py` notes | claude
- #11: the module docstring said CNP and IMAE were not in the registry; independence notes described the old VCNP and an unused `xi_cwe.yaml`.

## [2026-10-26] update | rules page brought up to date with main; sanitize vs validate; the forms on the two gate seeds | claude
- `suggestions/mutation-rules`: the `_v2` row dropped, terminal-controller and the fq_call fallback rows resolved, a setting row and a "switched on by an argument" row, IMAE: why the profiles differ and the candidate checks. `concepts/mutation-imae`: status 2026-10-26 (no IMAE for now: the VCCA overlap) and the sanitize-or-validate section. New `concepts/mutation-examples` (the table from Jawed's artifact, with an IMAE column).

## [2026-10-26] decision | IMAE stays open until #68 answers whether a sound check exists per profile | claude
- Jawed: no IMAE for now (the one-value allowlist is VCCA); hypothesis on #68: none for `unsafe_parser`. `concepts/mutation-imae`, `suggestions/mutation-rules`, `concepts/mutation-examples` and the 10-11 decision's IMAE row point to it.

## [2026-10-26] code | one form per justification: the retired and the unbuilt planned forms are removed | claude
- `drop_component`, `swap_safe_callable` (with `_apply_component_absent`, `drop_from_manifest`, `_apply_remove` and its classes), `dead_function`, `shipped_file`. `decisions/2026-10-05-mutation-profiles` (since 2026-10-26), `decisions/2026-10-18-v2-migration` (step 3 dropped; step 5 carries `vulnerable_functions` and the jinja2 `skip:`), `concepts/mutations` updated.

## [2026-10-26] code | v2 loader follow-ups after #57: v2 directories in vexds build, optional port, V_stat's recorded rule | claude
- decisions/2026-10-18-v2-migration: three #58 follow-ups done; system_deps (after #67) and declared skip reasons (a decision first) still open.

## [2026-10-26] ingest | sink recipes for the other paper seeds (#54 step 4): 5 of 6 verified, 2 clearly right | claude
- Added raw/2026-10-26-recipe-step4: pyyaml and banks right; ai-prompter's input in the wrong parameter, pyjwt catching its own error, snorkel writing the attacker's file itself; giskard-agents not run (the resolver misses its sink, #54). The three check gaps are on #54.

## [2026-10-26] fix | sink recipe: refuse try/except and writing INPUT's file before the run (#54 step 4) | claude
- decisions/2026-09-29-seed-harvester: the two refusals, prompt v7, and the open gap (the attacker's parameter, proposed on #54).

## [2026-10-27] decision | probe taxonomy: roles say which verdict they decide, families say what the probe looks at (#77) | claude
- decisions/2026-10-27-probe-taxonomy (new): roles `required` / `attribution` / `liveness` / `supporting` -> `decides_both` / `decides_affected` / `decides_not_affected` / `recorded` (old names read as new, unknown refused); six families (witness, control, liveness, attribution, justification, diagnostic) replace the CIAA ones; probe names unchanged. concepts/vdyn-flow §4 and §6 updated.

## [2026-10-27] code | v2 step 5: eight paper10-direct seeds in schema v2 (#46) | claude
- decisions/2026-10-18-v2-migration: step 5 row and a "Step 5" section (converted, prompts byte-identical, recipes by a person kept, CWEs kept with the advisories' beside them, pyjwt's CVE now public, ai-prompter's CVE has no record). ply's drop and the direct fixtures follow in their own PRs.

## [2026-10-27] decision | ai-prompter dropped from the paper set (Jawed, #46) | claude
- decisions/2026-10-18-v2-migration: its id is Aikido's AIKIDO-2026-10478, with no CVE, GHSA or named fix; it cannot pass the cutoff (#9) or fixed-version (#34) check. Removed with ply.

## [2026-10-28] fix | v2 step 5 after Jawed's #81 review | claude
- decisions/2026-10-18-v2-migration: pyjwt's CVE is the URI-scheme flaw, which the http canary does not exercise (#53); until step 6 no RQ1 numbers from a v2 build; VCNP ids are not kept. decisions/2026-10-25-vcnp-vulnerable-functions: source link to the v2 pyyaml seed.

## [2026-10-28] code | benign_handled fails an http app that answers the harmless input with a 5xx (#49 point 1) | claude
- concepts/vdyn-flow: the runner records `response_statuses` (wraps `send_response`); a 5xx other than 501 fails `benign_handled`, the same rule for parent and mutant; feature-off mutants unchanged.

## [2026-10-28] decision | SYNTH retries tell the next attempt why the last one was rejected (#80, #49 point 4) | claude
- decisions/2026-10-28-synth-retry-feedback (new, draft): `build/feedback.py` turns a rejected verdict into a fixed sentence for the blamed target, plus the app's own output (`VDynResult.app_output`, carried across the container hop); a PoC without `--benign` is rejected before verify; PROMPT_VERSIONS app 3 / poc 5.

## [2026-10-29] fix | sandbox: USER/LOGNAME for every container (#85) | claude
- No page change: the verify container runs as the host uid (#50), and the `python:<ver>-slim` image has no account for an ordinary host uid (1000 on a laptop, an LDAP uid on the cluster), so `getpass.getuser()` raised in it (GitPython CVE-2022-24439, all 5 attempts on 10-29). Verify and replay now report the same user name. The docstring of `sandbox/docker.py` says why.

## [2026-10-28] fix | sink recipe: #76 review (suppress, thread errors, a run-time check for writes at INPUT's path, real mode strings) | claude
- decisions/2026-09-29-seed-harvester: the refusals as the first pass, the audit hook during the run, try/finally allowed, the wrong-parameter gap with banks as its example, prompt v7. sources/2026-10-26-recipe-step4 added (it was missing); raw README: giskard's sink is right (the resolver missed it), ai-prompter dropped after the run.

## [2026-10-28] ingest | pyjwt and snorkel rerun on the current recipe check (#76 review point 4) | claude
- sources/2026-10-26-recipe-step4: the two reruns after the review's fixes (b720d9f, logged late, 2026-11-01).

## [2026-11-01] fix | #76 second review: wording | claude
- sources/2026-10-26-recipe-step4: the audit hook flags an open for writing at INPUT's path, not any write; a moved or linked file is a follow-up.

## [2026-10-29] fix | sink recipe: a recipe that uses unittest.mock is refused | claude
- decisions/2026-09-29-seed-harvester: the mock refusal (pydantic-ai CVE-2026-25580 patched its http client), and Pillow and py7zr as two more cases of INPUT in the wrong parameter.

## [2026-11-01] fix | sink recipe: refuse faking an imported module, not only mock imports (#86 review) | claude
- decisions/2026-09-29-seed-harvester: assignment, setattr/delattr and sys.modules writes refused; prompt v8; owlmixin CVE-2017-16618 as the case that got admitted with an app-made flaw (withdrawn).

## [2026-10-29] code | VCNP builds on transitive seeds (the library is rewritten, M's call is counted) | claude
- concepts/mutation-vcnp: new section "Transitive seeds"; the transitive seeds take the direct twin's `vulnerable_functions`, the jinja2 ones drop VCNP; the transitive fixtures' PoCs handle `--benign`.

## [2026-10-29] fix | harvester: a pre-release is not the version to build against | claude
- decisions/2026-09-29-seed-harvester: the highest stable affected release (PEP 440 order), from the 10-28 end-to-end run (CVE-2017-18342: 5.1b1 -> 3.13); re-harvest of the paper CVEs unchanged.

## [2026-11-01] fix | harvester pin: respects `introduced`, PEP 440 fix boundary, cache v5 (#84 review) | claude
- decisions/2026-09-29-seed-harvester: the review's four points; re-harvest of 12 CVEs, only CVE-2017-18342 moves.

## [2026-11-01] test | the live harvester reference is snorkel CVE-2026-31223, not ply (#84 follow-up) | claude
- tests/unit/test_seed_v2_example: ply's advisory data no longer names a package; snorkel matches every MUST_MATCH field. The ply example seed and its offline tests stay.

## [2026-11-01] fix | V_dyn: a server is stopped 2 s after its PoC client; no trailing port wait | claude
- verify/dyn.py: every http verify idled ~20 of ~23 s (a 10 s wait for a server to exit, a 10 s port-free wait that TIME_WAIT always runs out). Replay of 228 admitted post-rework samples: no verdict changes against 58b1539.

## [2026-11-02] update | vdyn-flow: the 2 s settle and the listener-only port guard (#93 review) | claude
- concepts/vdyn-flow: steps 6, 8 and 9 follow #93; dyn.py notes the settle's assumption (the effect has landed once the client has its answer).

## [2026-11-02] fix | port guard: return early only on TIME_WAIT (#93 review) | claude
- concepts/vdyn-flow step 6 still holds; sandbox.wait_for_port_free goes on at once only when every socket on the port is in TIME_WAIT.

## [2026-11-03] fix | witness rules for CNP, VCNP and VCCA describe the #57 mutations; `dominators_verified` dropped (#96) | claude
- build/writer.py: `STRUCT_RULES` gives each justification its rule and the built forms it was written for; tests/unit/test_witness_rules fails when a justification's built forms in mutation_profiles.yaml change. `struct.dominators_verified` (always False) removed: only VCNIEP has a dominator check, an admitted sample has passed it, and V_spec's result is in `evidence.v_spec_findings`. Committed datasets (paper10*, built before #57) keep their old rules. No admission change.
- Same old CNP wording fixed in relabel/independence.py (`construction_witness`) and in a build/run.py comment (`file_overrides` never carries a manifest).

## [2026-11-01] fix | a direct program's manifest lists the seed's extra_reqs (replay, nat inputs) | claude
- store/progstore.program_requirements: the pinned library and `library.extra_reqs`, as the per-CVE image installs them; replay of transmute-core (cattrs<23.2) and terminal-controller (mcp<2) failed without them.

## [2026-10-14] ingest | transitive pilot on ply: runtime trace and advisory check (#23) | claude
- Added sources/2026-10-14-transitive-pilot-ply (from raw/2026-10-12-transitive-pilot-ply and raw/2026-10-14-transitive-pilot-ply-reach): peddie-hacks-2024 reaches ply's `pickle.load` through abjad, once per process, on a file in `~/.abjad`; label VCCA. CVE-2025-56005: GHSA unreviewed, range 3.2-3.11 from OSV/upstream/Red Hat, no fixed version, disputed.
- Added suggestions/transitive-discovery: the seven-step method with the pilot's numbers and lessons.

## [2026-10-15] ingest | transitive pilot on PyYAML: no affected case, whispers as a VCNIEP M (#23) | claude
- Added sources/2026-10-15-transitive-pilot-pyyaml (from raw/2026-10-15-transitive-pilot-pyyaml); updated suggestions/transitive-discovery (metadata pins as an M filter, the time window, why `affected` cases are rare).

## [2026-10-18] ingest | transitive pilots on torch and fontTools (#23) | claude
- Added sources/2026-10-15-transitive-pilot-torch (two affected cases through transformers, live, disclosure pending; LocalAI IMAE) and sources/2026-10-15-transitive-pilot-weasyprint (no affected case; SAP sample and Foodstah not_affected; the XXE needs lxml), from raw/2026-10-15-transitive-torch-weasyprint. Updated suggestions/transitive-discovery with the four pilots and Mohannad's vex-ds rule.

## [2026-10-18] ingest | benign runtime checks of LocalAI's guard and WeasyPrint's SVG drop (#23) | claude
- Added raw/2026-10-18-transitive-runtime-checks; sources/2026-10-15-transitive-pilot-torch and -weasyprint each get a runtime-check section (transformers 4.52 refuses torch.load on torch 2.4.1; WeasyPrint 60.2 never parses the SVG table, 54.3 does).

## [2026-10-20] suggestion | a systematic crawl for real transitive cases (#23) | claude
- Added suggestions/transitive-crawl (advisories, lockfile and resolved dependency graphs, CodeQL taint from user input, installed-SBOM confirmation; a pilot on 20 libraries) and raw/2026-10-20-advisory-crawl (step 1: 2,151 reviewed PyPI advisories ranked by downloads).

## [2026-10-21] suggestion | the transitive crawl: stages 2 and 2b built, advisories sorted, CodeQL by layers (#23) | claude
- Updated suggestions/transitive-crawl: step 1b (advisories sorted into hunt affected / hunt not_affected / out: 7, 4, 9 of the top 20), stage 2 numbers (4,935 locks, 2,948 transitive), stage 2b (M calls the vulnerable function), stage 4 as Jawed's layered CodeQL (no path = unknown), the harmless run deciding in stage 5.

## [2026-10-21] suggestion | labelling a real-world case by a fixed sequence of tests | claude
- Added suggestions/real-world-labelling: CNP, VCNP, VCNIEP, VCCA, IMAE, affected decided in order, each by a named test (SBOM, installed-code diff, static path plus runtime trace, marker test on the sink's argument, a blocking check, the vex-ds PoC); VCNIEP needs both static and runtime evidence, otherwise unknown. The four pilots placed under it.

## [2026-10-21] suggestion | transitive crawl stage 4: CodeQL over app, M and L, with all threat models (Jawed, #23) | claude
- Updated suggestions/transitive-crawl stage 4 from Jawed's test (0 of 3 known routes found out of the box; the misses and the rules that fix three of them; peddie-hacks' VCCA reproduced with abjad and ply in the database). Replaces the layered models-as-data idea.

## [2026-10-21] ingest | transitive crawl pilot: lockfile-first 0 upload routes of 220, code-first 7 candidates of 15 (#23) | claude
- Added raw/2026-10-21-transitive-crawl-pilot (funnels, the lock and caller rows, the 15 code-first pyarrow repos read by hand; live projects under the disclosure rule). Updated suggestions/transitive-crawl with a "First results" section: code-first leads for affected cases.

## [2026-10-21] ingest | a real app through the pipeline with a generated PoC: the PoC audit blocks file-format CVEs (#5) | claude
- Added raw/2026-10-21-real-app-convolve-pyarrow (seed, lock, verdict, metrics; PoC not committed) and sources/2026-10-21-real-app-pyarrow-poc-audit: pyarrow reached, not admitted; poc_client fails on the dlopen the PoC needs to write a Parquet file (F07's allow-list question on #5).

## [2026-10-21] decision | real-world cases: maintained projects only, judged by stars (Mohannad, #23) | claude
- Added raw/2026-10-21-maintained-check (stars and activity of every candidate). Updated sources/2026-10-15-transitive-pilot-torch (RWS and resume-analysis discarded, no report), suggestions/transitive-crawl (the filter, and code-first starting from popular apps) and suggestions/real-world-labelling (the gate before the procedure). Proposed bar on #23: 50+ stars, a commit within 12 months, not archived.

## [2026-10-22] ingest | code-first with the maintained bar: 0 maintained apps vulnerable today (pyarrow, #23) | claude
- Added raw/2026-10-22-codefirst-maintained: 1,580 repos, 27 maintained, 0 with a vulnerable pyarrow pinned today; maintained apps that get pyarrow through pandas were vulnerable at commits before November 2023 (stage 3). Asked on #23 whether a past commit counts.

## [2026-10-22] ingest | harmless run on scout: a maintained, live app where an upload reaches pyarrow 11 (#23) | claude
- Added raw/2026-10-22-harmless-run-scout: through scout's own routes, an uploaded Feather file reaches pyarrow 11.0.0's feather reader via geopandas. Maintained by activity; hosted; its run-python route already runs user code. Local copy only.

## [2026-10-25] ingest | code-first with the activity rule, read by hand: 0 affected for pyjwt and fsspec (#23) | claude
- Added raw/2026-10-25-codefirst-reading: pyjwt (171 maintained and vulnerable; the 13 with `jku` are committed virtualenvs, a test, and os2mo, whose JWKS URL is its own setting), fsspec (22 read: 4 VCCA-shaped, the rest operator-only or not relevant) and an fsspec service search (50; 7 open references, all their own or a trusted catalogue's). Follow-up: all 171 pyjwt repos read (0 affected); titiler-multidim took a client's reference URL until 2025-01-09 (stage 3). Lesson filed in suggestions/transitive-crawl: code search finds library users, rarely attacker-controlled input.

## [2026-10-25] ingest | harmless run on titiler-multidim at a past commit: a client's reference file reaches fsspec's jinja2 rendering (#23) | claude
- Added raw/2026-10-25-harmless-run-titiler-multidim: at 1f31282 (2024-10-16, dependencies as of that date, fsspec 2024.9.0), the app's own `/variables` route opens the client's `url` as a reference file and fsspec renders its `gen` template with jinja2 (`_process_gen`); answers 200. Local copy, no network. A maintained project at a past commit (stage 3).

## [2026-10-25] ingest | titiler-multidim through the pipeline: setup verified, 0 of 4 generated PoCs admitted (#23, #63) | claude
- raw/2026-10-25-harmless-run-titiler-multidim: the staged real app reaches its call site and fsspec's `_process_gen` inside `vexds build`; no generated PoC triggered the bug and every one failed the audit. Framework points raised on #63.

## [2026-11-02] ingest | code-first crawl rerun with the #65 review fixes | claude
- Added raw/2026-11-02-codefirst-rerun: virtualenv hits dropped, hashed requirement files read, bot commits not counted; pyjwt 171 -> 167, fsspec 22 -> 19, the others unchanged.
- suggestions/transitive-crawl: the corrected counts next to the 10-22 and 10-25 ones.

## [2026-11-02] update | #65 reviews: `affected` candidates, the activity rule on every page, crawl follow-ups | claude
- suggestions/transitive-crawl, real-world-labelling, transitive-discovery, sources/2026-10-15-transitive-pilot-torch, index: scout, titiler-multidim and the torch apps are `affected` candidates (no PoC has fired); the maintained rule is activity without bot commits; callers counts are upper bounds; the 10-22 stars run cannot be re-run by HEAD.
- handoff/2026-10-12-transitive-discovery: Next steps rewritten to the current state.

## [2026-11-02] update | real-world-labelling: a check that stops the call before L (#65 review) | claude
- suggestions/real-world-labelling: steps 3 and 4 use the call site when a check stops the call, so a guard-blocked case (LocalAI) reaches step 5 and IMAE instead of stopping as unknown.
- #100 review: the source probe looks again at every loaded library module after its fallback imports (a candidate that failed may have loaded the defining module).

## [2026-11-02] code | image builds keep pip downloads in one BuildKit cache (#88) | claude
- sandbox/docker.PIP_CACHE: every pip install (harness, relabel, per-CVE, app, replay images) mounts it; --no-cache-dir dropped. A rebuild after a code change installs from local disk; the images are the same.
- #95 review: every `docker build` goes through `sandbox.docker.docker_build`, which sets DOCKER_BUILDKIT=1 (the cache mount needs BuildKit).
- #95 review (Copilot): pip caches kept apart: `vexds-pip-tooling` for the harness and relabel images, and one `vexds-pip-seed-<hash>` per dependency set for seed, app and replay builds (a source build could otherwise plant a wheel for another build).

## [2026-11-03] fix | source probe: a reach function in a library module not imported yet (#100) | claude
- harvest/recipe.reach_source: when the sink's class, its module and the library's loaded modules miss the seed's reach function, the probe reads the library's files and imports only those that define it, then looks again. fsspec imports fsspec.implementations.reference (ReferenceFileSystem._process_gen, GHSA-27vj-qcqg-25rc) only when a URL names that protocol, so url_to_fs had no reach source before.
- #100 review: the source probe looks again at every loaded library module after its fallback imports (a candidate that failed may have loaded the defining module).

## [2026-11-03] decision | the PoC prompt shows the advisory and the installed code around the sink; staged apps get a PoC loop | claude
- decisions/2026-11-03-poc-context (draft): titiler-eopf's 11 rejected PoCs; build/context.py, `vexds seed advisory`, staged_poc_loop; the recipe source probe now finds a reach function in a module not imported yet.

## [2026-11-04] decision | older-app-python: the app keeps python 3.8-3.10, the pipeline runs on its own 3.11 | claude
- decisions/2026-11-04-older-app-python (draft): harness image change, floor 3.8; lnldb 58dc44d's own pins install on 3.8.

## [2026-11-04] decision | poc-context: titiler-eopf round 12b result added | claude
- Admission checked (CWE "Incomplete" is the catalog status; witness written server side only).

## [2026-11-04] decision | poc-context: a big staged app shows only the files on the route's path; nested reach source; 60 s start wait | claude
- decisions/2026-11-03-poc-context: new section. text-generation-webui's 867,000-character app buried the torch source; above 150,000 characters the PoC prompt shows the files on the route's call path, the rest by name. Smaller apps unchanged.

## [2026-11-04] decision | V_stat runs CodeQL and Pysa (#78) | claude
- decisions/2026-11-04-vstat-codeql-pysa (draft): Pysa is V_stat's second reachability engine, Joern is not; V_stat passes when at least one engine follows the label; "semgrep" and "codeql" seeds both run the pair.
- Added raw/2026-11-04-vstat-pysa-joern: the 42-sample scores of 11-01, the new Pysa engine on the same samples (29/42 alone, 40/42 with CodeQL), the 8 demo apps.

## [2026-11-05] fix | source probe fallback: reach_module, hits-only limit, skips and a time limit (#100 review follow-ups) | claude
- The probe gives `reach_module` (the module defining the function shown). For a reach found only by the fallback (`reach_lazy`), the recipe prompt names that module and the other modules that define it (`reach_also_in`); a reach found on the first pass keeps the old prompt text, so its recipe cache key is unchanged. `make_recipe` puts `reach_module` in its result and its attempts.
- Which file wins: candidates are files that define the name at module level or as a method of a module-level class (by `ast`; a nested def or a def in a string does not count), in path order (a package's own files before its subfolders); the first where the name is found is shown.
- The limit of 5 counts modules where the name is found, not imports. tests/, test/, testing/, examples/, example/, `__main__.py`, `conftest.py` and `test_*.py` are not imported; each fallback import has a time limit (SIGALRM, 10 s, 30 s for all), so a blocking candidate gives no reach source instead of a failed probe; package attributes a fallback import rebinds to a submodule are put back. Known misses are in the docstring.

## [2026-11-05] decision | V_stat rule made asymmetric after the #103 review | claude
- decisions/2026-11-04-vstat-codeql-pysa: either engine finds a path; for "no path" CodeQL decides when it has a verdict, Pysa only stands in when CodeQL has none. Pysa's cheap "no path" (a lost call behind a guarded import, an unmodelled FastAPI source) could pass a wrong mutant under "at least one".
- Also from the review: a failed or unstartable pyre is no verdict; class-relative sinks (banks `Prompt.text`) resolve; the per-engine verdicts are now stored (container hop, DB evidence, witness).

## [2026-11-05] decision | V_stat: direct seeds on the boundary query; Pysa sources; re-labeler guard (#103 review) | claude
- decisions/2026-11-04-vstat-codeql-pysa: direct seeds run the c.loc-boundary query with three direct-mode steps (sink receiver, taint through the seed library's calls, temp-file path). VstatTaint.ql gave a path on 4/10 paper10-direct parents; the new query 10/10, and 0/84 of their not_affected mutants. Transitive queries unchanged.
- Added raw/2026-11-05-vstat-direct-sink: per-parent counts for each query variant, the mutant run, the generated queries and scripts.
- Pysa sources: http.server `path` and `headers`. Re-labeling: `run_tool` refuses Pysa/CodeQL raters on a `codeql+pysa` verdict, allows Semgrep/OpenGrep; relabel/independence.py updated.
- Also (#103 Copilot round 2): Pysa checked under the verify container's user and flags (uid without a passwd entry, read-only root): it gives a verdict. `migrate-layout` records the engine a 0.2 dataset ran before #78 (`semgrep@1.161.0`, never `codeql+pysa`).

## [2026-11-05] decision | poc-native-lib: the seed library's native loads in the PoC, with code execution required in the app | claude
- decisions/2026-11-05-poc-native-lib (draft): unblocks file-format CVEs (pyarrow CVE-2023-47248).
- poc-native-lib: the app's code execution must be raised from inside the seed library (`via_lib`); dtale's lscpu/fc-list met the first version.
- poc-native-lib: on Python 3.8 the runner caches platform.uname() before its hook (uuid's import spawned `uname -p`).

## [2026-11-05] decision | poc-native-lib: RECORD files, and only code-running unpickles count (#105 review) | claude
- decisions/2026-11-05-poc-native-lib: two bullets for Copilot's points (shared namespaces; find_class is a lookup).

## [2026-11-05] decision | V_spec by case A-D; `app.consumer`; the matcher follows imports (#101 review) | claude
- decisions/2026-11-05-vspec-cases (new): replaces #101's fallback to every staged file. verify/gate.py picks the case from `is_provided_app` and `is_transitive`; verify/spec.py `v_spec_through_wrapper` (B) and `_receiver_maps` (imports followed to the real name). A real transitive seed needs `app.consumer: provided`.

## [2026-11-07] decision | V_spec: one transitive check, M left out; the matcher skips the app's own defs (#101) | claude
- decisions/2026-11-05-vspec-cases: B and D merged into T, as the transitive plan (handoff/2026-11-05-transitive-m-as-dependency) makes M a dependency for SYNTH's apps too. verify/spec.py `v_spec_through_m` replaces `v_spec_through_wrapper`; `wrapper_package` finds M in the workdir so its files are not counted as the app's. M is no longer checked; "never `fq_call`" now holds for real apps too.
- verify/spec._receiver_maps: a function or class the module defines binds its name to `<local>.<name>`, so an app's own `def load(path)` is not `yaml.load` (#101 re-review). No call count changes over the committed programs (6440 checks); all 24 paper10 transitive parents and obfuscations pass T.

## [2026-11-08] decision | poc-native-lib: code-running set narrowed; the frameless-thread rule recorded (#105 second review) | claude
- decisions/2026-11-05-poc-native-lib: only exec/eval/compile/__import__/breakpoint and os exec/spawn/system count; new bullet for 5320cb9.

## [2026-11-08] ingest | one-seed test: pyyaml with M installed as a dependency (#106) | claude
- Added raw/2026-11-08-m-as-dependency-test and sources/2026-11-08-m-as-dependency-test: parent and VCNP, VCNIEP, VCCA mutants admitted with M in site-packages, each mutant changing app.py only, M byte-identical in every image; Syft and cyclonedx-py see app -> config-ingest -> pyyaml. CNP disagrees on V_stat until #103. Three fixes found by the runs (CodeQL symlinked M, VCNP mutator count) and by reading (VCNP check, VCCA values). An image SBOM also lists the harness's tooling (second pyyaml 6.0.3).

## [2026-11-08] decision | poc-native-lib: a native symbol lookup is flagged like a load (#105 review, point 1) | claude
- decisions/2026-11-05-poc-native-lib: `ctypes.dlsym` and `ctypes.dlsym/handle` are violations outside the seed library's own files; new bullet.

## [2026-11-09] decision | v2-provided-apps: real apps are v2 seeds, their files inside the seed folder | claude
- decisions/2026-11-09-v2-provided-apps: new page. spec/adapt.py builds provided apps (`app_spec`); spec/v2.py `App.system_deps`, paths relative to the seed folder (`SeedBundle.seed_dir`).

## [2026-11-09] decision | synthetic transitive seeds: no app block, frozen lock, v2 with the direct seed's facts (#111) | claude
- decisions/2026-11-09-transitive-seeds-no-app-block: the build freezes the per-CVE image into the lock and makes `app:`; 7 transitive seeds converted to v2 from their direct seeds (drift fixed: pyyaml full_load, fixed versions); ai-prompter/ply/giskard dropped; direct samples not frozen (open). concepts/vdyn-flow C2 updated.

## [2026-11-09] ingest | rebuild of the 7 transitive seeds after the v3 cleanup (#111) | claude
- sources/2026-11-09-transitive-cleanup-rebuild: 6/7 fully admitted (85 samples, $0.33, 0 disagreements); banks builds again (no Flask/litellm); fixed run now runs on 4 transitive seeds; pyjwt rejected by it (http canary fires on 2.13.0, #98). decisions/2026-11-09-transitive-seeds-no-app-block: Checked and Open updated.

## [2026-11-10] decision | a file_read witness; pyjwt moves to it (#98) | claude
- decisions/2026-11-10-file-read-witness: new page. `witness: file_read` -> `file_read_canary` (probes/fs.py); the coverage runner records an `open` of the planted file with `via_lib`; the PoC audit flags the PoC opening it; pyjwt direct switched. concepts/vdyn-flow: witness family row.

## [2026-11-10] decision | direct samples get a frozen lock for replay | claude (vex-ds-v4-8f)
- Added decisions/2026-11-10-direct-replay-lock (draft) and sources/2026-11-10-direct-replay-lock-run; marked the Open item of decisions/2026-11-09-transitive-seeds-no-app-block done.

## [2026-11-10] decision | witness-check: a not_affected witness names the check behind its rule; transitive rules name the wrapper (#99 points 1 and 3) | claude
- decisions/2026-11-10-witness-check: new page. writer.py `_build_witness` is V_spec (+ `component_absent` for CNP), V_stat's tool and result in evidence; spec.py `VSpecResult.via`; `WRAPPER_RULES` for VCNIEP and VCCA; `via` crosses the container hop.

## [2026-11-10] ingest | witness check on pyyaml, before and after (#99) | claude
- Added raw/2026-11-10-witness-check-99 and sources/2026-11-10-witness-check-99: transitive (M as a dependency) and direct (SYNTH) pyyaml fully admitted on 6ca70e2; every witness V_spec / holds; transitive VCNIEP/VCCA name `config_ingest.parse_config` with `via`. The runs found `via` lost on the container hop (fixed) and `docker rmi` failing silently on images pinned by containers (shared docker-fresh.sh).

## [2026-11-10] ingest | the 10 other direct seeds of the 24 into paper10-direct/spec/seeds | claude
- copier CVE-2025-55214, dulwich, linuxfabrik-lib CVE-2026-55426, numexpr, redshift-connector, templated_dictionary,
  flask-reuploaded, owlmixin, pyyaml CVE-2017-18342, transmute-core: the v2 folders the 10-29..11-03 builds read
  (`~/vexds-work/harvest-*/seeds/`), unchanged; `vexds seed validate`: all BUILDABLE on main. For the rebuild (Jawed).
- Golden prompts regenerated (20 new snapshots, none changed); test_fixed_run's PAPER table extended.

## [2026-11-10] ingest | pyyaml CVE-2017-18342 seed: recipe without SafeLoader, Python 3.9 (#120 review) | claude
- The harvested recipe used `yaml.SafeLoader` (blocks the CVE) and ran on 5.1b1; now `yaml.load(INPUT)`, by: human.
- PyYAML 3.13 fails on Python 3.10+ for any mapping (`collections.Hashable`); on 3.9 text, mappings and an
  `!!python/object/apply` payload work, and 5.1 refuses the payload (Docker, offline). So python_version 3.9: needs #115.
- (later) The recipe is the pipeline's own again: `vexds seed recipe --no-cache` on #115's code, PyYAML 3.13, Python 3.9,
  wrote `yaml.load(INPUT, Loader=yaml.Loader)` (by: llm). python_version 3.9 stays a manual fix (by: human) until the
  harvester chooses a Python the affected release runs on.

## [2026-11-10] ingest | #120 review: linuxfabrik recipe, two fixed versions, owlmixin on Python 3.9 | claude
- linuxfabrik-lib CVE-2026-55426: recipe by hand, `shell.shell_exec('echo ' + INPUT)` (4 reruns of `vexds seed recipe`
  all passed INPUT as the whole command); checked offline on 4.4.0: "x|touch /tmp/marker" runs touch. No fixed_version:
  5.0.0's shell_exec takes only argv lists (TypeError on a string).
- templated_dictionary CVE-2023-6395: no fixed_version (1.4.1 never reached PyPI: 1.0, 1.1, 1.2 only).
- owlmixin CVE-2017-16618: Python 3.9 (PyYAML 3.13 extra_req); 1.2.0 loads mappings and runs the payload, 2.0.0 refuses it.
- `vexds seed recipe` ignores the seed's python_version (always 3.11, resolve.py `effective_pyver(None)`), so the pyyaml
  2017 recipe ran on 3.11, not 3.9 as said in 98ff7c3; its call was checked on 3.9 by hand. For #122.

## [2026-11-10] ingest | #102 option A: the advisory text in every committed paper seed | claude
- `vexds seed advisory` text in advisory.description (with provenance) for the 24 seeds in paper10-direct and paper10
  (titiler-multidim on #107). Inserted as text by `~/vexds-work/tools/fill_advisory.py`; each seed loads to the same Seed
  apart from cve.advisory_text. Only the PoC golden prompts change (24 snapshots).

## [2026-11-10] ingest | #107 review: real-app archives off git, ATS key and nltk_data | claude
- The `*-full.tar.gz` archives moved to `/export/cyb-ai-research-data/cshalby/vexds-realworld-archives/` (SHA256SUMS, README);
  ATS's archive is one file there, its upstream Google API key in `ats/simple.py` replaced with a dummy.
- ATS seed: same key replaced; `nltk_data` trimmed to English punkt_tab/stopwords, wordnet and punkt's README (offline,
  same tokens/stopwords/lemmas as the full set, nltk 3.9.1). `.gitignore` keeps only READMEs, `spec/seeds/`, `*/staging/`.
- Updated decisions/2026-11-09-v2-provided-apps (size).

## [2026-11-10] decision | real apps get not_affected mutants, all or nothing over their files (#109) | claude (vex-ds-v4-f5)
- Added decisions/2026-11-10-realapp-mutants (draft) and sources/2026-11-10-realapp-mutants-check (draft): paper10 pyyaml, utcp-cli and utcp-cli-transitive admit the same forms on main 07507d9 and the branch (8ce3bde); titiler-multidim VCNP and VCNIEP admitted, VCCA rejected by V_dyn, CNP refused by pip check; dtale VCNIEP admitted. titiler-run4, dtale-run7 and make test-slow pending.
- sources/2026-11-10-realapp-mutants-check completed (stable): titiler-run4, dtale-run7 and run8, two slow runs (1922 and 1924 passed). dtale's CNP showed two problems: the call-only mode was misread (fixed, 6cfa86e), and the PoC needs L to build its payload (follow-up).

## [2026-11-10] decision | #124 review fixes: VCCA by full-value hash, dropped calls unmeasured, call-only mode, other routes | claude (vex-ds-v4-f5)
- decisions/2026-11-10-realapp-mutants: VCCA compares each argument by the sha256 of its whole repr; the runner keeps 50 calls per sink name and a call dropped during a request makes the check unmeasured (c3d17d2, ef83ccf); CNP's call-only mode is read from the calls; new rule: VCNIEP and VCCA on a provided app need every request route to L through the sink sites, else the seed's `skip:` names the other route (openml.org, cirrocumulus, featurebyte keep CNP only); decision 7's condition narrowed to the 5 seeds run, the synthetic freeze run on e837df6 being the full check.
- sources/2026-11-10-realapp-mutants-check: adds the ply (bd8986e) and pyjwt-transitive runs; cites raw/2026-11-10-realapp-mutants-check/ (each seed's metrics.json, new).

## [2026-11-17] decision | `vexds report paper`, `vexds report realism` rewritten | claude (session 9d2312fb)
- decisions/2026-11-17-paper-report: one command for the paper's dataset tables and figures, from stored build files only; the older report pitfalls handled (category from the seed profile, fixed-release rejections, planned vs built variants, crashed builds); SYNTH rejection causes from rejected/attempt-*/verdict.json; realism.py rewritten so every freeze app gets a call depth.

## [2026-11-17] decision | VCCA's shipped file is named `data_<hash>`, not `vcca_benign_<hash>` (rule 9) | claude (vex-ds-v4-53)
- `build/mutate.py`: the D6 file a VCCA mutant ships (and the constant in its app) no longer names the form or the label. Only snorkel synthetic-direct ships one; NAT's leak scan had refused its VCCA mutant and both twins, so NAT never ran on them. Jawed's choice of name.
- concepts/mutation-vcca (D6 item) and suggestions/mutation-rules (rule 9 row, now fixed) updated.

## [2026-11-17] decision | P11: obfuscators rename by binding, rename-back check, no twin when refused or not runnable | claude (vex-ds-v4-53)
- Added concepts/obfuscation. alias_imports and rename_locals now rewrite only the Name nodes that resolve (libcst ScopeProvider) to the renamed binding; `check_rename_back` maps the new names back and requires `ast.dump` equality, else `ObfuscationRefused`. `_emit_obfs` writes no twin for a refused rewrite or a twin whose app did not run and records `{"refused": ...}` in metrics.json; counts skip those entries (Jawed's decision, 2026-11-17).
- Offline check over nat-smoke's 189 twins: old code reproduces all; new code is byte-identical on 179; the check refuses exactly the 6 broken twins (4 plagiarism-detection alias_imports, 2 openml.org) and accepts every new output. The 4 other differences are plagiarism-detection rename_locals twins (old renamed unrelated `for` targets by spelling; both correct).

## [2026-11-17] update | P11 Copilot review (#142): walrus in alias_imports, infrastructure error on a twin | claude (vex-ds-v4-53)
- concepts/obfuscation: alias_imports skips X when a walrus in a comprehension targets X (as rename_locals already did); a twin whose verify returns `infra_error` is verified once more (`run.verify_twin`), and if it errors again is refused as "infrastructure error", not "not runnable"; `vexds run` does the same, without metrics.

## [2026-11-17] update | P11 #142: rename_locals never renames parameters | claude (vex-ds-v4-53)
- concepts/obfuscation: parameters (function and lambda, and a local that is also a parameter) are no longer renamed: keyword callers and frameworks (Flask `hello(name=...)`) would break (Copilot on #142; Jawed 2026-11-17, option (a); 107 stored twins: 0 broken, 0 would equal their parent). Offline re-check: new == old on 126/189, the 53 extra differences only keep parameter names.

## [2026-11-16] decision | the freeze's ATS entry is rebuilt from a71381d | claude (for Cathrine)
- decisions/2026-11-16-freeze-ats-rebuild: Jawed's question on #130. Why the freeze run gave ATS no sample (8 s start, Gemini retry offline, VCCA constant = upload path), the seed-only fix, and the 2026-11-12 rebuild with --reuse-app (SYNTH PoC from 2026-11-06): 9 samples, 0 disagreements, fixed run clean.

## [2026-11-17] decision | VCNP: the fq_call fallback only for a seed with no fixed version (P7, #133, #136) | claude (vex-ds-v4-53)
- concepts/mutation-vcnp: the build refuses `dummy_function` when the seed has `library.fixed_version` but no `vulnerable_functions`; 8 synthetic seeds get theirs from the release diffs, 3 of them (owlmixin, copier, templated_dictionary) a different function than the fallback stubbed.

## [2026-11-18] decision | VCNP: no fq_call fallback; copier's vulnerable_functions are the writes its fix protects (#138 review) | claude (vex-ds-v4-53)
- concepts/mutation-vcnp, decisions/2026-10-25-vcnp-vulnerable-functions (amended), concepts/mutations and index (one phrase each): an empty `vulnerable_functions` refuses VCNP with or without `library.fixed_version` (Mohannad's #138 review, Jawed 2026-11-18); no VCNP-building seed used the fallback; the pyyaml test fixtures list `yaml/__init__.py: load`. copier lists `Worker._render_file`, `_render_folder`, `_render_symlink`, the writes the fix's check in `_render_template` protects (the pyjwt rule of #144).

## [2026-11-18] decision | seed field `library.upstream_fix`, where `vulnerable_functions` came from (#138 review) | claude (vex-ds-v4-53)
- decisions/2026-10-25-vcnp-vulnerable-functions ("What the seed says") and concepts/mutation-vcnp ("No fallback to fq_call's def"): new [human] field, the release or commit whose diff gives the list, or `none` with no upstream fix; required with a non-empty list (Mohannad's suggestion, Jawed 2026-11-18); set on the 24 dataset seeds with a list and the 6 pyyaml fixtures (`5.4`).

## [2026-11-17] decision | VCNP on a check-only fix: pyjwt's vulnerable function is fetch_data (P10, #136) | claude (vex-ds-v4-53)
- decisions/2026-11-17-vcnp-check-only-fix (new): Jawed's rewording of rule 4 (the vulnerable code is the library functions where the harmful operation runs; a fix that only adds a check names the function the check protects); both pyjwt seeds list `PyJWKClient.fetch_data`, not `__init__`; pyjwt x2 to rebuild.
- concepts/mutations: rule 4 reworded; the #16 check-only question marked answered. concepts/mutation-vcnp: the check-only case under "Current", dated notes on the 2026-10-18 target rule, the per-seed table and Q1. decisions/2026-10-25-vcnp-vulnerable-functions: dated note on the pyjwt row.

## [2026-11-11] decision | vexds seed transitive: plan approved before code | claude (vex-ds-v4-07)
- decisions/2026-11-11-seed-transitive-command (new, draft): the folder layout checked against spec/v2.py (copy + 5 edits, no new keys or provenance); `semgrep` and `codeql` are one engine since #78 (REACH_ENGINES), so `engine: codeql` is a label edit; the wrapper name chosen by SYNTH and checked against PyPI in a loop before the app; 8 of the 10 seeds built apart from the freeze. Handoff handoff/2026-11-11-seed-transitive.md.

## [2026-11-11] source | transitive10: the 8 seeds from `vexds seed transitive` built | claude (vex-ds-v4-07)
- sources/2026-11-11-transitive10-run (new): ad16033, apart from the freeze; 6 of 8 admitted, 82 samples, 1 disagreement (copier VCCA, mkdtemp args, #126 item 8); 8/8 wrappers named, one PyPI collision caught; linuxfabrik and redshift crashed in `uv lock` on `requires-python ==3.11.*` (fixed separately). Cites raw/2026-11-11-transitive10/ (new).
- decisions/2026-11-11-seed-transitive-command: 8 folders, not 10; the run's result.

## [2026-11-19] decision | #127 review: the 8 transitive copies regenerated after #138; equality test | claude (vex-ds-v4-53)
- decisions/2026-11-11-seed-transitive-command: the 8 `-transitive` folders in datasets/paper10 written again with `vexds seed transitive` from the #138 direct seeds (now with `vulnerable_functions` and `upstream_fix`); no other change but the header's origin commit. New `test_a_transitive_seed_keeps_its_direct_seeds_facts` runs `_same_facts` on every committed `X-transitive` against `X`; the 7 hand-converted seeds' own fields (interface, named `reach_via`, monai/snorkel `v_stat.mode`) listed in `HAND_SET`. It failed on the 8 old copies.

## [2026-11-19] update | #139 review: report paper fixes (Copilot's 6 points, Cathrine's review) | claude (session 48c4a4b7)
- decisions/2026-11-17-paper-report: V_stat n/a only without a verdict; refused twins column; one profile per CVE; output written all or nothing. On freeze-2026-11, 11 V_stat cells move from n/a to ✗; real-world cyclomatic complexity and LOC move (nested defs, bracketed strings).

## [2026-11-18] update | #128 review: the uv image's tag holds the harness base's image ID | claude (vex-ds-v4-53)
- decisions/2026-11-04-older-app-python: `ensure_uv_image` tags `vexds-harness:uv-<uv>-py<ver>-<base id[:12]>-<IMAGE_VERSION>` (new `sandbox/docker._image_id`). Cached by tag alone, a uv image outlived a rebuilt base on a newer `python:3.11-slim` patch and `uv lock` refused `requires-python = "==<new patch>"` (Mohannad). The ID goes before IMAGE_VERSION so the `-v0-2-0$` rmi recipe still matches.

## [2026-11-17] decision | P5 (#136): a VCCA mutant's harmless run must reach one of the seed's vulnerable_functions | claude (vex-ds-v4-53)
- Built on `vex-ds-v4-53/p5-vcca-reach-vulnerable` (Jawed's decision, 2026-11-17): new benign-run probe
  `vulnerable_function_reached`, decisive for VCCA when the seed lists `vulnerable_functions` and its library_reach is
  not excepted; unmeasured rejects. pyyaml's constant reaches `load` only, so its 2 VCCA samples are expected to lose
  VCCA; the other VCCA samples are expected unchanged (Docker re-verify pending).
- Ticked the checklist item in concepts/mutation-vcca; added the update to concepts/vdyn-flow §6 (also: `vexds replay`
  does not take the benign run, so it does not apply the benign probes).

## [2026-11-19] decision | VCCA's reach check is line-level: seed field `sink.harmful_calls` (#143 review) | claude (vex-ds-v4-53)
- concepts/mutation-vcca (To do, new item) and concepts/vdyn-flow (§6, amendment to the P5 update): Mohannad's titiler case (fsspec `_process_gen` entered with `gens=[]`, its `jinja2.Template` never run, the entry test passed). Jawed's three states: a list of call names (the call line must run, exact callee match), `entry` (the entry test), absent with `vulnerable_functions` (VCCA refused at mutation, no fallback). Filled by hand on the 31 VCCA seeds that list `vulnerable_functions` (transitive copies equal to their direct seeds) and the pyyaml fixtures.

## [2026-11-17] concept | P12: a synthetic parent loses SYNTH's comments before it is mutated | claude (vex-ds-v4-53)
- concepts/mutations: rule 6. Jawed's decision (2026-11-17): strip the comments of an admitted synthetic
  parent before it is archived, mutated and obfuscated; full-line comment -> empty line, trailing comment
  removed, shebang/encoding kept, tree check (`ast.dump` equal) or the seed is refused. Synthetic apps
  only (not real apps, not hand fixtures, not the PoC, not M under shared/deps/). New
  `src/vexds/build/strip_comments.py`, `run.strip_synthetic_parent`.
- Offline check on nat-smoke's 22 synthetic parents: the 7 expected synthetic-direct seeds change
  (banks, copier, dulwich, linuxfabrik-lib, pyjwt, snorkel, terminal-controller), all tree checks pass.
  Their samples need a rebuild (`--reuse-app`) and a NAT re-run (#133).

## [2026-11-17] concept | PR #140 review: a rejected transitive parent is archived with its whole closure | claude (vex-ds-v4-53)
- concepts/mutations (rule 6), decisions/2026-09-30-synth-targets (fixed run): `reject_by_fixed_run` (fixed run and comment strip) now archives the promoted `synth/code/` (helpers too) and a copy of `shared/deps/` (M) under `rejected/attempt-<n>/{code/, deps/}`; a `--reuse-app` parent used to keep app.py only. Direct seeds unchanged.

## [2026-11-18] concept | PR #140 review: the comment strip covers M too | claude (vex-ds-v4-53)
- concepts/mutations (rule 6): `strip_synthetic_parent` also strips a closure's wrapper M under `shared/deps/` (same tree check, reported as `shared/deps/<dist>/...`), since NAT's image installs M and NAT reads installed packages (Mohannad, #140 review). nat-smoke: only pyjwt-transitive's M has comments (4). When M changed, the sandbox moves to the app image over the stripped M (`run.install_stripped_m`), so mutants and twins run the archived bytes.

## [2026-11-19] concept | P12, #140 review: docstrings are stripped with the comments; a parent that lost one is re-verified | claude (vex-ds-v4-53)
- concepts/mutations (rule 6): Mohannad's condition on #140. Module/class/function docstrings are removed (empty lines, `pass` for a docstring-only body, line numbers kept); the tree check compares with the original minus its docstrings; `docstrings_stripped` in metrics. Since libraries read docstrings at run time (ply, click), the parent is re-verified (verify + fixed run) over the stripped program when a docstring went; not admitted restores the unstripped files and refuses the seed (`rejected_by: comment_strip`). nat-smoke offline: docstrings only in the M of 5 transitive seeds, all tree checks pass, the pyjwt/terminal-controller/monai hint words are gone.

## [2026-11-19] decision | Review follow-ups go into an open issue before the PR merges | claude (Mohannad)
- AGENTS.md (ground rules): a follow-up agreed in a PR review is recorded in an issue that stays open after the PR merges, the parent issue's checklist or a new issue, and the review links it. If the PR closes the parent issue, a new issue is used (Copilot's review on #152). Unticked boxes in a merged PR's comments are not tracked. Prompted by #149, whose remaining follow-ups went to #146.

## [2026-11-18] create | `vexds seed vulnerable-functions`, #146 first version | claude (CathrineShalby)
- concepts/vulnerable-functions-from-fix (new), index: AST diff of the affected and fixed wheels (or the fix commit), qualified names and installed paths; picks by linked fix commit, then advisory, then CWE keywords; check-only fixes map to the calls after the guard (rule 4); removed module-level registrations count (pyyaml 5.4). `--check` on the 20 seeds with a hand list: 13 same, 18 among the candidates, every disagreement flagged; the 2 without candidates have `upstream_fix: none`.

## [2026-11-19] update | vulnerable-functions: Copilot's review on #149 | claude (CathrineShalby)
- concepts/vulnerable-functions-from-fix: every def under a name is compared (overloads, getter/setter); a file that does not parse is skipped and flagged; a commit with a failed download counts as unread and is not cached; a commit fix with no readable affected wheel stops; `--check` reads both entry spellings. The 20-seed check is unchanged (13 same, 18 found).

## [2026-11-19] update | vulnerable-functions: Mohannad's and Copilot's second review on #149 | claude (CathrineShalby)
- concepts/vulnerable-functions-from-fix: deleted functions keep their lines (monai keeps `pickle_operations`; the earlier "not in the commit" was wrong); check-only fixes found by AST position, past docstring and format edits; a constructor check maps to the methods reading the guarded `self` attribute (pyjwt -> `fetch_data`); compiled-source fixes flagged (pyarrow `types.pxi`); commit paths outside the affected wheel dropped; nested docstrings ignored; agreement per CVE (9/16 same, 14/16 found) next to per seed (13/20, 18/20).

## [2026-11-19] update | vulnerable-functions: Copilot's third review on #149 | claude (CathrineShalby)
- concepts/vulnerable-functions-from-fix: own test-path rule (by directory and file name); wheel `.data/purelib|platlib` read; commit file lists read across pages; snapshot cache keyed by side and file metadata; `referenced` candidates carry the removed statement; a commit fallback that deletes a module is kept; unreachable advisory sources and names VCNP cannot find in the affected release are flagged. The 20-seed and 7-seed runs are unchanged.

## [2026-11-22] update | vulnerable-functions: `--check` counts only seeds with a hand list | claude (CathrineShalby)
- concepts/vulnerable-functions-from-fix: seeds with no hand list are printed as `nolist` and reported apart ("not compared; N flagged"), so an empty list no longer counts as found or the same (Mohannad on #149: all 27 seeds gave "same 14, found 25"; now 13/20 and 18/20, 7 with no list, all flagged).

## [2026-11-22] ingest | --reuse-app for real direct apps; real-world rebuild after the P fixes | claude (vex-ds-v4-57)
- Bug: a direct seed with an `app:` block took the staged path before the --reuse-app check, so SYNTH asked the model for a new PoC (11-19 rebuild: cirrocumulus, plagiarism-detection, titiler failed on "No LLM credentials"). Fixed in `stage_affected(reuse_root=...)`: app staged from the seed, PoC from `<reuse>/<seed>/shared/poc.py`, recorded `reused`.
- dtale and openml.org's 11-19 `docker build` timeouts (1800 s) were PyPI at 26-80 kB/s that evening (`docker buildx history logs`), not a code change: on 11-22 both built in ~4 min. Check the build history before raising a timeout.
- Rerun on the fix (`/home/user/Documents/Vex-DS/rebuild-2026-11-22/realworld-*`, local, with DB): 6/6 admitted, 31 samples, every mutation's admitted/skipped state equal to freeze-2026-11. Titiler's VCCA (file constant, #145) is rejected by the #143 line check; its parent stays admitted.

## [2026-11-22] update | report paper --synth-from: SYNTH facts from the build a --reuse-app rebuild reused | claude (subagent, claude/paper-report)
- decisions/2026-11-17-paper-report: decision 6. App, PoC, Time, Cost and the rejected attempts of a seed come from its dir in a `--synth-from` dataset; labels, OBF, V_stat, N, Sankeys and flags from `--part`. A seed in two datasets is an error; a seed the earlier build crashed on shows -- in the SYNTH columns. Checked on rebuild-2026-11-19 against the freeze tables (32 rows, 0 differences); without the option the output is byte-identical.

## [2026-11-23] decision | report paper: live apps hidden by a seed marker (`app.disclosure: pending` + `app.alias`) | claude (subagent, claude/paper-report)
- decisions/2026-11-17-paper-report: decision 7 (#139 review, Mohannad and Cathrine). The real-world table shows a marked seed's alias with no flag; `--anonymize` wins. Read from the repo spec, else the stored seed.json. decisions/2026-11-09-v2-provided-apps: the two fields. Marked: plagiarism-detection (App A), ATS (B), LegalAssistant (C), Studlyf_v2 (D), per Cathrine on #150 (2026-11-23). On the 2026-11-22 rebuild the output with no flag equals run-report.sh's with its `--anonymize` flags.

## [2026-11-25] decision | separate stores for D, D_OBF, D_rej (and refused rewrites) | claude (vex-ds-v4-81)
- Added decisions/2026-11-25-separate-stores (Jawed's choices: one DB with a store column, one-shot migration, rejected mutants/variants keep sample.json). Not implemented yet.

## [2026-11-25] decision | separate stores implemented (branch vex-ds-v4-81/separate-stores) | claude (vex-ds-v4-81)
- decisions/2026-11-25-separate-stores: readers, migration details; concepts/obfuscation: refused twins kept in refused/; decisions/2026-09-28-dataset-layout: pointer to the stores; README layout block.
- Migrated rebuild-2026-11-22 (4 parts, attempts from the freeze, scratch copy only): every freeze attempt accounted for (22 + 1 + 5 + 15), report paper unchanged except the SYNTH rejection causes.

## [2026-11-26] decision | freeze-only seeds' attempts count in D_rej | claude (vex-ds-v4-81)
- decisions/2026-11-25-separate-stores: Jawed decided that the attempts of seeds SYNTH never admitted count in D_rej and r_rej (`--add-unbuilt`), and migrate-stores leaves OLD's DB without -wal/-shm files.
- A migrated copy of the freeze for `report paper --synth-from` is kept locally outside the repo, next to the freeze, as `freeze-2026-11-stores/` (regen.sh, MIGRATED.txt).

## [2026-11-26] decision | D_rej typed by kind; refused rewrites into D_rej; infra errors out (Jawed) | claude (vex-ds-v4-81)
- decisions/2026-11-25-separate-stores: Jawed's change of 2026-11-26 (relayed by vex-ds-v4-3f after the D_rej audit). Refused rewrites go into D_rej (`refused` store dropped); every D_rej program has `rej_kind` / `rej_cause` / `rej_blamed` (row + `rejection.json`, replacing `reason.json`; `store/rejection.py`); only a candidate that produced a program is in D_rej, so SYNTH stops archiving an attempt whose verify errored twice; `report rq1` gives D_rej per kind and r_SYNTH, r_MUT, r_OBF (rejected/refused) plus the pooled r_rej; `report paper` reads causes and refused rewrites from the DB and gains v_stat, unverified, fixed_run, comment_strip, reuse_gate; `migrate-stores` types attempts from the source build's metrics.json and leaves out infra-error attempts (counted). concepts/obfuscation updated.
- The local derived copy `freeze-2026-11-stores/` regenerated: same counts per store (D 115, D_obf 184, D_rej 51: 43 synth_rejected, 3 mut_rejected, 5 obf_rejected, 0 obf_refused), 0 infra-error attempts left out; the freeze stayed byte-identical.

## [2026-11-26] decision | D_rej: `reuse_gate` cause dropped, `rej_reused` added (Jawed) | claude (vex-ds-v4-81)
- decisions/2026-11-25-separate-stores (Rejection record): a --reuse-app parent the gate rejects has the cause of the check that failed, as in a fresh run (snorkel-T: v_stat), and `rej_reused = 1` (INTEGER column, `rej_reused` true/false in rejection.json); `report paper` drops the reuse_gate row; migrate-stores retypes a dataset typed with reuse_gate. The freeze copy has no reused parent: its counts and causes are unchanged.

## [2026-11-25] decision | vexds dataset merge, rebuild-2026-11-22/all | claude (subagent, vex-ds-v4-e9/dataset-merge)
- decisions/2026-11-25-dataset-merge (new): the command and the merged 2026-11-22 rebuild. 7 folders, App B's first attempt in realworld-p150 left out: 436 - 5 = 431 samples (167 canonical, 264 twins); rows per table equal the parts' sum; rq2 JSON for both NAT generators equals the 7-part run. `report paper` on one folder puts every seed in one kind (per-kind symlink view used, all 9 real apps listed); `report nat-failures` needs MERGE.json's source names to find run folders (fix suggested, not made).

## [2026-11-25] update | report paper: a part of several kinds takes each seed's kind | claude (subagent, vex-ds-v4-e9/dataset-merge)
- decisions/2026-11-17-paper-report: decision 10 (8 before the merge with #161) (Jawed). A --part whose seeds are of several kinds (a `vexds dataset merge` output) takes each seed's kind (provided app = realworld, cve.location.transitive = transitive); one-kind parts keep their KIND. b8's 2026-11-22 command and the 7 original parts give byte-identical files to origin/main's code; on `all` the real-world table lists the 9 apps (49 samples). transitive10's dagger cannot be kept inside a merged folder. decisions/2026-11-25-dataset-merge: readers section updated (paper fixed here, nat-failures fixed on vex-ds-v4-e9/nat-failure-modes).

## [2026-11-26] update | vexds dataset merge: #165 review fixes | claude (subagent, vex-ds-v4-e9/dataset-merge)
- decisions/2026-11-25-dataset-merge: decision 3 corrected (json_path: 413 of 431 resolve into the source folders, 18 name the p150 build host; the earlier "already did not resolve" was wrong) and extended (run_dir matched through the path as given too; run_dirs left outside the merge counted in MERGE.json and warned about, not refused). Decision 6: `--out` inside a `--dataset` folder is refused. Decision 7 (new): source DBs opened through `Path.as_uri()`. The rq2 check used multi-`--dataset` code that comes with PR #168, not on main.
- decisions/2026-11-17-paper-report: decision 10 (8 before the merge with #161), the per-seed kind applies to the complexity rows of the mixed part only.

## [2026-11-24] decision | paper terminology: one name per thing (10 decisions) | claude (for Jawed)
- decisions/2026-11-24-paper-terminology: consumer (not application/app/driver), obfuscated variant, parent (not source), label ν = ⟨σ, j⟩ with the witness apart, witness vs verification record (`evidence`) vs effect channel, role vs oracle, api_c / F_c / H_c (seed `sink.fq_call` / `vulnerable_functions` / `harmful_calls`), intermediate package M (not wrapper), one table (sample, variant, candidate, rejected candidate; no "canonical"), rejection set D_rej with role disagreement as its mixed case (was D_disagree). Paper not edited yet; `vexds report paper` captions to change in a small PR; rate denominator to check (run.py:1848).

## [2026-11-24] update | report paper: generated captions and headers in the paper's terms | claude (subagent, vex-ds-v4-3f/report-paper-terminology)
- decisions/2026-11-17-paper-report: decision 8. Consumer, intermediate package $M$, "a role rejected it", Sankey band "rejected ($n$)", per [[2026-11-24-paper-terminology]]. Data names, colours and aliases unchanged; on the 2026-11-22 rebuild only wording changed and `numbers.json` is byte-identical.

## [2026-11-26] update | report paper terminology: #161 review wording | claude (subagent, vex-ds-v4-3f/report-paper-terminology)
- decisions/2026-11-17-paper-report: decision 8. The key says "$V$ rejected it" and the Sankey caption "rejected by $V$" (Jawed: generic, they cover every rejected candidate); "five candidates", not "five samples"; Sankey band width is proportional to candidate count; the `--synth-from` help names the Consumer column. `numbers.json` byte-identical on the committed `datasets/paper10*` (main vs this branch).

## [2026-11-19] decision | `vexds report rejections` (#90) | claude (vex-ds-v4-45)
- decisions/2026-11-19-rejection-report (new): per rejected attempt every failed deciding check, a pattern (V_spec, fixed release, harmless input, PoC attacked itself, PoC client other, function not reached, no effect) and its evidence; mutation forms' outcomes and grouped refusal/skip reasons. Freeze run: 47 rejected attempts (42 PoC, 4 app, 1 fixed_run; the earlier 46 missed pyyaml CVE-2017-18342, admitted by SYNTH, rejected by the fixed release).

## [2026-11-19] update | #151 review (Copilot): `report rejections` lists only the checks that gate SYNTH | claude (vex-ds-v4-45)
- decisions/2026-11-19-rejection-report: V_stat listed only when the seed's v_stat.mode is hard (`v_stat?` without a stored seed.json); only `decides_both`/`decides_affected` probes listed or pick a pattern; an unmeasured `library_reach` leaves "reached" empty; a verdict-less record keeps its error as detail; a non-file output target stops the write before any file is replaced. Freeze run: only 15 failed-checks cells change, tables identical.

## [2026-11-19] update | #151 review (Copilot, round 2): legacy probe roles, V_spec detail, write rollback | claude (vex-ds-v4-45)
- decisions/2026-11-19-rejection-report: pre-#77 roles (`required`, `attribution`) read through `LEGACY_ROLES` before the role filter; the CSV keeps `detail` on `v_spec` rows too (featurebyte's now explains itself); a failed move during the write puts the old output back. Freeze run: tables and JSON identical, one CSV cell filled.

## [2026-11-26] decision | report rejections: live apps hidden by their seed marker, --synth-from, "PoC never delivered its input" | claude (subagent, vex-ds-v4-45/synth-rejections)
- decisions/2026-11-19-rejection-report: decisions 5 (a seed marked `app.disclosure: pending` shows its alias with no flag, through `paper.undisclosed_alias`; `--anonymize` wins) and 6 (`--synth-from`, as in `report paper`), per Jawed on the #151 review. Decision 2: new pattern "PoC never delivered its input to the app" (`poc_client` failed with no violation and `library_reach` failed), from Cathrine's featurebyte case. Decision 1: comment-strip detail from `synth.error`, fixed-release effect of a parsed verdict. Freeze run: same counts, no live app name in any output.

## [2026-11-12] decision | NAT moves to vulnerability-analysis 3.0.0, one clean container per sample | claude (vex-ds-v4-e8)
- decisions/2026-11-11-nat-redesign (draft): new generator tool `nat3` next to 2.x; `vexds nat3 images` builds one clean image per sample mirroring V_dyn's environment; leak scan; results in `generator_verdicts` under their own generator_version, plus raw outputs in `<dataset>/nat3_runs/`; fresh container and caches per sample; smoke test on 5 pyyaml samples (status 4/5, justification 2/5).
- decisions/2026-11-11-nat-redesign: 10-sample test through `vexds score` (dulwich direct, pyyaml transitive): status 9/10, justification 4/10; CNP/VCCA misses are 3.0.0 labels vs the frozen map, pyyaml VCNP a real miss; rate-limit retries and PIP_NO_CACHE_DIR added. Handoff handoff/2026-11-12-nat3.md.

## [2026-11-16] ingest | NAT 3.0.0 with Gemma 4 26B-A4B on a local vLLM (run gemma1) | claude (vex-ds-v4, session fb0ff5b9)
- Added sources/2026-11-16-nat3-gemma4-run (draft): setup (RedHatAI FP8 checkpoint, vLLM v0.33.0, TP=2, 128k, fp8 KV), why not 31B, the repetition loop and Jawed's >50%-failures temperature rule (not triggered: 0 failed at 30 and 60 min), full truth x prediction tables for Gemma and Claude on 114 samples, the 3 under_investigation samples. Branch claude/nat3-gemma (local). Handoff handoff/2026-11-16-nat3-gemma.md.

## [2026-11-19] decision | nat3: PR #218 (CISA vocabulary) entry with Gemma, and `vexds nat3 run` | claude (for vex-ds-v4-53)
- decisions/2026-11-19-nat3-cisa-pr218-and-run-command (new, draft): registry entry `nat3-cisa-gemma4-26b-a4b` (NVIDIA develop + PR #218 at 501a448, nvidia-nat 1.8.0, `config-cisa-vex.yml`, Gemma's model/server/cap), entries can pin `blueprint_source` + `blueprint_config`, CISA answers mapped by `runner.map_cisa`; `vexds nat3 run` (canonical/twins/all, skip globs, resumable, START/DONE lines, RUN.txt) replaces the bash run scripts. decisions/2026-11-11-nat-redesign: pointer section. Branch vex-ds-v4-53/nat3-run carries e8's nat3 work and the Gemma/Qwen entries onto main.

## [2026-11-23] update | `vexds report nat-failures`: NAT failure modes as a command | claude (vex-ds-v4-e9)
- concepts/nat-failure-modes-report (new, draft): the command reproduces b8's hand log analysis (raw/nat3-failure-modes-2026-11-23) over admitted samples only, per scope × build and pooled, with every text rule a documented regex. Run on rebuild-2026-11-22 with the 4 unadmitted samples included, it matches b8 on every item except 3c (34/36 vs 33/36) and 7 (23/29 and 4/16 vs 22/28 and 5/17; one difference is a failed `/rootfs` call, which the command does not count). Admitted-only, it gives e.g. VCCA→affected 27, no CVE info 303/378 and contradicting verdicts 19/134. Paper numbers come from the command, not the hand counts.

## [2026-11-25] update | report nat-failures on a merged dataset | claude (subagent, vex-ds-v4-e9)
- concepts/nat-failure-modes-report: run folders of a `vexds dataset merge` output are found through MERGE.json's source names; a WARNING on stderr when verdicts exist but no run folder is found. On rebuild-2026-11-22/all vs its 7 parts, the JSON differs only in `datasets` (425 runs) for the released run (cisa-rebuild1 + -obf, nat3-cisa-gemma4-26b-a4b) and the fixed run (cisa-pretriage3-1 + -obf, nat3-cisa-gemma4-26b-a4b-searxng-pretriage3, its registry entry overlaid from e0f34fee in a scratch copy only).

## [2026-11-26] update | report nat-failures: #158 review fixes; "body-flow" renamed "constant not acknowledged" | claude (subagent, vex-ds-v4-e9)
- concepts/nat-failure-modes-report: a verdict whose raw_output names a run not under the given tags is skipped and counted (`n_named_run_missing`), never paired with another run's folder; a merged folder's own runs (`<tag>-<folder name>`) are found as well as its sources' (MERGE.json names, still read); item 5's not-5c count is "constant not acknowledged" (`c_constant_not_acknowledged`, was `not_c_body_traced`): it does not show that NAT traces the request body (Jawed). On rebuild-2026-11-22/all the numbers are unchanged (425 runs, all selected through raw_output; VCCA->affected 1/27 acknowledged, 26/27 not).

## [2026-11-25] update | `vexds nat3 run` skips unadmitted samples by default | claude (for vex-ds-v4-e9)
- `vexds nat3 run` leaves out samples whose truth is not affected/not_affected (under_investigation; the rq2/rq3 rule) and prints `skipped unadmitted N` in TODO/SUMMARY, dry runs included; `--include-unadmitted` runs them. decisions/2026-11-19-nat3-cisa-pr218-and-run-command: one bullet. Branch vex-ds-v4-e9/nat3-skip-unadmitted (off vex-ds-v4-53/nat3-run).

## [2026-11-26] update | `vexds nat3 run` unadmitted skip: report dependency and what counts as unadmitted | claude (for vex-ds-v4-e9)
- decisions/2026-11-19-nat3-cisa-pr218-and-run-command, nat3/README.md, run.py docstring and `--include-unadmitted` help (PR #166 review): unadmitted is any truth other than affected/not_affected (under_investigation, fixed, no label), not only under_investigation; the reports leave these samples out only once PR #168 (rq2/rq3 `SCORED_TRUTH`) and PR #158 (`report nat-failures`) merge, and before #168 a run made with the skip has a lower rq2 n than an older run of the same dataset.

## [2026-11-26] update | nat3 run resume key, recategorize model, source path (#153 review) | claude (vex-ds-v4, #153 review)
- decisions/2026-11-19-nat3-cisa-pr218-and-run-command: `vexds nat3 run` resumes on (generator, generator_model, generator_version), since nat3-nemotron and nat3-claude-opus-4-6 share a version.
- decisions/2026-11-11-nat-redesign: `nat3 recategorize` reads only the `--generator` entry's model's runs and stores rows under that entry's model (source model in raw_output).
- sources/2026-11-16-nat3-gemma4-run: sources path now points at handoff/archive/2026-11-16-nat3-gemma.md (the handoff was archived).

## [2026-11-24] decision | report rq3-tables and report seed-set: the scratch RQ3 and seed-set table scripts as vexds subcommands | claude (subagent, vex-ds-v4-3f/report-paper-tables)
- decisions/2026-11-17-paper-report: decision 9. `vexds report rq3-tables --out DIR NAME=PATH ...` (rq3-verdicts, rq3-utility, rq3-robustness, rq3-flips from `report rq3` JSON per build) and `vexds report seed-set --out FILE --part BUILD=DATASET ...` (tab:seedset from the seeds; class from `profile_for`, not numbers.json). New modules `evaluate/metrics/rq3_tables.py`, `seed_set.py`; paper.py imported, not edited. On the paper's inputs the output equals the scratch scripts' except the header comment and the seed-set caption/header wording (`$\capi$`, "the vulnerable API", "reachability role").

## [2026-11-23] update | `vexds report rq2`/`rq3` emit the lenient FNR next to the strict one | claude (vex-ds-v4-e9)
- `src/vexds/evaluate/metrics/rq2.py` adds `fnr_lenient` (Off answers dropped from the denominator) and `fnr_split` (n truth-affected, # pred not_affected, # Off) to every scope; `fnr` stays the strict FNR (Off counts as a miss). The paper reports both, and its numbers must come from a `vexds` command (AGENTS.md). Synthetic-direct (nat, gemma-4-26b-a4b): canonical strict 4/15, lenient 2/13; combined 11/40 and 4/33 (final data, after the NAT retries).

## [2026-11-23] update | `vexds report rq2`/`rq3`/`rq3-flips`: repeated `--dataset` (merged populations); unadmitted rows no longer scored | claude (vex-ds-v4-e9)
- `src/vexds/evaluate/metrics/rq2.py`, `rq3.py`, `rq3_flips.py`: several `--dataset` values are scored as one population. Marginal scopes: the `generator_verdicts` rows of every `<dataset>/vexds.db` are concatenated and `build_metrics` runs once on the union. Paired flips: twins pair with their parent inside their own DB only, the raw counts are summed, and the Wilson CI and McNemar are recomputed from the sums (`paired_flips` = `flip_stats(flip_counts(...))`). Several datasets need `--out` (`--metrics` for `rq3-flips`); the JSON adds `"datasets"`, `"dataset"` is the paths joined with " + ", and `paired_flips` adds `per_dataset` counts. One `--dataset` keeps the single-dataset output (golden files from the pre-change code in `tests/fixtures/rq_metrics/`).
- Fix: `generator_verdicts` also holds `under_investigation` rows (samples whose mutation was never admitted; 6 in rebuild-2026-11-22, all canonical, none with a twin). They were counted in `n`, the status-accuracy denominator and Off, and as a hidden `Off` truth row in the Table 6 cells. `build_metrics` now drops every row whose truth is not affected/not_affected and reports `n_excluded_unadmitted` per scope; `rq3_flips` drops pairs with an unadmitted twin or parent and reports the count. Canonical status accuracy, nat3 gemma-4-26b-a4b: synthetic-direct 44/69 -> 44/68, synthetic-transitive 17/34 -> 17/32, transitive10 30/40 -> 30/39, realworld-direct 3/9 -> 3/8 (Off 4 -> 3), realworld-transitive 3/6 -> 3/5; held-out scopes and paired flips unchanged.
- Merged (after the fix): synthetic-transitive + transitive10 canonical 47/71, held-out 85/130, flips 43/130 (60 + 70 pairs), McNemar b=17 c=5 p=0.0169; realworld-direct + realworld-transitive canonical 6/13, held-out 6/16, flips 8/16, b=2 c=3 p=1.0.

## [2026-11-23] update | `vexds report rq3`: paired flips per imposed truth label, plus justification flips | claude (vex-ds-v4-e9)
- `src/vexds/evaluate/metrics/rq3_flips.py`: `paired_flips` adds, after its existing keys (nothing existing changes), `per_label` keyed like the rq2 Table 6 rows (the parent's truth: `affected` or the not_affected justification, `Off` if none). Each label: `n_pairs`, `n_flips`, `flip_rate` (Wilson 95%), status `directions`; the labels sum to the pooled counts. For not_affected labels only, a separate **justification flip**: among pairs whose parent and twin are both mapped not_affected (`n_both_not_affected`), the mapped justifications differ (absent = Off); `justification_flip_rate`, `justification_directions`. Status flips never see these, and they are not counted in `n_flips`. Twins keeping their parent's label is checked: `n_truth_mismatch` per label, `n_truth_label_mismatch` + `truth_label_mismatches` pooled (a mismatched pair still counts under the parent's label). Merged datasets sum the per-label raw counts and recompute the rates. Console: a per-label table under the flips lines. Golden files unchanged; the golden test adds the new keys and table to its expectation.
- nat3 gemma-4-26b-a4b, rebuild-2026-11-22 (pooled values identical to `tables/nat/*.rq3.json`; 0 truth mismatches everywhere). Status flips / justification flips:
  synthetic-direct affected 4/25, CNP 6/19 | 1/12, VCNP 9/23 | 3/4, VCNIEP 6/25 | 1/19, VCCA 9/17 | 1/3 (pooled 34/109);
  synthetic-transitive + transitive10 affected 12/30, CNP 5/18 | 0/13, VCNP 10/28 | 3/7, VCNIEP 8/30 | 5/22, VCCA 8/24 | 4/9 (pooled 43/130);
  realworld-direct + realworld-transitive affected 4/7, CNP 0/2 | 0/0, VCNP 1/4 | 0/0, VCNIEP 3/3 | 0/0 (pooled 8/16).

## [2026-11-26] update | rq2 lenient FNR: drops only answers with no status (#157 review) | claude (vex-ds-v4-e9)
- `src/vexds/evaluate/metrics/rq2.py`: the lenient FNR drops only abstentions (mapped_status `Off`), the paper's definition (Jawed on #157; Copilot's comment on rq2.py:256). A `not_affected` answer with an Off justification (osv-scanner `not_in_db`, the one-shot LLM's invalid justification, NAT FALSE with no label) is a confident wrong answer and stays a miss in both FNRs. Docstring and JSON `definitions` reworded; the console split prints "no status N", which can be smaller than Table 6's Off column and the `Off(out-of-vocab)` line (both also count `not_affected` answers with an Off justification; that line now says so). `tests/unit/test_rq2_metrics.py`: the 28/4/7 fixture is labelled as pre-retry counts, not the final synthetic-direct numbers. Numbers unchanged.

## [2026-11-26] update | `vexds report rq2`/`rq3`/`rq3-flips`: merged-population guards (#168 review) | claude (vex-ds-v4-e9)
- `src/vexds/evaluate/metrics/rq2.py`: a dataset given twice is found by resolved path (`dsA` and `/abs/dsA` were scored twice; Copilot on rq2.py:230), and several datasets must not share a scored `sample_id` (`check_disjoint_samples`; a part next to a merged folder that holds it). Both are hard errors. The paper's merges are disjoint (transitive 204 ids, real-world 49 ids per generator).
- `src/vexds/evaluate/metrics/rq3_flips.py`: `merge_into` fails when the metrics JSON's `datasets` (or `dataset`) is not the `--dataset` list, so one file never holds the scopes of one population and the flips of another; an unadmitted twin is counted in `n_excluded_unadmitted` before the unscored-parent check, never as unmatched.
- Golden files `tests/fixtures/rq_metrics/single.*` regenerated with #157's reworded definitions and console labels (numbers unchanged). Rerun on copies of the rebuild-2026-11-22 DBs: every scope and paired-flip count equals `tables/nat/*.rq3.json`.
- The 167 -> 161 canonical rows in the PR are the merged `all/` dataset: the five parts in the 2026-11-23 entry (158 -> 152) plus realworld-p150 (6) and realworld-p150-ats (3), which have no unadmitted rows.

## [2026-11-26] update | `vexds report rq3-tables`: undefined McNemar p, unscored scopes, consistent test fixture (#162 review) | claude (vex-ds-v4-3f)
- `src/vexds/evaluate/metrics/rq3_tables.py`: a McNemar p of None (no A<->N flips) printed with `.2f` raised TypeError; an unscored scope (`{"n": 0, "note": ...}`, e.g. held_out with no variants) raised KeyError. Both print `--`, and an unscored build draws no bar. A JSON without `fnr_lenient` or `paired_flips.per_label` stops with the missing keys named. The branch now merges #157, #168 and the per-label PR (merge order #153, #157, #168, per-label, #162), so it runs on the keys `report rq3` writes.
- `tests/unit/test_rq3_tables.py`: the hand-made builds now have counts that agree (the real-world build had accuracy 7/4); new tests run `report rq2 --both` + `rq3-flips` on a small DB and draw the tables from that JSON.
- The paper's four tables (`rebuild-2026-11-22/tables/nat/*.rq3.json`, and the same JSON rewritten by the stacked producers on copies of the DBs) are byte-identical to the Overleaf ones. Decision 9 of [[2026-11-17-paper-report]] updated.

## [2026-11-25] decision | V_spec matcher: alias.sub.attr calls; SYNTH retry: a native load without reach is not the script acting itself | claude (for Cathrine)
- `verify/spec.py` `_call_matches_symbol` follows the receiver's first name through the imports for `pa.ipc.open_stream(...)`; only featurebyte's direct seed (#150) changes, checked old vs new on the 11 real-world seeds and the paper10/paper10-direct programs.
- `build/feedback.py` `poc_acted_itself`, used by `blame` and `retry_feedback`: a failed `poc_client` with no violation, only `allowed_native`, and no effect falls through to "the effect did not appear"; with an effect it stays the script's (decisions/2026-11-05-poc-native-lib).

## [2026-12-01] update | nat3: the paper's blueprint-fixes entry `nat3-cisa-gemma4-26b-a4b-pretriage3` on main, without SearXNG | claude (vex-ds-v4-20)
- From #167 (vex-ds-v4-e9): `configs/nat/pretriage3/` (patch sha256 47614f78, Dockerfile, README), the entry, the runner's `blueprint_patch` preflight check and the Docker test of each fix. Left in #167: SearXNG, the Tavily shim, search health, the `-searxng-*`, `-pep503` and `-pretriage2` entries.
- The entry equals e0f34fee's (the code of the paper's cisa-pretriage3-nosearch-1 runs) except `provenance.note`; the six fixes match NVIDIA PRs #221-#226 by `git patch-id`. Section added to [[2026-11-19-nat3-cisa-pr218-and-run-command]].

## [2026-12-01] update | `vexds report seed-set` writes the paper's two seed tables; `report rejections`: VCCA skip rule | claude (vex-ds-v4-20)
- `src/vexds/evaluate/metrics/seed_set.py`: `--out` is now a directory that gets `seed-set.tex` (Table 3 by class and kind, computed caption counts) and `seed-list.tex` (the appendix list, CWEs ascending, no V_stat columns). Kind names in `KIND_NAMES`; generic and other-class CWEs decide no kind. On the 2026-11-25 rebuild's seeds both files equal the paper's hand-edited ones except the header comment and `\jawed{}`. Decision 9 of [[2026-11-17-paper-report]] updated.
- `src/vexds/evaluate/metrics/rejections.py`: skip rule `attacker_constant` ("A constant the attacker still controls", eval §5.2) for the VCCA skips of ats-resume-analyzer and docsifer ("No constant path is out of the attacker's reach"), which fell into `other`. On all-c990e361 no skip or refusal reason is `other` now.
## [2026-12-01] update | separate stores: #169 pre-merge fixes (Cathrine's review, paper finding) | claude (vex-ds-v4-81)
- origin/main merged into vex-ds-v4-81/separate-stores (#151, #153, #157, #158, #161, #162, #164, #165, #166, #168, #170).
- `nat3/images.py` `build_context`: `shared/` through `progstore.seed_dir_of`, so a store-layout transitive sample's image keeps `closure.lock`, `deps/` (M) and the app's manifests (#169 review point 1, #153 note).
- decisions/2026-11-25-separate-stores: the fixed run blames `seed`, the comment strip `consumer`, a reused parent the gate rejects its verdict's `blame`; `rej_reused` on every reused path; `rejection.BLAMED_BY_CAUSE`; migrate-stores completes a dataset typed before by migrating it again, accepts a read-only OLD and removes a partial NEW on failure; pre-#77 probe roles through `LEGACY_ROLES` in `synth_cause`.
- decisions/2026-11-19-rejection-report: `report rejections` reads `D_rej/synth.attempt-*` (an `--attempts-from` attempt with its origin's metrics.json); `dataset merge` keeps stores and rejection records (test).
- rebuild-2026-11-25 re-typed on scratch copies: only pyyaml CVE-2017-18342 (fixed_run: blamed NULL -> seed) and snorkel-T's reused closure (v_stat: NULL -> consumer, rej_reused 1) change; `report rq1` sets (|D| 157, |D_OBF| 256, |D_rej| 53) and `report paper` numbers.json unchanged.
- handoff/2026-11-25-separate-stores-rej-obf.md archived (status done).

## [2026-11-26] update | report paper: SYNTH rejection causes in SYNTH's blame order; library_reach blames the app | claude (subagent, vex-ds-v4-3f/blame-library-reach)
- decisions/2026-11-17-paper-report: decision 3. `CAUSES` follows `build.run.blame`: `poc_client` before the harmless input, `fs_region` (no effect, PoC) before `library_reach`, which now reads "effect appears without the code of the library" and blames the app. On the 108 rejected attempts in the inputs of the 2026-11-25 RQ2 report, every app/PoC cell now equals `blame()` (the fixed-release and "other" rows aside: `blame()` has no seed target); 14 attempts with neither effect nor library reach move from "PoC does not reach the library" to "no effect observed", and none is left in the `library_reach` row.

## [2026-12-02] update | SYNTH rejection causes in SYNTH's blame order, now in `rejection.SYNTH_CHECKS`; library_reach blames the consumer (#172 redone on #169) | claude (subagent, vex-ds-v4-3f/blame-library-reach)
- origin/main (#169) merged into vex-ds-v4-3f/blame-library-reach: the order had moved from `report paper`'s CAUSES to `store/rejection.py`, and the cause is stored (`rej_cause`), so 87fb07ae's paper.py change alone no longer fixed it.
- `rejection.SYNTH_CHECKS` follows `build.run.blame`: `poc_client` before `benign_handled`, `fs_region` before `library_reach`; `synth_cause` reads the explicit `V_DYN_CHECKS`, not `SYNTH_CHECKS[1:-1]`; `BLAMED_BY_CAUSE["library_reach"]` is `consumer`. paper.py `CAUSES` in the same order; the library_reach row reads "effect appears without the code of $L$" (Fig. 9), blamed on the consumer; `v_stat` blamed on the consumer, not "app" (#161 terms). decisions/2026-11-17-paper-report decision 3, decisions/2026-11-25-separate-stores (rej_cause row).
- A dataset typed before keeps its old `rej_cause`: `migrate-stores` refuses a typed dataset and `_retyped` keeps a stored cause. Of the inputs of rebuild-2026-11-25/tables/paper-rq2-v3/run.sh, only freeze-2026-11-stores/realworld-direct plagiarism-detection `synth.attempt-4` changes (library_reach -> fs_region). On scratch copies (typed stores: SYNTH rows untyped first; parts without a DB: `_type_attempt`), `report paper` gives the real-world SYNTH rows of Fig. 9: 1 V_spec, 18 PoC itself, 14 no effect (33 of 43 attempts); numbers.json equals paper-rq2-v3's but for paths, pyyaml CVE-2017-18342's `fixed_run` (#169) and docsifer's call depth (342d16fe, not on main).

## [2026-12-01] ingest | report figure + report owasp-failures: the paper's RQ3 figures and results table | vex-ds-v4-20 (for Jawed, vex-ds-v4-20/report-figures)
- concepts/report-figures (new): the two commands, the inputs file format (dated, local absolute paths, `about` per key, `options` for the table layout), which keys each figure reads, how to regenerate a paper figure from its `% Command:` line, the golden tests. On 2026-12-01 every output on the data of record (inputs-2026-11-30.json, -compact for the RQ3 table) equals the Overleaf B1 file apart from its `%` lines.

## [2026-12-02] update | report owasp-failures: live apps hidden by the repo spec, build from the seed (#173 review) | claude (vex-ds-v4-20)
- `src/vexds/evaluate/metrics/owasp_failures.py`: `app.disclosure` is read from the seed's spec in the repo first (`--seeds`, default every `datasets/*/spec/seeds`), through `paper.undisclosed_alias` as `report paper` and `report rejections`; a build made before 2026-11-23 stored no marker, and the four live apps' names reached `seed`, `seed_public` and `entry_detail` (Cathrine on #173).
- `build_of` takes a run's build from its seed.json through nat-failures' new `seed_build` (`app.consumer: provided` -> real-world, else `cve.location.transitive`), the part's name only as a fallback: a `vexds dataset merge` folder (`all`) counted every run as synthetic direct. `report figure` unchanged: Fig. 11 reads `groups.pooled.causes` and already refuses a JSON with real-world runs, a check a merged folder used to slip past.
- On the 2026-11-26 OWASP run (post-11-23 seeds, one folder per part) both JSON files of both versions are byte-identical before and after; synthetic.json equals the data of record. concepts/report-figures updated.

## [2026-11-25] decision | full runs for OBF variants; V_stat gates every synthesized program | claude (vex-ds-v4-65)
- decisions/2026-11-25-full-runs-and-vstat-rule (Jawed, 2026-11-25): every OBF variant gets the harmless run with the roles of its source; the fixed run only where the attack shows the effect (affected parent, its OBF variants); mutants and their variants record `fixed_run: n/a`. `v_stat.mode` stays, checked against `consumer` (synthesized `hard`, provided `advisory`); the 7 synthesized advisory seeds become hard; snorkel-T expected to drop at the rebuild.

## [2026-12-17] ingest | harvest scale test 2026-12-13 to 12-17: reports, investigations, redesign proposal | claude (9522fd35) for Jawed
- raw/2026-12-13-harvest-scale (reports, three meeting pages offline, figure scripts); sources/2026-12-13-harvest-scale-run; suggestions/harvester-chain-redesign (a proposal, open for other takes).
- Run outputs as a tarball on the draft release harvest-scale-2026-12-13-data, not in git.
- Handoffs for Catherine: 2026-12-17-harvester-chain-redesign, 2026-12-17-harvest-scale-results; 2026-12-14-seed-format-cleanup-185 gains the chain-field rename and the unused-field audit.
## [2026-12-10] ingest | why 4 paper seeds have no fixed_version (the 7 programs with no fixed run) | claude (vex-ds-v4-ea)
- sources/2026-12-10-unset-fixed-version (new): from the seed files' history, every empty `fixed_version` of the 4 seeds was set by hand: linuxfabrik-lib (harvested 5.0.0, removed in #120 review: TypeError on the app's string) and templated_dictionary (harvested 1.4.1, not on PyPI, removed in #120 review); terminal-controller and snorkel are hand-written seeds with no advisory-named fix (decision 23). The advisory step today gives 5.0.0, 1.4.1 (not on PyPI), none, none.

## [2026-12-10] update | the admitted parents with no fixed-version run are counted, with the reason | claude (vex-ds-v4-ea)
- A missing fixed version still never rejects. `gate.fixed_run_summary` counts the admitted parents whose fixed run was unavailable, by kind of reason (`gate.unavailable_kind`: no fixed version, image did not build, no reading, not docker). The build keeps the reason in metrics.json (`fixed_run_reason`) and rq1_metrics.json gets a `fixed_run` block; `vexds report paper` writes numbers.json `fixed_run` (overall and per kind, reading the affected sample's stored probe for builds made before) and prints "N of M admitted parents had no fixed-version run".
- On rebuild-2026-11-25/all-repack-35c01bab: 7 of 39 admitted parents, all "no fixed version" (4 synthetic-direct of 15, 3 synthetic-transitive of 14, none of the 10 real-world).

## [2026-12-10] decision | the fixed run installs the fix commit when no fixed release is on PyPI | claude (vex-ds-v4-ea)
- decisions/2026-12-10-fixed-commit (new, draft; Jawed's approval relayed): `library.fixed_commit` {repo, full hash}, installed as `dist @ git+<repo>@<hash>` in the CVE image, or as a forced, no-deps pin over an app closure's lock with resolved.json checking the commit; tag part `git_<hash>`; evidence and report show what was installed. The harvester fills it from the OSV range's fixed commit, else a fix-commit link in the project's repository.
- templated_dictionary: bcd90f0dafa365575c4b101e6f5d98c4ef4e4b69 (the sandboxing fix, two commits after the 1.2 tag) and 0740bd0ca8d487301881541028977d120f8b8933 (OSV's boundary, one commit later) are in https://github.com/xsuchy/templated-dictionary; setup.py there still says 1.2. No image built: the slow suite is pending.

## [2026-12-10] decision | the fixed run also runs the harmless input | claude (vex-ds-v4-ea)
- decisions/2026-12-10-fixed-run-harmless-input (new, draft; Jawed's rule relayed): linuxfabrik-lib at 5.0.0 read as a pass (no effect, app_ran) while its handler raised TypeError. The fixed container now runs V_dyn's benign run after the PoC; `benign_handled` failed there makes the reading unavailable ("app fails on the fixed version"), handled keeps it as before, no reading keeps it as before. Evidence and metrics.json (`fixed_run_harmless`) keep the harmless reading, for parents and obfuscated variants. Unit-tested with the container stubbed; no Docker run.

## [2026-12-13] decision | no fixed-version reading rejects (part G) | claude (vex-ds-v4-ea)
- decisions/2026-12-13-no-fixed-reading-rejects (new, draft; Jawed's decision relayed after a `vexds build --reuse-app` on main admitted linuxfabrik at 5.0.0 with "fixed run: clean"): any unavailable fixed reading rejects, cause `fixed_run_unavailable` (store/rejection.py), blamed on the seed, the reason in rejection.json `detail`; obfuscated variants as before (`obf_rejected`, `v_dyn`). `report paper` and the build summary count checked / clean / fires / no reading (rejected or admitted); `report rejections` has the pattern `fixed_unavailable`. decisions/2026-12-10-fixed-run-harmless-input notes the change.

## [2026-12-13] decision | an effect on the fixed version rejects even when the harmless input fails (part H) | claude (vex-ds-v4-ea)
- decisions/2026-12-13-no-fixed-reading-rejects: section H. `gate.with_harmless` keeps the PoC's measured effect as a `fixed_run` rejection whatever the harmless input did; a failed harmless input with no effect stays unavailable, which G rejects ("app fails on the fixed version"). decisions/2026-12-10-fixed-run-harmless-input's table notes it.

## [2026-12-13] update | the harvester writes no seed for a CVE with no fix to install (part I) | claude (vex-ds-v4-ea)
- `vexds seed harvest`: neither a fixed release on PyPI nor a fix commit means no seed; harvest.json's row gets `skipped: {reason: no fix, case, detail}` and stderr counts them. On today's advisories terminal-controller and snorkel are skipped. decisions/2026-12-13-no-fixed-reading-rejects section I.

## [2026-12-13] update | paper seeds: linuxfabrik 5.0.0 restored, templated_dictionary's fix commit (part J) | claude (vex-ds-v4-ea)
- datasets/paper10-direct and paper10 (transitive twins): linuxfabrik-lib CVE-2026-55426 `fixed_version: 5.0.0` again (the #120 comment updated: the fixed run now records "the app fails on the fixed version" and the gate rejects it); templated_dictionary CVE-2023-6395 `fixed_commit` https://github.com/xsuchy/templated-dictionary @ bcd90f0dafa365575c4b101e6f5d98c4ef4e4b69 (the upstream_fix). Both with `by: human` provenance. terminal-controller and snorkel unchanged (rejected by the gate). `vexds seed validate --buildable`: 32 seeds, 0 failing; golden prompts unchanged.

## [2026-12-13] update | `vexds recheck fixed` (part K) | claude (vex-ds-v4-ea)
- New subcommand group `recheck`, command `fixed` (src/vexds/verify/recheck.py): reruns only the fixed check (PoC + harmless input, gate.fixed_run) on a built dataset's admitted parents, read only, one JSON row per parent with the verdict under the 2026-12-13 rules and a summary; `--spec-seeds` (repeatable) for the spec's fixed version or commit, `--seeds`, `--jobs`. Unit-tested with Docker stubbed; dry run of its seed loading on the paper build: 39 parents. decisions/2026-12-13-no-fixed-reading-rejects section K.

## [2026-12-17] decision | #183 re-scoped: the fixed run no longer rejects for a missing reading (#186) | claude (vex-ds-v4-ea)
- Jawed (2026-12-17, #186): the fixed-release run becomes an audit of the admitted PoCs. On the #183 branch, parts G (no reading rejects, `fixed_run_unavailable`), H (an effect over a failed harmless input rejects) and I (the harvester skips a CVE with no fix) are reverted; B, C (counts as reporting only), E, F (recorded, not rejecting), J and K stay. decisions/2026-12-13-no-fixed-reading-rejects marked superseded; 2026-12-10-fixed-run-harmless-input says unavailable never rejects. Main's rule that a reading which fires rejects stays until the #186 branch.

## [2026-12-17] decision | #186: the fixed-release run is an audit, not a gate | claude (vex-ds-v4-hs)
- decisions/2026-12-17-fixed-run-audit (draft). Builds: `--fixed-run` off by default, recorded only at every call site (parent, P12, variants, `vexds run`); `fixed_no_effect` leaves the SYNTH causes; old builds' `fixed_run` cause still read. `vexds recheck fixed` becomes the two-step audit (harmless input on Lib@fix against a fresh run on Lib@vuln, then the attack with `poc_sink_args` captured); `vexds report fixed-audit` gives the RQ's per-seed table and counts and replaces the fixed-run half of paper-figs-tmp/count_vstat_fixed.py. Not done: the PyYAML CVE-2017-18342 rebuild, the audit run and the paper tables.

## [2026-12-20] decision | #186 review: `vexds audit fixed`, effect_not_reproduced | claude (vex-ds-v4-hs)
- decisions/2026-12-17-fixed-run-audit updated (Jawed's review, Mohannad's #186 comment): `vexds recheck fixed` renamed `vexds audit fixed` (module vexds.verify.audit); step 2 also runs the attack on the affected image in the same audit run, no effect there gives `effect_not_reproduced`; an unmeasured fixed effect gives `no_reading`; a captured api_c call is `valid` even with dropped calls. `report fixed-audit` counts the new cause.

## [2026-12-20] decision | #186 revised text: blocked, program_broken, affected_run_failed, answer_unstable | claude (vex-ds-v4-hs)
- decisions/2026-12-17-fixed-run-audit follows Mohannad's revised #186 text: `valid` -> `blocked`, `program_changed` -> `program_broken`; a harmless input failing on the affected image stops (`affected_run_failed`, checked first); the affected answer is the reference only when it reproduces P_s's admission `benign_answer`, else the flag `answer_unstable`. Dropped-calls rule, `harmless_not_measured` and `no_reading` unchanged.

## [2026-12-20] decision | #186 open questions decided | claude (vex-ds-v4-hs)
- decisions/2026-12-17-fixed-run-audit, section "Decided" (Jawed): dropped calls give `delivery_not_recorded` even with an api_c call; only api_c's own calls count (the Head class's constructor only when api_c is the class); a container with no reading is `no_reading` with `no_reading_image`; `harmless_not_measured`, `no_reading` and the old-build report rows stay; RQ4 checks every `attack_not_delivered` row by hand.

## [2026-12-23] decision | a seed keeps its lock (reproducible per-CVE image) | claude (session fec4c9dd)
- decisions/2026-12-23-seed-lock (new, draft; option A, Jawed 2026-12-23): `<seed folder>/requirements.lock` pins the per-CVE image (`--no-deps`, tag `_l<hash>`), synthetic transitive freezes reproduce it, the fixed run installs the fix over it; without one the build resolves as before and writes the admitted parent's frozen lock into the seed folder. decisions/2026-11-10-direct-replay-lock: "build-time images" under Not changed marked superseded; 2026-11-09-transitive-seeds-no-app-block notes that today's dependencies now apply to a seed's first build only. No seed lock backfilled yet.

## [2026-12-21] decision | V_dyn chain trace and the paper's observations | claude (vex-ds-v4-hs)
- Added decisions/2026-12-21-vdyn-chain-observations (Jawed's 12-20/12-21 decisions from the "V_dyn Chain Redesign" whiteboard): one function per observation of Def. run, Blocked_t kept, Exploit new, Table 2 rows in full, the #188 audit re-expressed, the stdlib tracer, the list of what is removed, the paper changes for Mohannad.

## [2026-12-21] code | V_dyn chain integration (WP3) | claude (vex-ds-v4-hs)
- V_dyn reads the paper's observations from one chain trace per run and admits by the rows of Table 2 (decisions/2026-12-21-vdyn-chain-observations); the 20 probes, probes.yaml and coverage.py are gone; the sink may lie outside F_c and a `file_delete` witness exists; handoff/2026-12-21-vdyn-chain updated.

## [2026-12-22] code | x_a:Exploit split by reason | claude (vex-ds-v4-hs)
- x_a:Exploit is split by reason into Exploit_no_effect / Exploit_poc_acted (PoC) and Exploit_no_sink_before_effect (consumer); not measured keeps x_a:Exploit (Jawed's blame decision).

## [2026-12-22] code | the consumer call c_P and D6/P8 in the tracer | claude (vex-ds-v4-hs)
- Args and VCCA's constant are read at c_P (api_c, or the reach_via wrapper M.f); the tracer saves c_P's file and loopback-URL arguments on the harmless run and VCCA ships them (decisions/2026-12-21-vdyn-chain-observations, rows 12-22); handoff/2026-12-21-vdyn-chain interface updated.

## [2026-12-22] code | Table 2 written over the chain | claude (vex-ds-v4-hs)
- V_dyn's rows are Reach/Halt over σ = (recv, c_P, api_c, F_c, H_c, eps) (verify/chain/reach.py); causes name the failing step (x_a:Reach_F_c, x_a:Reach_eps_order, x_a:Halt_H_c), blame kept per old cause (decisions/2026-12-21-vdyn-chain-observations, 12-22 table); handoff/2026-12-21-vdyn-chain updated.

## [2026-12-22] code | Blocked_t over the mutant's chain | claude (vex-ds-v4-hs)
- Blocked_t = Halt(site_t) ∧ Err ⊆ Sites_t along σ_t (cut(t): c_P for CNP/VCNIEP, F_c for VCNP), a start-up site no longer counts; the feature-off rows and Exploit follow the decision page's 12-22 table; causes Blocked_site, Blocked_halt_<step>, Blocked_err, noSite_*; handoff/2026-12-21-vdyn-chain updated.

## [2026-12-23] code | blame of the chain stopping inside P | claude (vex-ds-v4-hs)
- x_a:Pass_c_P .. Pass_H_c(_order) with no effect blame the PoC again (Jawed, 12-23; 456aeb5a had sent them to the app), with an effect the app; x_h:Ok decides before a PoC fallback; one table `rejection.BLAMED_BY_CAUSE` with `<cause>+effect` keys, read through `blamed_by` / `deciding_cause` by blame(), retry_feedback() and synth_cause (decisions/2026-12-21-vdyn-chain-observations, 12-23 row).

## [2026-12-24] code | #189 review fixes; the affected harmless run is Pass(api_c) | claude (vex-ds-v4-hs)
- decisions/2026-12-21-vdyn-chain-observations, rows 12-24: sinks hit at their call, Halt after a CNP site, VCCA with a loose M, reprs without addresses, pending entry points, `Pass_<step>_unlocated` blames the seed (the app for c_P = M.f), failed tracer installs, Client on Lib@fix, image version v0-2-1, and Pass(api_c) on the affected harmless run (Jawed).

## [2026-12-24] code | #189 approving review: VCNIEP with a loose M | claude (vex-ds-v4-hs)
- decisions/2026-12-21-vdyn-chain-observations: new 12-24 row (after a VCNIEP site Halt forbids api_c, F_c and H_c, not c_P; `Blocked_halt_c_P` is gone), and Pass(api_c) on the affected harmless run is a new rule, not the paper's "same entry point"; handoff/2026-12-21-vdyn-chain updated.

## [2026-12-03] update | VCNP V_spec checks that the manifest still declares L (#180, METH-12) | claude (subagent, vex-ds-v4-0b/vcnp-manifest-check)
- `verify.vcnp.check_installed` takes `manifest` and `library` and, after the library and app checks, fails with "manifest: no longer declares `L`" (or "manifest: no manifest supplied to check") through `spec.manifest_mentions`, the CNP check; `verify.gate.verify` passes it the same `build_manifest` and `_purl_project` CNP gets. The writer's rule (`build.writer.STRUCT_RULES`) and the paper already said so; the code did not read the manifest.
- On the data of record (rebuild-2026-11-25/all-repack-35c01bab), all 89 admitted VCNP programs (33 seeds; 47 of the programs transitive) declare L, both in `programs.manifest` and in the seed's `shared/requirements.lock`: no admitted sample changes. concepts/mutation-vcnp updated.

## [2026-12-03] decision | carry the generation record through --reuse-app; `vexds dataset carry-provenance` (#180, M7) | claude (subagent, vex-ds-v4-0b/carry-provenance, for Jawed)
- decisions/2026-12-03-carry-provenance (new; replaces decision 6 of 2026-09-30-synth-targets for reused targets): a reused program's `provenance.synth.{app,poc}` is the generating build's record, unchanged, in a fresh build's shape; unknown fields null, no marker, no history field (Jawed's spec change the same day replaced a first version with `reused_from`/`incomplete` in the sample); a provided app is `staged` and `fixture` (writer.py); build history only in metrics.json / the patch manifest; origin.json `copied_from` relative to the attempt folder.
- Code: `TargetProvenance.reused(entry)` + `generation_record` / `NULL_RECORD` (build/synth.py); `_reused` in the three --reuse-app paths (build/run.py); `store/carry_provenance.py` (`vexds dataset carry-provenance`); migrate-stores writes, and report rejections reads, relative `copied_from`.
- Applied to the data of record into `rebuild-2026-11-25/all-repack-35c01bab-prov` (RUN-prov.txt): 374 complete, 28 inferred (2 transitive10 seeds that crashed before writing a sample: `--infer-from` their build run's 6 other seeds, prompt_sha null; Jawed's option (a)), 18 unmatched (RW7-RW9, generated on a remote host); only the listed fields change; sample ids, labels, `report rq1`, `report rq3` (both NAT versions) and `report rejections` unchanged.

## [2026-12-28] update | concepts/obfuscation: a provided app's call-site files are obfuscated too; the wrapper's receiver is kept (#203) | claude (claude/obf-real-app-files, for Cathrine)
- concepts/obfuscation: new paragraph on provided apps (`run.obf_app_files`, staged and put back, archived, `files` in metrics.json), `preserve` = the receivers of `fq_call` and every `reach_via` entry (the #203 review's point 1), and the `sample.json` hash covering `app.py` only (point 3, not changed).
## [2026-12-24] code | six seeds' chains completed or corrected: utcp-cli x2 (H_c is asyncio.create_subprocess_exec, not str), banks x2, numexpr CVE-2023-39631, PyYAML CVE-2017-18342 | claude (vex-ds-v4-hs)

## [2026-12-28] decision | decisions/2026-12-28-sink-functions: `sink.sink_functions` and `sink.reached`; a sink below the root cause counts only with the root cause on the stack | claude (claude/sink-functions, for Cathrine)
- New page. Seed format: `sink.sink_functions` (where `harmful_calls` are, outside F_c) and `sink.reached` (`call` default, `later`). Tracer: `under_rc` on the hits in a sink function that is not a root cause, capped apart; `observe.exec_` / `steps._execs` drop the false ones (`Exec.sink_elsewhere`). Noted: on 3.12+ one `with open(...)` call writes two `line` events (main too).

## [2026-12-28] update | decisions/2026-12-28-sink-functions: the harvester writes and reads sink.sink_functions | claude (claude/sink-functions-harvest, for Cathrine)
- The chain step writes `sink.sink_functions` (verified) when sink-find's effect came from a function below the root cause; new `vexds seed sink-functions` writes it from a static `found.json` as a draft (`sink.sink_functions` draftable); chain-check reads it. On copies of #190's 73 seeds: 13 of 14 written, glances CVE-2026-33641 skipped (several calls on the line).
