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
