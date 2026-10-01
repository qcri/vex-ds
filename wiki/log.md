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


## [2026-09-30] ingest | model build and seed CVE dates for issue 9 (vex-ds-old PR 20) | claude
- Added raw/issue9-contamination/ (3 files copied unchanged from PR head 0d8648e9), sources/2026-09-30-contamination-provenance, entities/qwen3.6-35b-a3b.
- Re-verified today: the local tag loads blob f5ee307a, the Ollama registry still serves it (200), the QwenLM README gives release 2026-04-16, and the HF card states no cutoff.

## [2026-10-01] ingest | dates of the 10 paper seed CVEs; draft contamination paragraph (issue 9) | claude
- Added sources/2026-10-01-paper10-cve-dates (NVD, CVE.org, GHSA fetched live; all NVD/GHSA dates equal the 2026-09-20 values) and suggestions/contamination-paragraph.
- Dates stay in the wiki until seed schema v2 (advisory.dates / advisory.disclosed) lands; the count then comes from a vexds command.

## [2026-10-01] decision | seeds carry cve.date; vexds report contamination (issue 9) | claude
- Added decisions/2026-10-01-seed-cve-date. `CveRecord.date` (excluded from dumps; all 20 paper seed dumps byte-identical), dates filled in the 20 paper seeds, `vexds report contamination` with 5 unit tests; offline suite 145 passed.
- paper/tables/contamination_{macros,table}.tex + contamination.json generated: 4 after the 2026-04-16 bound, 6 on or before. ai-prompter moved from "undetermined" to "before" (the bound only rules out later dates); updated the dates source page and the paragraph suggestion, which now uses the macros.
