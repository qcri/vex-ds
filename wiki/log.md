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


## [2026-09-29] decision | seed harvester ported into vexds.harvest | claude
- Added decisions/2026-09-29-seed-harvester (old->new map, behaviour, fixes) and sources/2026-09-29-paper10-harvest (field-by-field comparison with the hand-written seeds); updated index.

## [2026-10-05] decision | harvester fixes from the PR #27 review | claude
- Updated decisions/2026-09-29-seed-harvester ("Fixed after review"): aliases only, PyPI-first versions, raw sinks not eligible, resolved module must belong to the package, validate on a missing path, token on redirects, cache out of /tmp. Paper-10 rerun: ply and utcp-cli drop from eligible to rejected_buildable (raw-sink picks); nothing else changes.
## [2026-10-01] lint | vexds report rq1 found no samples in lineage-layout datasets | claude
- `load_samples` globbed `<seed>/*.json`; since the dataset-layout change samples are at `<seed>/<lineage>/sample.json`, so the report counted 0 and crashed (ZeroDivisionError). It now reads both layouts. On copies of the committed datasets: paper10 N=84 d=0%, paper10-direct N=112 d=3.57%, matching the rerun source pages. Regression test: tests/unit/test_rq1_report.py.
