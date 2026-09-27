# Wiki index

Catalog of every wiki page. Read this first. Rules: [SCHEMA.md](SCHEMA.md). History: [log.md](log.md).

## In progress
<!-- - <page> - <agent> - <date> -->

## Sources
_none yet: `raw/v3-docs/` is the first ingest backlog._

## Concepts
_none yet_

## Entities
_none yet_

## Decisions
_none yet_

## Suggestions
- [repo-restructure](suggestions/repo-restructure.md) - target layout: one package, one CLI, datasets as specs (no code moved yet)

## Open issues
- **Tests need fixtures.** Removing seeds/, apps/ and examples/ broke 22 tests and 3 more error out (commit after 8ae4188). Files affected: test_cli_transport, test_offline_slice, test_open_review_fixes, test_program_db, test_relabel_justification, test_reuse_app, test_synth_backend, test_transitive. Fix is step 1 of [repo-restructure](suggestions/repo-restructure.md): add a minimal `tests/fixtures/` (one direct pyyaml seed, the pyyaml CLI seeds, one transitive seed + its app, one handcrafted program). The removed files can be recovered from vex-ds-v3.
- `make example`, `make smoke` and the Makefile's default `SEED` point at removed files.
- Ingest backlog: the 31 old docs in `raw/v3-docs/` (PIPELINE, HANDOFF-*, NOTE-*, FINDINGS-*, LIMITATION-*, DECISION-*).
