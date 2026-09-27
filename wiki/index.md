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
- [2026-09-27-src-layout](decisions/2026-09-27-src-layout.md) - the `src/vexds` layout and single `vexds` CLI, with the v3-to-v4 path map

## Suggestions
- [repo-restructure](suggestions/repo-restructure.md) - the target layout proposal (superseded: implemented)

## Open issues
- **v3's Docker verify runs stale code.** In the vex-ds-v3 checkout, the cached `vexds-harness:base-py3.11` image (about two months old) predates the current seed model. Verifying the pyyaml transitive fixture fails in-container with `Seed synth.prompt_template: Input should be a valid string`. Fix in v3: `docker rmi vexds-harness:base-py3.11` and its `vexds-cve:*_py3_11` images, then rebuild. v4 is unaffected because its tags are versioned.
- Not split yet: `build/mutate.py` and `store/db.py`. No dataset `MANIFEST.json` yet. See the src-layout decision.
- `raw/v3-docs/` cites v3 paths; map them with the src-layout decision table.
- Ingest backlog: the 31 old docs in `raw/v3-docs/` (PIPELINE, HANDOFF-*, NOTE-*, FINDINGS-*, LIMITATION-*, DECISION-*).
