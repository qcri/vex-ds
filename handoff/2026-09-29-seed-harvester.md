---
topic: port the seed harvester (CVE -> seed) into vexds, emitting the legacy format and schema v2
status: in-progress
owner: claude (for CathrineShalby)
created: 2026-09-29
branch: claude/seed-harvester
---

## Goal

Bring Cathrine's harvester from qcri/vex-ds branch `cshalby/seed-schema-v2` (`tools/enrich/`,
`tools/cve2seed/`, `tools/seedschema/v2/`) into this repo as `vexds` subcommands, and make it write
both the current single-file seed format (`vexds.spec.models.Seed`) and seed schema v2 (the five
files posted on issue #12). Add the `advisory.disclosed` date: the earliest publication date across
all advisories for the CVE. Tracks issue #7 (seed harvesting) and #12 (schema).

## Plan

1. `src/vexds/spec/v2.py`: port the v2 models; add `disclosed` / `disclosed_by` / `dates`; read the
   CWE map from `resources/` and the registered mutations from `build.mutate._REGISTRY`.
2. `src/vexds/harvest/`: port sources, fixcommit, the c.api rankers (baseline, v2, re-anchor), CWE
   inference and the eligibility gate, without `sys.path` patching; record every advisory date.
3. Two writers (legacy, v2) from one `Harvest` record; `vexds seed harvest|validate`.
4. Offline unit tests; then a live run on the 10 paper CVEs, compared with their existing seeds.
5. Wiki decision page + log; README command table.

## Out of scope (for now)

`tools/seedmin/` (PoC extraction, recon, verification), the LLM c.api judge (`capi_llm*`, needs
seedmin's resolver), crawl/scale/slurm scripts, `vexds build` reading v2 seeds (#12, task 2).

## Current state (2026-09-29)

- Done and committed: steps 1-5. `vexds seed harvest|validate`, `src/vexds/spec/v2.py`, 12 offline
  tests (full offline suite passes, 152). Wiki: decisions/2026-09-29-seed-harvester,
  sources/2026-09-29-paper10-harvest.
- Paper-10 run: facts mostly right; c.api 3/10 exact (see the source page).
- Not run: `make test-slow`. The new code never runs in the Docker harness, but AGENTS.md asks for it.

## Next steps

1. Port the LLM c.api judge (`tools/enrich/capi_llm2.py`, 52.6% top-1 in #7) and what it needs
   from `tools/seedmin/` (resolver), reusing the repo's LLM backend configuration.
2. Push the branch; PR when Cathrine is happy.

## Gotchas

- Advisory cache: `$VEXDS_HARVEST_CACHE` or `$TMPDIR/vexds-harvest-cache`. It stores the parsed
  record, so use `--no-cache` after changing `sources.py`.
- Stage files by name: `third_party/nat-vuln-analysis` is modified locally and must not be committed.
