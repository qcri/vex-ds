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

## Update, end of 2026-09-29

- Added and committed (0097de5, 69ffcab): `harvest/resolve.py` (installs the pinned library in a
  cached venv, reusing ~/.cache/vexds-seedmin, 149 GB; public API, resolution, signatures),
  `capi.ground`, and `harvest/judge.py` (LLM re-rank of a fixed candidate set). New flags:
  `vexds seed harvest --resolve`, `--judge`. The offline tests still pass. `--resolve` and `--judge`
  have no offline tests yet.
- **The judge has not run: there is no working credential.** `.env` has
  `ANTHROPIC_FOUNDRY_RESOURCE=proj-ai-cyberxpert-resource` and `VEXDS_RECON_MODEL=claude-opus-4-6`
  (the only deployment; it equals SYNTH's model, which provenance records). The key on line 44
  (84 chars) gets 401 "invalid subscription key or wrong API endpoint". The 540-char base64 value
  from Jawed (line 52, `ANTHROPIC_FOUNDRY_AD_TOKEN`) is rejected as x-api-key, api-key and Bearer.
  Asked Jawed for Key 1 from Keys and Endpoint, and to confirm the deployment name.
- A `--resolve` run of the 10 paper CVEs was started into `results/harvest-paper10-resolve/`
  (not committed). **Finished:** exact c.api top-1 still 3/10, but the junk picks became real
  public APIs of each package: banks Environment -> Prompt (seed: Prompt.text), PyJWT CMHT.tech ->
  PyJWS.decode (seed: PyJWKClient), utcp-cli match.group -> CliCallTemplate.json. Grounding cleans
  the candidate set; picking the entry point needs the judge.

## Next steps

1. Get a working Foundry key; test with a one-line call; run `--judge` on the 10 paper CVEs and
   compare with the 3/10 baseline.
2. Offline tests for `ground` and the judge (mock the client).
3. Update the wiki source page with the resolve and judge numbers; open a PR when Cathrine is happy.

## Gotchas

- Advisory cache: `$VEXDS_HARVEST_CACHE` or `$TMPDIR/vexds-harvest-cache`. It stores the parsed
  record, so use `--no-cache` after changing `sources.py`.
- Stage files by name: `third_party/nat-vuln-analysis` is modified locally and must not be committed.
