---
topic: port the seed harvester (CVE -> seed) into vexds, emitting the legacy format and schema v2
status: done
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

## Update, 2026-10-01

- **Credentials work.** The same 84-character key on `.env` line 44 now authenticates (the 2026-09-29
  failures were on Azure's side). The judge first tried the 540-character value on line 52
  (`ANTHROPIC_FOUNDRY_AD_TOKEN`, not a valid credential); it now prefers the API key (e69e126).
  Line 52 can be cleared.
- **`--judge` ran** on the 10 paper CVEs: exact c.api top-1 2/10, but most picks are the right
  function or class in another form (`full_load` vs `yaml.load`, `yacc` vs `yacc.yacc`); real misses
  monai and utcp-cli. About 7k tokens. Recorded in wiki/sources/2026-09-29-paper10-harvest.md.
- **PR #27** (into main) is open, reviewer Jawed. Copilot's 14 findings: 13 fixed (d41858b: token
  host check, exit codes through the CLI, exact-name grounding, ambiguous classes, judge-applied flag,
  OSV package filter, v2 transport and justification rules, docs), 1 deferred to **#28** (run
  `--resolve` inside the Docker sandbox). All 14 answered on the PR.
- **`make test-slow` passed** (175, fresh images, run on claude/cwe-labels which contains this branch).
  Cathrine is in the `docker` group on crimv3srv024 since 2026-10-01; panther-login has no Docker.
- Branches built on this one: claude/cwe-labels (#19, PR #26) and claude/safe-alternatives (#18,
  PR #29). Both have merged this branch's latest commits; merge order: #27, then #26 and #29.

## Next steps

1. Wait for Jawed's review of #27; answer it, then merge #27 before #26 and #29.
2. After the merge: #28 (sandbox `--resolve`), and a rule for what counts as the same c.api
   (class vs method, alias vs full path) to re-measure the judge fairly.
3. When this is merged and nothing is left: set `status: done` and move this file to handoff/archive/.

## Gotchas

- Advisory cache: `$VEXDS_HARVEST_CACHE` or `$TMPDIR/vexds-harvest-cache`. It stores the parsed
  record, so use `--no-cache` after changing `sources.py`.
- Stage files by name: `third_party/nat-vuln-analysis` is modified locally and must not be committed.
- `make test` / `make test-slow` with `.env` present: three `test_synth_backend` tests fail, because
  `build/synth.py` loads `.env` at import. Move `.env` aside for the run (pre-existing, not from here).
- `--resolve` installs and imports known-vulnerable packages on the host (see #28).
- This server's git is 2.25: `git merge-tree --write-tree` does not exist; it reports false conflicts.

## Update, 2026-10-05

- Jawed reviewed PR #27 on 2026-10-04 (10 points). Fixed and pushed (b666093, 9056707): only OSV
  `aliases` are followed; versions come from PyPI entries, a package-less GIT range counts only
  when it is a PyPI release, and a pin at or above the fix is dropped; a raw sink is never a
  confident pick; a `--resolve` result outside the package does not set the import name;
  `vexds seed validate` fails on a missing path; `GITHUB_TOKEN` is not re-sent on a redirect; the
  advisory cache is `~/.cache/vexds-harvest`. `make test-slow` on fresh images: 178 passed.
- His points 5, 6 and 7 (cached failures, GHSA dates, the CPE fallback) are issue #30.
- On the 10 paper CVEs the fixes change only this: ply (`pickle.loads`) and utcp-cli
  (`match.group`) go from eligible to rejected_buildable. `--judge` has not been re-run on them.
- CVE-2026-10478 (ai-prompter) returns nothing from any source, before and after the fixes.
- Waiting on Jawed to merge. Built on this branch: `claude/resolve-sandbox` (PR #32, #28) and
  `claude/v2-align` (schema v2 alignment, PR held; see `handoff/2026-10-05-v2-align.md` there
  for where the whole alignment with Jawed stands).

## Closed (2026-10-14)
PR #27 merged. What was still open moved to `handoff/2026-10-14-cathrine-open-work.md`.
