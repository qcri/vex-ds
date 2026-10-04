# Wiki index

Catalog of every wiki page. Read this first. Rules: [SCHEMA.md](SCHEMA.md). History: [log.md](log.md).

## In progress
<!-- - <page> - <agent> - <date> -->

## Sources
- [2026-10-01-paper10-cve-dates](sources/2026-10-01-paper10-cve-dates.md) - NVD/CVE.org/GHSA dates of the 10 paper CVEs fetched 2026-10-01: 4 after the 2026-04-16 bound, 6 on or before (issue 9; recorded as `cve.date` in the seeds)
- [2026-09-30-contamination-provenance](sources/2026-09-30-contamination-provenance.md) - vex-ds-old PR 20 ingested for issue 9: model build pinned by digest, no published cutoff (bound 2026-04-16), NVD/GHSA dates of every v3 seed CVE; 4 of the 10 paper CVEs after the bound (now produced by `vexds report contamination`)
- [2026-09-28-real-app-triage](sources/2026-09-28-real-app-triage.md) - which py-reach real apps fit a no-synthesis build: VEX-Bench set aside (no DoS witness), kubectl's two entry points give two labels
- [2026-09-28-paper10-direct-rerun](sources/2026-09-28-paper10-direct-rerun.md) - v4 build of the 10 paper CVEs from their direct seeds: 112 samples, clean; pyjwt alias_imports disagreements
- [2026-09-27-paper10-synth-rerun](sources/2026-09-27-paper10-synth-rerun.md) - first v4 build of the 10 paper seeds with Opus 4.6 synthesis: 84 of 117 samples, causes of the gaps

## Concepts
_none yet_

## Entities
- [qwen3.6-35b-a3b](entities/qwen3.6-35b-a3b.md) - the evaluated `nat-qwen` model: Qwen3.6-35B-A3B Q4_K_M, blob `sha256:f5ee307a…`, released 2026-04-16 (the cutoff bound); cite the digest, not the tag

## Decisions
- [2026-10-01-seed-cve-date](decisions/2026-10-01-seed-cve-date.md) - optional `cve.date` in seeds (excluded from dumps, so seed.json stays byte-identical) and `vexds report contamination` (LaTeX macros for the paper); stopgap until seed schema v2
- [2026-09-27-src-layout](decisions/2026-09-27-src-layout.md) - the `src/vexds` layout and single `vexds` CLI, with the v3-to-v4 path map
- [2026-09-28-dataset-layout](decisions/2026-09-28-dataset-layout.md) - built datasets laid out by program lineage (`synth/`, `mut-<id>/`, `<parent>.obf-<id>/`, `shared/`, `rejected/`); `vexds export`, `vexds migrate-layout`

## Suggestions
- [contamination-paragraph](suggestions/contamination-paragraph.md) - proposed Limitations paragraph for issue 9: model pinned by digest, release date as cutoff bound, counts as macros from `vexds report contamination` (draft, awaiting review)
- [repo-restructure](suggestions/repo-restructure.md) - the target layout proposal (superseded: implemented)
- [dataset-layout](suggestions/dataset-layout.md) - built datasets named by lineage (`synth/`, `mut-<id>/`, `<parent>.obf-<id>/`), code beside its sample.json, no duplicated build files (superseded: decided 2026-09-28)

## Open issues
- **Paper-10 rerun gaps** (see the rerun source page): banks' `litellm==1.51.1` is gone from PyPI; ply rejected 5/5 (role not diagnosed); utcp-cli wrapper shape unmatched by mutators; terminal-controller *transitive* seed lacks `safe_alternatives` for VCNP (the direct seed has it). pyjwt direct: 4 `alias_imports` variants fail V_dyn.
- **v3's Docker verify runs stale code.** In the vex-ds-v3 checkout, the cached `vexds-harness:base-py3.11` image (about two months old) predates the current seed model. Verifying the pyyaml transitive fixture fails in-container with `Seed synth.prompt_template: Input should be a valid string`. Fix in v3: `docker rmi vexds-harness:base-py3.11` and its `vexds-cve:*_py3_11` images, then rebuild. v4 is unaffected because its tags are versioned.
- Not split yet: `build/mutate.py` and `store/db.py`. No dataset `MANIFEST.json` yet. See the src-layout decision.
- `raw/v3-docs/` cites v3 paths; map them with the src-layout decision table.
- **Check v3's RQ2 for exploit leakage.** v0.2 NAT staging copied `poc.body` (the exploit payload) and a fixture's `poc.py` into the generator's workspace (see the dataset-layout decision). Whether the v3 datasets the paper scored had those files in their program dirs has not been checked.
- Ingest backlog: the 31 old docs in `raw/v3-docs/` (PIPELINE, HANDOFF-*, NOTE-*, FINDINGS-*, LIMITATION-*, DECISION-*).
- **Committed `rq1_metrics.json` costs are 3x too high** (priced at the old $15/$75 placeholder). The source pages give the corrected figures; the files themselves are left as built.
- The version is written twice (`pyproject.toml` and `src/vexds/__init__.py`, which sets the image tags). Bump both together.
- Unverified: `docker/relabel.Dockerfile` gets `libcst` only through pyre-check's dependencies; pin it explicitly if a pyre update drops it.
- `vexds report realism` has no real-consumer apps in v4 (v3's `apps/rq4`, `apps/llamaindex`); pass `--real-dir` until a dataset ships them.
