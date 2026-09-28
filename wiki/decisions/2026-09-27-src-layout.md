---
title: Adopt the src/vexds layout with a single vexds CLI
type: decision
status: stable
sources: [../suggestions/repo-restructure.md, ../../README.md, ../../src/vexds/cli/commands.py]
updated: 2026-09-28
updated_by: claude
---

**Decision.** VEX-DS is organised as one installable package, `src/vexds/`, with one
command, `vexds`. The repo ships no dataset and no seeds. Implemented on branch
`refactor/target-layout` in vex-ds-v4, following [[repo-restructure]].

**Why.** The v3 tree mixed the framework with one dataset's inputs and outputs, spread
entry points over 17 scripts that patched `sys.path`, and located files by counting
parent directories. See [[repo-restructure]] for the full problem list.

## Old path to new path

| v3 path | v4 path |
|---|---|
| `pipeline/vexds/cli.py` | `src/vexds/cli/__init__.py` (+ `cli/commands.py`) |
| `pipeline/vexds/models.py` | `src/vexds/spec/models.py` |
| `pipeline/vexds/{synth,synth_transitive,mutate,obfuscate,writer}.py` | `src/vexds/build/` |
| `pipeline/vexds/verify.py` | `src/vexds/verify/{spec,stat,dyn,gate}.py` |
| `pipeline/vexds/vstat_boundary.py` | `src/vexds/verify/boundary.py` |
| `pipeline/vexds/sandbox.py`, `dockersandbox.py` | `src/vexds/sandbox/__init__.py`, `sandbox/docker.py` |
| `pipeline/vexds/{db,progstore,replay}.py` | `src/vexds/store/` |
| `experiments/run_rq1.py`, `reaggregate_rq1.py` | `src/vexds/build/run.py`, `build/reaggregate.py` (`vexds build`, `vexds reaggregate`) |
| `experiments/run_relabel.py`, `pysa_relabel.py`, `pysa_relabel_report.py` | `src/vexds/relabel/direct.py`, `pysa.py`, `pysa_report.py` (`vexds relabel ...`) |
| `experiments/relabel_independence.py`, `structural_scan.py`, `label_validity_table.py` | `src/vexds/relabel/independence.py`, `structural_scan.py`, `validity_table.py` |
| `experiments/run_rq2.py`, `build_inputs_vexds.py` | `src/vexds/evaluate/score.py` (`vexds score`), `evaluate/inputs.py` (`vexds nat inputs`) |
| `experiments/rq1_table.py`, `rq2_metrics.py`, `rq3_metrics.py`, `rq3_flips.py`, `realism_analysis.py` | `src/vexds/evaluate/metrics/{rq1,rq2,rq3,rq3_flips,realism}.py` (`vexds report ...`) |
| `experiments/stats.py` | `src/vexds/evaluate/stats.py` |
| `experiments/cisa_mapping.json`, `seeds/xi_cwe.yaml`, `seeds/cwe_categories.yaml` | `src/vexds/resources/` |
| `tools/vstat-rules/codeql`, `tools/relabel-rules/semgrep` | `src/vexds/resources/rules/codeql`, `rules/semgrep` (byte-identical, same ruleset hash) |
| `generators/` | `src/vexds/evaluate/generators/` |
| `generators/registry.yml` | `configs/generators.yml` |
| `generators/nat/docker-compose.vexds.yml`, `.env` | `configs/nat/` |
| `generators/nat/vuln-analysis` (submodule) | `third_party/nat-vuln-analysis` |
| `seeds/`, `apps/`, `examples/` | removed; tests keep five seeds, two apps and one program in `tests/fixtures/` |
| `docs/` | `wiki/raw/v3-docs/` |
| `docker/Dockerfile` (Jupyter), `experiments/_retired/` | removed (unused) |

## Behaviour changes (intentional)

- `vexds build` takes `--seeds-dir` (or `VEXDS_SEEDS_DIR`) and builds every seed in it
  by default. The hard-coded v3 seed lists are gone. `--seeds` accepts ids or paths.
- `--dataset` is required wherever it used to default to a v3 dataset.
- Docker image tags carry the framework version (`vexds-harness:base-py3.11-v0-2-0`,
  `vexds-cve:..._v0-2-0`), so v3 and v4 never reuse each other's images.
- With `--synthesize`/`--reuse-app`, `--out` may now lie outside the checkout.

## Verification

- All 142 tests pass, the Docker ones on freshly built v0.2.0 images.
- `vexds build` on the pyyaml transitive fixture seed admits 8 of 8 samples
  (1 affected, 3 not_affected, 4 held-out) and `vexds replay` reproduces a mutant's verdict.
- **Baseline comparison.** The pre-refactor code (commit ff7bdb1, fresh images) and the
  refactored code were each run on the pyyaml transitive fixture seed. Both give the same
  8 samples (status, justification, held-out), the same 8 verdict tuples, and byte-identical
  source for the synthesized program and all 3 mutants. Obfuscated programs differ only in
  the rename suffix, which is salted with the random sample id in both versions. Harness
  files differ only in import paths and the versioned image tag.

## Follow-up fixes (2026-09-28)

Found by a consistency lint (see `log.md`), on branch `claude/consistency-fixes`:

- **Replay base image = sandbox base image.** Stored programs now build `FROM
  vexds-harness:base-py<ver>-v<version>` (the tag the construction sandbox verified them
  in; `harness.json` records it as `runtime` plus `python_version`). Before, replay used
  `vexds-harness:base-v0-2-0`, always on Python 3.11, so a seed verified under another
  interpreter replayed under 3.11, and a version bump would have broken replay of every
  stored program. `vexds replay` now builds whatever base the program's Dockerfile names,
  so the 196 committed paper10 programs (`FROM vexds-harness:base-v0-2-0`) still replay:
  that legacy name is rebuilt from the current checkout on Python 3.11.
- `--dataset` is now actually required in `vexds score` and `vexds relabel direct` (both
  still defaulted to v3 `datasets/rq1_run2`). `vexds build` and `make build` need a seeds
  directory (the `./seeds` fallback is gone). `vexds report realism` gained `--seeds-dir`
  and reports the v3 `apps/llamaindex` app as missing instead of silently dropping it.
- Synth cost default is now the Opus 4.6 list price, $5/$25 per million tokens (was a
  $15/$75 placeholder, which tripled every recorded `$` figure).
- Image cleanup: CVE and app images use `_v0-2-0`, harness bases `-v0-2-0`; the docs now
  give one command that removes both.

## Not done (still open)

- `mutate.py` (1172 lines) and `db.py` (863) are moved but not split.
- No `dataset.yaml` / `MANIFEST.json` for dataset specs yet; the recommended layout is
  documented in the README.
- No `vexds demo`: the hand-crafted examples were removed on request.
- The v3 docs in `raw/v3-docs/` still cite old paths; use the table above.

## See also
- [[repo-restructure]]
- [[split-seed-configs]] - the per-stage seed config design (GH #12), not started
