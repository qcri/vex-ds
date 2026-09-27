---
title: Target layout - VEX-DS as a dataset-generation framework
type: suggestion
status: superseded
sources: [../raw/v3-docs/PIPELINE.md, ../raw/v3-docs/HANDOFF-split-config-pipeline.md, ../../Makefile, ../../pyproject.toml]
updated: 2026-09-27
updated_by: claude
---

> **Implemented** on 2026-09-27 (branch `refactor/target-layout`): see
> [[2026-09-27-src-layout]] for what was done, the path map, and what is still open.

**Idea.** The repo is a *framework that generates VEX-labelled datasets*. Everything that
describes one particular dataset (seeds, fixture apps, hand-crafted programs, outputs) is
**input or output**, not framework, and moves out. The framework is one Python package with
**one CLI**. No code has been moved yet; this page is the plan.

## Problems in the current layout

| Folder | Problem |
|---|---|
| `pipeline/` | Vague name. It is the whole framework, not a pipeline stage. |
| `generators/` | Top-level loose package beside the real one. It is the "VEX tools under test" part of evaluation. |
| `experiments/` | 17 scripts (about 4 700 lines) that duplicate what a CLI should do. `stats.py` is a library hidden among scripts. |
| `examples/` | Mixes two things: `handcrafted/` (a demo + test fixture) and `handcrafted_*` (hand-written programs for direct seeds, i.e. dataset input). |
| `seeds/`, `apps/` | Describe one dataset (29 seed-to-app links). Tests also read four seeds and one app, which is why they cannot simply be deleted yet. |
| `tools/` | Holds CodeQL and Pysa rule files, which are package resources. |
| `docs/` | Superseded by the wiki. **Done:** moved to `wiki/raw/v3-docs/` as immutable sources. |

## Target tree

```
vex-ds/
├── src/vexds/                  # the framework (was pipeline/vexds)
│   ├── cli/                    # the ONE entry point: `vexds ...`
│   ├── spec/                   # seed schema, loading, validation (from models.py)
│   ├── build/                  # construction: synth, synth_transitive, mutate/, obfuscate, writer
│   ├── verify/                 # the gate V: spec.py, stat.py (+ codeql boundary), dyn.py, gate.py
│   ├── sandbox/                # local.py, docker.py
│   ├── store/                  # db, progstore, replay
│   ├── relabel/                # tool-disjoint re-labelers: pysa, codeql, structural scan
│   ├── evaluate/               # scoring + metrics
│   │   ├── generators/         # VEX tools under test: base, registry, nat/, llm_oneshot/, osv_scanner/
│   │   ├── metrics.py          # rq1/rq2/rq3 tables, flips, kappa, label validity, realism
│   │   └── stats.py            # Wilson CI, Cohen kappa, McNemar
│   └── resources/              # packaged data: cwe_categories.yaml, xi_cwe.yaml,
│                               #   cisa_mapping.json, rules/codeql, rules/pysa
├── configs/                    # run configs: LLM backend, generators.yml, per-stage configs (GH #12)
├── docker/                     # sandbox, harness, relabel images
├── third_party/nat-vuln-analysis/   # git submodule (was generators/nat/vuln-analysis)
├── tests/
│   ├── unit/                   # per package: build/, verify/, store/ ...
│   ├── integration/            # Docker, CodeQL, network (the `slow` marker)
│   └── fixtures/               # the few seeds + apps + handcrafted program tests need
├── datasets/                   # git-ignored; one folder per dataset (see below)
├── wiki/   handoff/   paper/
├── AGENTS.md  README.md  pyproject.toml  Makefile (thin wrappers only)
```

## A dataset is a folder with a spec and outputs

```
datasets/<name>/
├── spec/
│   ├── dataset.yaml            # name, version, which seeds, which stages, model/backends
│   ├── seeds/                  # was seeds/
│   └── apps/                   # was apps/ + examples/handcrafted_*
├── samples/                    # generated programs + VEX labels
├── vexds.db                    # frozen store
├── reports/                    # metrics JSON, tables (was results/)
└── MANIFEST.json               # hashes, framework version, run ids
```

The current seed set becomes one dataset spec, for example `vexds-transitive-v1`, kept in its
own repository or released archive. The framework repo only ships `tests/fixtures/`.

## One CLI replaces `experiments/` and `examples/`

| Command | Replaces |
|---|---|
| `vexds build <spec>` | `run_rq1.py --synthesize`, `reaggregate_rq1.py`, current `vexds run` |
| `vexds verify <seed>` | seed/app verification (retired `verify_seeds.py`) |
| `vexds relabel --tool pysa\|codeql` | `run_relabel.py`, `pysa_relabel.py`, `relabel_independence.py`, `structural_scan.py` |
| `vexds score --generator nat` | `run_rq2.py`, `build_inputs_vexds.py` |
| `vexds report rq1\|rq2\|rq3\|kappa\|validity\|realism` | `rq1_table.py`, `rq2_metrics.py`, `rq3_metrics.py`, `rq3_flips.py`, `pysa_relabel_report.py`, `label_validity_table.py`, `realism_analysis.py` |
| `vexds db stats\|show`, `vexds replay` | already exist in `cli.py` |
| `vexds demo` | `examples/run_end_to_end.py`, `examples/run_seed.py`, `make example` |

The Makefile keeps only `venv`, `test` and a few aliases that call the CLI.

## Three kinds of "tools" (do not mix them)

| Kind | Role | Examples | Target home |
|---|---|---|---|
| Analyzers | Instruments the framework uses to **label and verify** samples. Not being measured. | CodeQL (V_stat), libcst (V_spec), Bandit, Pysa and Semgrep (re-labelers) | Binaries installed by Docker images. Our rule files go to `src/vexds/resources/rules/`. |
| Generators | VEX tools **being measured** against the dataset. We write a thin adapter per tool. | NAT, one-shot LLM, OSV-Scanner | Adapters in `src/vexds/evaluate/generators/`. |
| Third-party code | Source we did not write, pinned as a submodule. | NVIDIA vulnerability-analysis blueprint (the real NAT) | `third_party/`. Its adapter stays in `evaluate/generators/nat/`. |

## Docker images and who uses them

| File | Image | Used by |
|---|---|---|
| `docker/harness.Dockerfile` | `vexds-harness:base` | Built automatically by `dockersandbox.py` (V_dyn during a build) and `replay.py` (`vexds replay`). Every per-program image starts `FROM` it. Core, keep. |
| `docker/relabel.Dockerfile` | re-labeler image (Pyre/Pysa + Semgrep) | Built by hand, then the re-labeler scripts run inside it. No code builds it. Keep, and wire it to `vexds relabel`. |
| `docker/Dockerfile` | `vexds-lab` (Jupyter) | Runs `notebooks/`, which were never committed. Nothing uses it. Delete. |
| `generators/nat/docker-compose.vexds.yml` | NAT stack | `make nat-up` and the NAT runner. Move to `configs/generators/nat/`. |

## What goes in `configs/`

Framework run settings only, nothing about a specific CVE:

```
configs/
├── env.example              # LLM backend (Azure or OpenAI-compatible); was .env.example
├── generators.yml           # which VEX generators to score; was generators/registry.yml
└── generators/nat/          # NAT docker-compose + its env.example
```

The per-stage seed files from the config-split design (`cve.yaml`, `subject.yaml`,
`synth.yaml`, `poc.yaml`, `verify.yaml`, `mutate.yaml`) describe **one seed**, so they go in
the dataset spec at `datasets/<name>/spec/seeds/<seed>/`, not in `configs/`.
Note: that design also says `cwe_categories.yaml` is loaded by no code, so it can be dropped.

## Migration order (each step keeps tests green)

1. **Fixtures first.** Copy the seeds, apps and handcrafted program that tests read into
   `tests/fixtures/`. Point tests there. Then `seeds/`, `apps/`, `examples/` can leave the repo.
2. **Rename** `pipeline/vexds` to `src/vexds`; move `generators/` under `vexds/evaluate/`,
   `tools/` under `vexds/resources/`, the submodule to `third_party/`.
3. **CLI.** Turn each experiment script into a `vexds` subcommand, one group per commit.
   Delete `experiments/` when empty.
4. **Split big modules** (`verify.py` 2076 lines, `mutate.py` 1172, `db.py` 863) into the
   packages above.
5. **Dataset spec.** Add `dataset.yaml` and move the seed set into its own dataset repo.
   Do this together with the per-stage config split (GH #12).

## Open questions
- Name of the first dataset spec, and where it is published (separate git repo, Zenodo, Hugging Face).
- Whether `vexds demo` keeps a handcrafted program or reuses a test fixture.
- Check the two kubectl seeds that cover the same CVE before moving seeds.

## See also
- [[split-seed-configs]]
- [[verifier-gate]]
