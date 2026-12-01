# VEX-DS

A framework that **generates vulnerability datasets labelled by VEX
specification**: each sample carries an OpenVEX-conformant *status* and
*justification* rather than a binary vulnerable/patched label. It also
**evaluates VEX tools** (for example NVIDIA's NAT) against the datasets it builds.

Samples are built from **transitive** fixtures `P → M → L`: a consumer app `P`
imports only a first-party wrapper `M`; `M` is the sole importer of the real,
pinned, CVE-affected library `L`. Every admitted sample passes a three-role gate
`V = V_spec ∧ V_stat ∧ V_dyn` and can be re-checked by a construction-disjoint
re-labeler.

This repository ships **no dataset and no seeds**. A dataset is built from a seed
set you provide. Agents: read [`AGENTS.md`](AGENTS.md) and the shared wiki at
[`wiki/index.md`](wiki/index.md). The paper lives in [`paper/`](paper/).

**Team pages** (visual, kept in step with the wiki):
- [How VEX-DS works](https://claude.ai/artifact/9wdqJaN6PU9KMjqYf1vjfW): the goal, the pipeline from a CVE to
  a scored dataset, and the five ways a program is not_affected.
- [How each mutation is applied](https://claude.ai/artifact/1Po7HbPaNKyq5XJKNDh3qt) (draft, to agree): per
  justification what we change, what must hold after, how it is verified, and its edge cases. Editable in place
  (Edit, then Save) and open to comments; text of record:
  [`wiki/suggestions/mutation-rules.md`](wiki/suggestions/mutation-rules.md).

## Why

The CISA VEX Working Group defined a five-element justification vocabulary
(`component_not_present`, `vulnerable_code_not_present`,
`vulnerable_code_not_in_execute_path`,
`vulnerable_code_cannot_be_controlled_by_adversary`,
`inline_mitigations_already_exist`) that OpenVEX and CSAF VEX serialize. A new
class of agentic LLM tools (NVIDIA's vulnerability-analysis blueprint, ZeMicheal
et al. CAMLIS 2024) produces VEX statements at scale, but existing public
vulnerability datasets are binary and cannot serve as ground truth at
VEX-justification granularity. VEX-DS targets that gap.

## Quick start

```bash
make venv          # .venv-host with an editable install of vexds
make test          # offline tests (seconds)
make test-slow     # all tests, including Docker sandbox builds
.venv-host/bin/vexds --help
```

The LLM-driven synthesis needs a `.env` at the repo root (template:
`.env.example`; Claude through Microsoft Foundry, Azure OpenAI, or any
OpenAI-compatible endpoint; the Foundry backend needs `pip install -e '.[foundry]'`). Verification
runs in Docker; the harness image carries the CodeQL CLI and is built on first use.

## Build a dataset from your own seeds

Put the dataset's inputs together, for example:

```
datasets/<name>/spec/seeds/<seed>.yaml      # one file per CVE seed
datasets/<name>/spec/apps/<app>/            # a transitive seed's committed app, if any
```

A seed's `app.source` and `app.lockfile` resolve against the repo root (for
example `datasets/<name>/spec/apps/<app>/`), or may be absolute.
`tests/fixtures/seeds/` has working examples of both a direct and a transitive seed.

```bash
vexds build --seeds-dir datasets/<name>/spec/seeds --out datasets/<name>               # stage committed apps
vexds build --seeds-dir datasets/<name>/spec/seeds --out datasets/<name> --synthesize  # LLM writes P->M->L
vexds report rq1 --dataset datasets/<name>        # table + FROZEN.json
vexds relabel pysa --dataset datasets/<name>      # independent re-labeler + kappa
vexds score --dataset datasets/<name> --generator nat-glm   # score a VEX tool (configs/generators.yml)
```

`--seeds a,b` picks seeds by id or by path; without it every seed in `--seeds-dir`
is built. `make build SEEDS_DIR=... DATASET=...` does the same through the Makefile.

## What a built dataset looks like

Every program is one folder named by how it was made, with its code beside its
dataset record (`sample.json`: the OpenVEX label, the V_spec/V_stat/V_dyn evidence
and the provenance, including `origin`: `llm`, `fixture`, `mutation` or `obfuscation`):

```
datasets/<name>/
  vexds.db                          index of seeds, runs, programs, verdicts, samples
  rq1_metrics.json, build.log
  <seed_id>/
    seed.json                       the seed the build used
    metrics.json                    synth attempts, mutants applied/skipped, timings
    shared/                         poc.txt, requirements.lock (transitive), poc.py
    D/                              the benchmark: admitted parent and mutants
      synth/                        code/  sample.json
      mut-<mutation id>/            code/  sample.json
    D_obf/                          admitted obfuscated variants
      synth.obf-rename_locals/      code/  sample.json
      mut-<mutation id>.obf-<obf id>/
    D_rej/                          every rejected candidate that made a program, each with
                                    rejection.json (kind, cause, blamed, reused)
      synth.attempt-<n>/            code/  poc.py  verdict.json
      mut-<mutation id>/            code/  sample.json (under_investigation)
      <parent>.obf-<obf id>/        code/  sample.json, or no sample.json for a rewrite
                                    refused as faulty
```

`vexds.db` says the same: `programs.store` is `D`, `D_obf` or `D_rej`, and a D_rej row's
`rej_kind` (`synth_rejected`, `mut_rejected`, `obf_rejected`, `obf_refused`), `rej_cause`,
`rej_blamed` and `rej_reused` (taken from an earlier build with `--reuse-app`) say why. `vexds report rq1` prints |D|, |D_OBF|, |D_rej| per kind, each stage's
rejection rate and the pooled r_rej from it. A dataset built before
the stores (program folders directly under the seed, `rejected/attempt-<n>/`) is copied
into this layout with `vexds migrate-stores --dataset OLD --out NEW`; `--attempts-from`
takes the rejected SYNTH attempts from the build a `--reuse-app` rebuild reused.

`code/` holds only the program (app.py, wrapper packages), never the PoC or
harness files. `vexds replay` and `vexds export` assemble a program's full Docker
build context from these folders when it is needed. A dataset built by vexds 0.2
(`programs/<run>/<prog>/`, `<seed>/vexds-*.json`) converts in place with
`vexds migrate-layout --dataset datasets/<name>`.

## Commands

| Command | What it does |
|---|---|
| `vexds build`, `vexds reaggregate` | Build a dataset; recompute its build metrics |
| `vexds seed harvest\|validate\|import-cwe` | Draft seeds from CVE ids (current format and schema v2); validate seeds; rebuild the MITRE CWE/CAPEC catalogue |
| `vexds run` | One pass over one seed (direct-import path) |
| `vexds relabel direct\|pysa\|pysa-report\|validity-table` | Independent re-labelers and label validity |
| `vexds score` | Score a VEX generator over a dataset |
| `vexds report rq1\|rq2\|rq3\|rq3-flips\|realism\|paper\|rejections` | Metrics and tables from a dataset |
| `vexds nat plan\|preflight\|up\|down\|run\|inputs` | The NAT generator's Docker stack |
| `vexds db stats\|programs\|show`, `vexds replay`, `vexds export` | Inspect the store; re-run a stored program in Docker; write its build context |
| `vexds migrate-layout` | Convert a dataset built by vexds 0.2 to the layout above |
| `vexds dataset merge` | Copy several built datasets into one folder (ids kept, collisions refused, `--skip-seed DATASET:GLOB`) |

Each command forwards its options to the module that implements it, so
`vexds <command> --help` lists them.

## Repository layout

```
src/vexds/
  cli/         the `vexds` command
  spec/        seed schema and loader
  build/       prompt (the one prompt builder), synth, synth_cmd (`vexds synth`),
               mutate, obfuscate, writer, build driver
  verify/      the gate: spec.py (V_spec), stat.py (V_stat), dyn.py (V_dyn), gate.py
  sandbox/     venv and Docker sandboxes
  store/       SQLite index, program store, Docker replay
  relabel/     tool-disjoint re-labelers (Semgrep/OpenGrep, Pysa)
  evaluate/    generators/ (NAT, one-shot LLM, OSV-Scanner), score, metrics/, stats
  resources/   CWE tables, CISA mapping, CodeQL and Semgrep rules (packaged data)
  paths.py     repo-root and resources anchors
configs/       generators.yml (which VEX tools to score), nat/ (compose + env)
docker/        harness image (V_dyn/V_stat sandbox), re-labeler image
third_party/   NVIDIA vulnerability-analysis blueprint (git submodule)
tests/         unit/, integration/, fixtures/
datasets/      built datasets (git-ignored; paper10 and paper10-direct committed)
results/       curated results (git-ignored)
wiki/          shared LLM-maintained knowledge base; raw/v3-docs holds the old docs
handoff/       open handoffs between agents and sessions
paper/         the methodology paper
```

The flow of record from v3 is `wiki/raw/v3-docs/PIPELINE.md`. Its paths predate
this layout; the wiki page `decisions/2026-09-27-src-layout` maps old paths to new.

## Transformations implemented

**Status-changing ($T_\Delta$)** — one mutation per CISA justification, applied to
the app's call so the PoC no longer triggers:

| Category | Justifications |
|---|---|
| `deserialization` / `taint_style` | `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary` |

**Status-preserving ($T_\equiv$, obfuscators)** — label-preserving by construction
(the ground-truth VEX label is inherited from the parent):

| Obfuscator | What it does |
|---|---|
| `rename_locals` | rename params / local assigns to deterministic aliases (module names + attribute heads untouched) |
| `alias_imports` | rewrite `import X` → `import X as <alias>` and `X.foo()` → `<alias>.foo()` |

## Known limitations

- **`sink_recipe` is human-authored**: the one fact CVE metadata cannot convey (the
  exact real-library call form) is supplied per seed; the rest of the closure is
  LLM-generated. See `wiki/raw/v3-docs/LIMITATION-transitive-synth-recipe.md`.
- **File-mediated sinks are V_stat-advisory**: no in-process static taint (CodeQL
  or Pysa) follows an exploit through a file, so such seeds declare
  `v_stat.mode: advisory` and admission is `V_spec ∧ V_dyn`.
- **Synth (LLM) and generator scoring (NAT) are stochastic**: a from-scratch build
  yields *a* valid dataset, not a byte-identical one. A dataset's `vexds.db` is the
  frozen artifact, and every table and kappa replays from it deterministically.
- **Docker images are cached by tag**: tags carry the framework version, so after
  changing framework code remove the images whose tag ends in `-v0-2-0` or `_v0-2-0`
  to rebuild the in-container code:
  `docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '[-_]v0-2-0$' | xargs -r docker rmi`.

## License

MIT. See `LICENSE`.
