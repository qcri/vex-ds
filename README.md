# VEX-DS

A methodology and reference implementation for constructing vulnerability
benchmarks labeled by **VEX specification** — each sample carries an
OpenVEX-conformant *status* and *justification* rather than a binary
vulnerable/patched label.

The current benchmark is built from **transitive** fixtures `P → M → L`: a
consumer app `P` imports only a first-party wrapper `M`; `M` is the sole importer
of the real, pinned, CVE-affected library `L`; `P` never imports `L` directly.
Each admitted sample is verified by a three-role gate `V = V_spec ∧ V_stat ∧ V_dyn`
and re-checked by a construction-disjoint re-labeler.

> ### → The flow-of-record is [`wiki/raw/v3-docs/PIPELINE.md`](wiki/raw/v3-docs/PIPELINE.md)
> Read it for the full picture: the `P→M→L` fixture, the LLM-synth construction
> flow, the verifier (libcst V_spec / **CodeQL** V_stat / Docker V_dyn), the RQ
> flows (RQ1–RQ4), the **Pysa** tool-disjoint re-labeler, the code map, and the
> run cheat-sheet. *This README is a short intro; `PIPELINE.md` is authoritative.*

> **Clean repository.** No dataset, seeds, fixture apps or hand-crafted examples are
> committed here, so part of the test suite and `make example` fail until test fixtures
> are added (see `wiki/index.md`, Open issues). Likewise, `datasets/` and
> `results/` start empty and are filled by the pipeline. Agents: read [`AGENTS.md`](AGENTS.md)
> and the shared wiki at [`wiki/index.md`](wiki/index.md). The paper lives in [`paper/`](paper/).

> **Status:** alpha, methodology paper in preparation. Canonical dataset:
> `datasets/rq1_llm_synth_final/` (10 transitive seeds, N=117). V_dyn/V_stat/V_spec
> are technique-neutral evidential roles; this repo provides one instantiation
> (PoC execution, CodeQL boundary query, libcst) plus a Pysa re-labeler for κ.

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
make venv          # create .venv-host and install pipeline + pytest
make test          # offline tests (no API key, ~seconds)
make example       # BROKEN in this clean repo: its hand-crafted program was removed
                   # (skips Synth, NO API key required)
```

The LLM-driven Synth stage needs an LLM backend configured in a `.env` at the
repo root (template: `.env.example`; Azure OpenAI or any OpenAI-compatible
endpoint via `OPENAI_BASE_URL`). Then, for the full transitive build + evaluation:

```bash
make rq1-transitive RQ1_OUT=datasets/rq1_llm_synth_final   # construct D (LLM synth + gate)
make pysa-relabel   PYSA_DATASET=datasets/rq1_llm_synth_final   # tool-disjoint re-labeler -> κ
make rq2            RQ2_DATASET=datasets/rq1_llm_synth_final   # score a VEX generator (NAT)
make rq3            RQ3_DATASET=datasets/rq1_llm_synth_final   # obfuscation robustness
```

External services per stage and replay-only (from the shipped DB) commands are in
[`wiki/raw/v3-docs/PIPELINE.md` §5](wiki/raw/v3-docs/PIPELINE.md). `make rq1` (no `-transitive`) rebuilds
the legacy **direct-import** cohort.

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

## Repository layout (short)

```
pipeline/vexds/   # the pipeline: synth_transitive, verify (V), mutate, obfuscate, writer, db, sandbox
experiments/      # RQ harness: run_rq1 (--synthesize), run_rq2, rq1_table, rq2/rq3_metrics, rq3_flips, pysa_relabel, stats
seeds/            # no seeds shipped; only the CWE taxonomy files the verifier reads
datasets/         # constructed benchmarks (empty here, git-ignored)
results/          # per-RQ results (empty here, git-ignored)
wiki/             # shared LLM-maintained knowledge base (start at wiki/index.md)
handoff/          # open handoffs between agents / sessions
paper/            # the methodology paper
wiki/raw/v3-docs/  # old docs, kept as wiki sources
docker/           # sandbox image for V_dyn
```

Full code map (module-by-module, new/changed flags): [`wiki/raw/v3-docs/PIPELINE.md` §6](wiki/raw/v3-docs/PIPELINE.md).

## Known limitations

- **`sink_recipe` is human-authored** — the one fact CVE metadata can't convey (the
  exact real-library call form) is supplied per seed; the rest of the closure is
  LLM-generated. See `wiki/raw/v3-docs/LIMITATION-transitive-synth-recipe.md`.
- **2 of 10 seeds are V_stat-advisory** (monai, snorkel): their exploit is
  file-mediated deserialization, which no in-process static taint (CodeQL *or*
  Pysa) can follow — admission = `V_spec ∧ V_dyn`, V_stat recorded but non-gating.
- **Synth (LLM) and generator scoring (NAT) are stochastic** — from-scratch runs
  yield *a* valid dataset, not a byte-identical one; the shipped `vexds.db` is the
  frozen artifact and all tables/κ replay from it deterministically.

## License

MIT. See `LICENSE`.
