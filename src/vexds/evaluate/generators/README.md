# VEX generators — cleanly choosing what to score

One registry, one driver, N generators. `configs/generators.yml` declares which VEX
generators exist and how; `vexds score --generator <key>` scores any of them
through the same cache-first loop; metrics land in a per-generator file so runs
sit **alongside** each other and never overwrite.

```
configs/generators.yml  which generators exist, and how (edit here to add/enable)
src/vexds/evaluate/generators/
  registry.py           loader -> GeneratorSpec
  base.py               GeneratorRunner protocol + make_runner() factory (dispatch by `tool`)
  nat/                  tool: nat          — NVIDIA vulnerability-analysis blueprint (agentic, Docker)
  llm_oneshot/          tool: llm_oneshot  — single-shot LLM baseline (one prompt, no tools)
  osv_scanner/          tool: osv_scanner  — OSV-Scanner package-presence baseline
```

## The generators today

| registry key | tool | what it is | needs | ~cost/sample |
|---|---|---|---|---|
| `nat-glm` | nat | NVIDIA NAT blueprint, agentic (RAG + CVE intel), LLM=GLM | Docker + GLM/NVIDIA/NVD keys | ~16 min |
| `nat-qwen` | nat | the paper's frozen run (Qwen); metrics are a pure DB read | — (already scored) | — |
| `llm-oneshot` | llm_oneshot | single-shot LLM: one prompt with the same code+CVE context, no agent/RAG/tools | GLM key | ~3 s |
| `osv-scanner` | osv_scanner | OSV database lookup on `requirements.txt`; blind to code | Docker (or `VEXDS_OSV_BIN`) | ~2 s |

These span the axis the benchmark exposes: **package-presence** (OSV) →
**code-aware single-shot** (LLM) → **agentic** (NAT). That three-way spread is
what turns the eval from a one-generator case study into a utility comparison.

## Run any of them

```bash
make score DATASET=datasets/<name> GEN=llm-oneshot   # canonical sweep + metrics for the one-shot LLM
make score DATASET=datasets/<name> GEN=osv-scanner   # OSV-Scanner
make score DATASET=datasets/<name> GEN=nat-glm       # NAT (needs `make nat-up` first)
make rq3 DATASET=datasets/<name> GEN=<key>           # + held-out obfuscation partition

# compare (each writes its own metrics file):
jq .scopes.canonical.status_accuracy datasets/<name>/rq2_metrics.oneshot-glm45air.json
jq .scopes.canonical.status_accuracy datasets/<name>/rq2_metrics.osv.json
```

Verdicts are keyed in the DB on `(generator, generator_model, generator_version)`,
so every generator's rows coexist; metrics filter to one generator and write to
`rq2_metrics[.<suffix>].json` (suffix from the registry `metrics_suffix`).

## Add a new generator

1. Add an entry to `configs/generators.yml` with a `tool:` and the cache-key fields.
2. If it's a new tool kind, write a runner implementing the four-method
   `GeneratorRunner` protocol (`preflight`, `setup`, `score`, `teardown`) in
   `src/vexds/evaluate/generators/<tool>/runner.py`, and register it in `base.make_runner`.
3. `score(sample, prepared) -> ScoreResult` turns one staged sample into a
   verdict already mapped to the scored vocab (affected/not_affected + the CISA
   five or 'Off'). The driver handles cache, staging, and recording.

The shared **staging** (`vexds.evaluate.inputs.prepare_sample`) gives every
generator the same clean code surface — `app.py` + the wrapper package +
`requirements.txt`, with the benchmark scaffolding stripped — so comparisons are
apples-to-apples.

## Baselines vs the paper's "utility" claim

With `llm-oneshot` and `osv-scanner` in place, the eval scores **three** generator
classes on the same labeled benchmark, so the section can stay a genuine *utility*
comparison rather than a single-generator case study. Early signal (n=1 on the
Snorkel `cannot_be_controlled_by_adversary` sample): OSV says *affected* (package
present, blind to the `load_model(b"")` taint-severing); the single-shot LLM also
says *affected* (it asserts the POST body reaches the sink); NAT says *affected*
too (sink-presence reasoning). All three miss the same construction from different
angles — the systematic version of that is what a full sweep quantifies.
