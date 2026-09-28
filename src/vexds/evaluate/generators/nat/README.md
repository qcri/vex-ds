# NAT generator (Dockerized) — scoring VEX-DS with the NVIDIA vulnerability-analysis blueprint

This directory runs NVIDIA's **vulnerability-analysis** AI Blueprint (the "NAT"
generator) against VEX-DS samples, entirely in Docker, driven by whatever LLM the
registry points it at (currently **GLM**). It replaces the old dependency on the
author's external `Benchmark-POC` checkout.

```
configs/
  generators.yml             which generators we score, and how (the "clean choosing")
  nat/
    docker-compose.vexds.yml override: mounts <dataset>/nat_workspace into the container
    .env.example             secrets template (copy to .env)
third_party/
  nat-vuln-analysis/         the NVIDIA blueprint (git submodule, pinned)
src/vexds/evaluate/generators/
  registry.py                loader -> GeneratorSpec
  nat/
    runner.py                NatDockerRunner: compose up + `nat run` per sample
    layout.py                shared host/container path contract + scaffolding denylist
```

## One-time setup

1. **Get the blueprint** (pinned submodule):
   ```bash
   git submodule update --init third_party/nat-vuln-analysis
   ```
2. **Secrets** — copy the template and fill in keys:
   ```bash
   cp configs/nat/.env.example configs/nat/.env
   ```
   nat-glm uses **two separate LLM/embedder keys** (different endpoints):
   - `OPENAI_API_KEY` = your **GLM / Z.ai** key (`{API Key ID}.{secret}`, whole string) — the LLM.
   - `NVIDIA_API_KEY` = your **NVIDIA (nvapi-…)** key — the cloud embedder *and* the NGC image pull.
   - `NVD_API_KEY` — CVE enrichment (NVD/GHSA).
   - `SERPAPI_API_KEY` — **not needed by default** (nat-glm disables the Internet Search
     tool; see `disable_tools` below). Only required if you re-enable that tool.

   The registry supplies the *wiring* (base URLs, model names); `.env` supplies
   only the *keys*. The runner loads `.env` then applies the registry `env` on top.
3. **Authenticate Docker with NGC** (the base image lives on nvcr.io):
   ```bash
   echo "$NVIDIA_API_KEY" | docker login nvcr.io -u '$oauthtoken' --password-stdin
   ```

## Run

```bash
make nat-up DATASET=datasets/<name>              # docker compose up -d --build (the GLM generator)
vexds score --dataset datasets/<name> --generator nat-glm --limit 1   # ONE canonical sample end-to-end
make score DATASET=datasets/<name> GEN=nat-glm   # full canonical sweep + metrics
make rq3 DATASET=datasets/<name> GEN=nat-glm     # held-out sweep
```

Under the hood each sample is:
`src/vexds/evaluate/inputs.py` stages a clean copy of the program →
`NatDockerRunner` runs `docker compose exec vuln-analysis nat run
--config_file=configs/config.yml --input_file=data/vexds/_inputs/<sid>.json` →
parses `.tmp/output.json` → applies the frozen CISA mapping → records the verdict.

To see the exact commands without running anything:
```bash
vexds nat plan --generator nat-glm --dataset datasets/<name>
```

## What the generator sees (and does not)

For every sample the staged workspace (`<dataset>/nat_workspace/<sid>/`) contains
**only the reasoning surface**: `app.py`, the whole wrapper package (the
intermediary that reaches the vulnerable library — the transitive hop), and
`requirements.txt`. The five benchmark scaffolding files
(`run_harness.py`, `seed.json`, `harness.json`, `poc.txt`, `Dockerfile`) are
**excluded** by `layout.SCAFFOLDING_DENYLIST` — `run_harness.py` prints the
ground-truth label and `seed.json`/`poc.txt` carry the exploit payload, so they
must never reach the generator. The truth label lives in a host-only sidecar
(`<dataset>/nat_inputs_meta/<sid>.json`) that is never mounted into the container.

## Choosing the model (registry)

`configs/generators.yml` is the single place model choice lives. The GLM entry:

```yaml
nat-glm:
  generator_model: glm-4.6
  llm_provider: openai          # LLM uses OPENAI_API_KEY, separate from the embedder key
  env:
    OPENAI_BASE_URL: https://api.z.ai/api/paas/v4   # Z.ai international
    OPENAI_API_BASE: https://api.z.ai/api/paas/v4
    DEFAULT_MODEL_NAME: glm-4.6
    NIM_EMBED_BASE_URL: https://integrate.api.nvidia.com/v1
    EMBEDDER_MODEL_NAME: nvidia/nv-embedqa-e5-v5
```

**Why two providers.** api.z.ai has **no embeddings model** (verified 2026-07-19:
`embedding-2/-3/-4` all HTTP 400 "Unknown Model"). NAT builds a per-sample vector
DB, so it needs a real embedder. We keep the LLM on GLM (the generator we score)
and the embedder on **NVIDIA cloud** `nv-embedqa-e5-v5` (verified HTTP 200 with an
nvapi key) — **no local GPU/Ollama needed**. Since the blueprint reads one
`NVIDIA_API_KEY` for both, the runner patches `default_llm` to the **openai
provider** (auth via `OPENAI_API_KEY` = GLM) at run time, leaving the embedder on
nim (auth via `NVIDIA_API_KEY` = nvapi). The patched config is generated from the
pinned blueprint config into `<dataset>/nat_workspace/_config.vexds.yml`.

- **Endpoint**: swap `OPENAI_BASE_URL`/`OPENAI_API_BASE` to
  `https://open.bigmodel.cn/api/paas/v4` if your GLM key is a BigModel (mainland)
  key. (BigModel *does* have `embedding-3` — then you could point the embedder
  back at GLM and use one key.)
- **Embedder alternatives**: local Ollama (`NIM_EMBED_BASE_URL:
  http://host.docker.internal:11434/v1`, `EMBEDDER_MODEL_NAME: nomic-embed-text`,
  `ollama pull nomic-embed-text` — CPU-only, ~274 MB, no GPU) is the offline
  fallback; the compose override already adds `host.docker.internal`.
- **Reasoning tokens**: `nothink_proxy: false` for GLM. If GLM leaks `<think>`
  content into the answer and confuses the parser, set it true and wire a proxy
  (the qwen entry shows the pattern).

### Dropping SerpAPI (Internet Search)

`disable_tools: ["Internet Search"]` in the nat-glm entry removes NAT's SerpAPI
search tool, so **no SerpAPI key is needed**. The runner's config patcher strips
it from the agent's `tool_names` (clean because `prompt_examples: false` — the
tool isn't in the prompt) and injects a placeholder `SERPAPI_API_KEY` so the
blueprint compose still starts. The agent keeps **Code QA** (RAG over the staged
consumer app — the primary VEX-DS signal), **Developer Guide QA**, and the
NVD/GHSA CVE intel; it loses only live web research (the GLM model has no built-in
web access via the API, so nothing else changes). This is a deliberate
generator-config choice — **document it in the paper** as a deviation from stock
NAT. To restore web search: drop the `disable_tools` line and set a valid
`SERPAPI_API_KEY`.

## Alongside the frozen qwen numbers

The DB keys verdicts on `(generator, generator_model, generator_version)`, so GLM
verdicts are stored **alongside** the frozen qwen run — they never overwrite it.
Metrics land in per-generator files (`spec.metrics_path`):

| generator | rq2 output | rq3 output |
|---|---|---|
| `nat-qwen` (frozen, the paper's numbers) | `rq2_metrics.json` | `rq3_metrics.json` |
| `nat-glm` | `rq2_metrics.glm-4.6.json` | `rq3_metrics.glm-4.6.json` |

Re-deriving the qwen metrics (`--generator nat-qwen`) reproduces the paper's
`18/39` status accuracy and `20/78` flip rate exactly — GLM scoring changes
nothing about them.
