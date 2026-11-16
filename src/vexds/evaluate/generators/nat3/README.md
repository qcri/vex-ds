# nat3: NVIDIA vulnerability-analysis 3.0.0

Scores VEX-DS samples with NVIDIA's vulnerability-analysis blueprint, tag 3.0.0 (NeMo
Agent Toolkit 1.8.0). Why 3.0.0, and the design: `wiki/decisions/2026-11-11-nat-redesign.md`.

## How a sample is scored

1. `nat3.images` builds the sample's own image, `vexds-target/app:<opaque>`.
   - The environment is the one V_dyn verified the sample in: the frozen lock, M for a
     transitive sample, L removed for CNP, the dummied library for VCNP.
   - The app goes to `/srv/app`.
   - There is no benchmark file in it, and the name says nothing about the sample.
2. The image is flattened to a rootfs and scanned for leaks (`scan_rootfs`). A leak stops the
   run.
3. A fresh `vuln-analysis:3.0.0` container analyses that rootfs. Each container has its own work
   dir and no shared cache, so nothing carries over between samples.
4. The VEX result is mapped through `resources/cisa_mapping.json` (plus the 3.0.0 label
   aliases). It is stored in `generator_verdicts` under the generator's own
   `generator_version`. The raw outputs go to `<dataset>/nat3_runs/<run_id>/<opaque>/`.

## Setup (once per machine)

```bash
git clone --branch 3.0.0 --depth 1 --recurse-submodules --shallow-submodules \
    https://github.com/NVIDIA-AI-Blueprints/vulnerability-analysis.git nat3-src-3.0.0
cd nat3-src-3.0.0 && docker build -f deploy/Dockerfile --target runtime -t vuln-analysis:3.0.0 .
```

Secrets go in `configs/nat/.env` (git-ignored), and the registry entry's `secrets:` names the
ones it needs:

| Backend (registry entry) | Variables |
|---|---|
| `nat3-nemotron`: NVIDIA-hosted, the blueprint's own models | `NVIDIA_API_KEY`, `TAVILY_API_KEY` |
| `nat3-claude-opus-4-6`: Claude via Azure Foundry (tests only: same model as SYNTH) | `ANTHROPIC_FOUNDRY_API_KEY`, `ANTHROPIC_FOUNDRY_RESOURCE`, `TAVILY_API_KEY` |

For another backend (a local vLLM or Ollama, another hosted API), add an entry with an
`llm:` block (`provider`, `model`, `base_url`, `api_key_env`). It replaces the model of every
NAT role.

A local model server (`nat3-gemma4-26b-a4b`): `api_key_env` is left out (the key is then
`EMPTY`), and `docker_network:` names the Docker network the NAT container joins, so
`base_url` reaches the server by its container name (`http://vexds-vllm:8000/v1`).

## Run

```bash
vexds nat3 images --dataset datasets/<name> --seed <seed_id> --export /tmp/scan   # build + leak scan only
vexds score  --dataset datasets/<name> --generator nat3-nemotron --sample-id <id>  # one sample
vexds score  --dataset datasets/<name> --generator nat3-nemotron                   # canonical sweep
vexds report rq2 --dataset datasets/<name> --generator nat3-nemotron
```

Costs:
- about 7–10 min per sample, with Claude on Foundry at its default rate limit;
- the CVE research repeats for every sample (no cache is shared);
- each rootfs is about 150 MB while it runs, and is deleted afterwards.
