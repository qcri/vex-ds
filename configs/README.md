# configs/

Run settings for the framework. Nothing here describes a particular CVE or seed;
per-seed configuration belongs to a dataset spec.

| File | Read by | Purpose |
|---|---|---|
| `generators.yml` | `vexds score`, `vexds nat ...`, `vexds report rq2/rq3` | Which VEX generators exist and how they are wired (model, endpoint, cache keys). |
| `nat/docker-compose.vexds.yml` | `vexds nat up` | Compose override layered on the NAT blueprint in `third_party/nat-vuln-analysis`. |
| `nat/.env.example` | copy to `nat/.env` (git-ignored) | NAT secrets: API keys for the model, NVD, SerpAPI. |
| `paper-figures/inputs-<date>.json` | `vexds report figure --inputs` | The report JSON each paper figure reads (data of record; local absolute paths). |

The LLM backend for dataset synthesis is configured in the repo-root `.env`
(template: `../.env.example`), because the synthesis code loads it from there.
