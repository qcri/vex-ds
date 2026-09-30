---
title: Qwen3.6-35B-A3B, the evaluated (de-confounded) generator model
type: entity
status: stable
sources: [../raw/issue9-contamination/PROVENANCE-model-build-and-cve-dates.md, ../../configs/generators.yml]
updated: 2026-09-30
updated_by: claude
---

The model behind generator `nat-qwen` (`configs/generators.yml`, `generator_model:
qwen3.6-nothink`), which produced the paper's frozen numbers. **Build: Qwen3.6-35B-A3B, Q4_K_M
GGUF, weights blob `sha256:f5ee307a2982106a6eb82b62b2c00b575c9072145a759ae4660378acda8dcf2d`.
Released 2026-04-16. No training cutoff is published, so the release date is the upper bound on
the cutoff.**

## Identity

| | |
|---|---|
| Ollama tag used | `qwen3.6-nothink:latest` (manifest `f480b5351cb8`), created 2026-05-06, local only |
| Parent tag | `qwen3.6:35b-a3b` (manifest `07d35212591f`), pulled 2026-04-22 |
| Weights | blob `sha256:f5ee307a…` (23,938,321,664 B), same for both tags |
| Model | 35B total / 3B active MoE, 35,951,822,704 parameters, context 262,144, Apache-2.0 |
| Quantization | Q4_K_M |
| Vendor card | <https://huggingface.co/Qwen/Qwen3.6-35B-A3B> |

The `-nothink` tag changes only sampling parameters, not the weights or the template. It never
suppressed reasoning, which is why the nothink proxy exists (raw doc §1.1).

**Cite the digest, not the tag.** Ollama re-released `qwen3.6:35b-a3b` on 2026-08-24 with blob
`d372de8e…`, so pulling the tag today gets different weights.

## Cutoff

None is published, per the raw doc's §1.3 table. The release date comes from the QwenLM/Qwen3.6
README news entry "2026-04-16: Qwen3.6-35B-A3B is now available". Training data cannot post-date
the release, so a seed disclosed after 2026-04-16 is after the cutoff. A seed disclosed before it
is only possibly in the corpus.

Do not cite the model's self-report or a third-party cutoff list (see
[[2026-09-30-contamination-provenance]]).

## Re-verified 2026-09-30

- Local Ollama: `qwen3.6-nothink:latest` loads `FROM .../sha256-f5ee307a…` (`ollama show --modelfile`).
- `HEAD registry.ollama.ai/v2/library/qwen3.6/blobs/sha256:f5ee307a…` returns 200: the official
  library still serves our blob.
- QwenLM/Qwen3.6 README line 51: release on 2026-04-16.
- Hugging Face card README: no match for cutoff, "cut-off", "knowledge up to" or "data through".

## See also
- [[2026-09-30-contamination-provenance]] - the ingested provenance doc and seed dates
