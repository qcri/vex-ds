---
title: NAT 3.0.0 with Gemma 4 26B-A4B on a local vLLM (run gemma1, 117 samples)
type: source
status: draft
sources: [../../configs/generators.yml, ../../src/vexds/evaluate/generators/nat3/runner.py, ../../handoff/archive/2026-11-16-nat3-gemma.md]
updated: 2026-11-26
updated_by: claude (vex-ds-v4, #153 review)
---

NVIDIA vulnerability-analysis 3.0.0 (`nat3`) was run on the same 117 samples as the Claude test
runs, with every NAT role on **Gemma 4 26B-A4B-it (FP8)** served by a local vLLM. All 117 runs
finished, with 0 run failures, in a median 70 s per sample (Claude: 474 s). On the 114 samples with a
known truth, the status is right 73 times (Claude 106) and the label 48 times (Claude 80).
Gemma is not the synth model, so this run is not confounded; the Claude rows are.
These are test rows on dataset copies, not RQ2 numbers.

## Setup
- **Registry entry** `nat3-gemma4-26b-a4b` (`configs/generators.yml`), generator_version
  `vuln-analysis 3.0.0 / nvidia-nat 1.8.0 / no web search / gemma-4-26b-a4b-it-fp8`.
- **Model:** `RedHatAI/gemma-4-26B-A4B-it-FP8-dynamic` at revision `ed35d7ab`, Google's
  `gemma-4-26B-A4B-it` quantized to FP8 by Red Hat (Apache 2.0). Thinking mode off (Gemma's default).
- **Server:** `vllm/vllm-openai:v0.33.0`, container `vexds-vllm` on Docker network `vexds-llm`.
  TP=2 over two RTX 4500 Ada (24 GB each), `--max-model-len 131072`, `--kv-cache-dtype fp8`,
  `--gpu-memory-utilization 0.80`, `--max-num-seqs 8`, `--tool-call-parser gemma4`,
  `--reasoning-parser gemma4`, chat template `examples/tool_chat_template_gemma4.jinja`.
- **Runner changes** (branch `claude/nat3-gemma`, 074e0847): `docker_network:` puts the NAT container
  on the server's network; an `llm:` block without `api_key_env` gets the key `EMPTY`.
- **Sampling:** NAT's own per-role temperatures (0.0-0.7), `drop_sampling: false`.
  The Claude runs dropped them (Claude rejects temperature with top_p), so the two models
  do not run at the same settings.
- **No web search** (no Tavily key), like `nat3-claude-opus-4-6-noweb`.
- **Data:** private copies of the four nat-smoke datasets (`~/Documents/Vex-DS/nat-gemma/<dataset>/`),
  run ids `gemma1-<dataset>`, script `run-gemma.sh`, log `gemma1.log`.

## Why 26B-A4B and not 31B
Gemma 4 31B FP8 was tried first. It does not leave enough GPU memory for NAT's contexts on
2 x 24 GB:
- the weights take 15.6 GiB per GPU, and GPU 0 also holds the desktop and VS Code (3-4 GiB, varies);
- with an fp8 KV cache the longest context was ~56-60k tokens;
- NAT's calls in the 117 Claude runs (6,153 calls): median 20k, p99 62k, max 135k tokens, and vLLM
  needs prompt + max_tokens to fit.

26B-A4B (MoE, 4B active) takes 12.7 GiB per GPU and fits 128k (KV room for 439k tokens).
Jawed chose it on 2026-11-16.

## The repetition loop (smoke test) and the temperature rule
- **What happened.** In the smoke test, on dulwich VCNP (`vexds-20261110-083c08`), the
  exploitability analyzer grepped the dummied `merge_drivers.py` for `subprocess|os|shell|...`.
  It found nothing, and Gemma lengthened the pattern on each try. Twice it hit the 16,384-token
  output cap (~2.5 min per call). NAT then stopped on its own context budget
  (`ContextBudgetExceededError`: 138k estimated tokens over a 110k hard limit).
- **The rule.** NAT's role temperature there is 0.1, near-greedy, which is when small models loop.
  Jawed's rule: keep NAT's temperatures, and switch to Gemma's own defaults (temperature 1.0,
  top_p 0.95, top_k 64) only if more than 50% of samples fail within 30-60 minutes.
- **Outcome.** At 30 min, 23 done and 0 failed; at 60 min, 46 done and 0 failed. No switch was
  made. The same sample completed in the batch (as affected, a wrong status).

## Results (114 samples with a known truth)
Rows are the truth; columns are NAT's answer after `nat3_cisa_mapping.json`. "n_a/no label"
means not_affected with a label that maps to no CISA justification (`requires_*`,
`false_positive`, `uncertain`): the status counts as right, the label as wrong. No sample
ended without a verdict for either model.

**Gemma 4 26B-A4B**

| truth | n | affected | CNP | VCNP | VCNIEP | VCCA | IMAE | n_a/no label |
|---|---|---|---|---|---|---|---|---|
| affected | 28 | **19** | 4 | 0 | 3 | 0 | 0 | 2 |
| CNP | 21 | 3 | **13** | 5 | 0 | 0 | 0 | 0 |
| VCNP | 23 | 16 | 5 | **0** | 2 | 0 | 0 | 0 |
| VCNIEP | 25 | 7 | 1 | 0 | **16** | 0 | 0 | 1 |
| VCCA | 17 | 6 | 2 | 0 | 3 | **0** | 1 | 5 |
| all | 114 | 51 | 25 | 5 | 24 | 0 | 1 | 8 |

**Claude Opus 4.6** (same samples, the rows on [[2026-11-11-nat-redesign]] after the remap)

| truth | n | affected | CNP | VCNP | VCNIEP | VCCA | IMAE | n_a/no label |
|---|---|---|---|---|---|---|---|---|
| affected | 28 | **28** | 0 | 0 | 0 | 0 | 0 | 0 |
| CNP | 21 | 0 | **21** | 0 | 0 | 0 | 0 | 0 |
| VCNP | 23 | 7 | 0 | **7** | 3 | 0 | 4 | 2 |
| VCNIEP | 25 | 1 | 0 | 0 | **24** | 0 | 0 | 0 |
| VCCA | 17 | 0 | 0 | 0 | 15 | **0** | 2 | 0 |
| all | 114 | 36 | 21 | 7 | 42 | 0 | 6 | 2 |

| | status right | label right |
|---|---|---|
| Gemma 4 26B-A4B | 73/114 (64%) | 48/114 (42%) |
| Claude Opus 4.6 | 106/114 (93%) | 80/114 (70%) |

`vexds report rq2 --generator nat3-gemma4-26b-a4b`, per dataset (status accuracy):
synthetic-direct 46/68, synthetic-transitive 21/34, realworld-direct 3/9,
realworld-transitive 3/6 (denominators include the `under_investigation` samples).

**What it shows:**
- **Gemma calls not_affected samples affected:** 32 times (VCNP 16, VCNIEP 7, VCCA 6, CNP 3),
  and all 7 not_affected real-world samples.
- **Gemma misses affected samples:** 9 of 28 (Claude: 0).
- **VCNP is never labelled right** (0/23). Like Claude, Gemma does not see that the function body
  was replaced by a dummy.
- **VCCA is 0 for both.** 3.0.0 has no label for it (see [[2026-11-11-nat-redesign]], Mapping).
- **Effort (medians over 117 runs):** Gemma makes far fewer tool calls in the container analyzer
  (5 vs 38), reads fewer input tokens (0.38M vs 1.12M) and takes 70 s vs 474 s per sample.

**Outside the 114:** 3 samples whose truth is `under_investigation`: synthetic-transitive
`vexds-20261110-5c5bfc` (Gemma affected, Claude VCNIEP), realworld-direct `vexds-20261111-33fe6a`
and realworld-transitive `vexds-20261111-233430` (both models affected). Why the synthetic one
has that truth is not checked here.

## See also
- [[2026-11-11-nat-redesign]] - the nat3 tool, the Claude runs and the CycloneDX -> CISA mapping
