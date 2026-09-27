# VEX-DS experiments — one entry point per RQ

Scripts that turn the pipeline into the paper's results. Every script takes
`--dataset` and writes its outputs **into that dataset directory**, so every
paper number is regenerable from `datasets/rq1_llm_synth_final/` (the cohort of
record) alone. Shared statistics — Wilson CI, Cohen's κ (+ bootstrap CI),
McNemar — live in `stats.py`: one implementation, stdlib-only.

| RQ | build / score (LLM or analyzer) | metrics (pure DB/JSON read) | output in `<dataset>/` |
|---|---|---|---|
| **RQ1** build | `run_rq1.py --synthesize` (Synth→Mut→Obf, V-gated) | `reaggregate_rq1.py`, `rq1_table.py` | `rq1_metrics.json`, `FROZEN.json`, per-seed `metrics.json` |
| **RQ1** label validity (κ) | `pysa_relabel.py` (Pysa, engine-disjoint) | `pysa_relabel.py --report-only`, `pysa_relabel_report.py` | `pysa_relabel_metrics.json` |
| **RQ2** generator scoring | `run_rq2.py` (NVIDIA NAT, cache-first) | `rq2_metrics.py` | `rq2_metrics.json` |
| **RQ3** obfuscation robustness | `run_rq2.py --include-held-out` | `rq3_metrics.py` (= marginal scopes via `rq2_metrics.py --both` **+ paired flips/McNemar via `rq3_flips.py`**) | `rq3_metrics.json` |
| **RQ4** real-world consumers | manual case studies (`results/rq4_*`) — no script by design | — | — |

Renamed 2026-07: `table5.py` → `rq1_table.py`, `table6.py` → `rq2_metrics.py`
(they were named after draft table numbers that no longer match the paper).
The JSON key `"table6"` inside the metrics files is kept for artifact
compatibility.

## Re-run

```bash
make venv                    # once: build .venv-host + editable install
make rq1-transitive          # RQ1 build: LLM-synth the 10 P->M->L closures (needs
                             # .env LLM backend, Docker, CodeQL CLI; ~2h)
make pysa-relabel            # RQ1 kappa: engine-disjoint re-label (needs Pyre/Pysa)
make pysa-relabel-report     # recompute kappa from cached relabels (no pyre)
make rq2                     # RQ2: score NAT over canonical D (needs Ollama :11434)
make rq3                     # RQ3: held-out scoring + rates + paired flips + McNemar
make rq1-table rq2-table rq3-table   # metrics-only re-derivations (no LLM/analyzer)
```

Defaults point at `datasets/rq1_llm_synth_final`; override with
`RQ1_OUT=... RQ2_DATASET=... RQ3_DATASET=... PYSA_DATASET=...`.

Read the headline numbers straight from JSON:

```bash
jq '{N:.N_total_samples, d:.disagreement_rate_d, yields:.yields}' \
   datasets/rq1_llm_synth_final/rq1_metrics.json
jq '.canonical.kappa_binary_status' \
   datasets/rq1_llm_synth_final/pysa_relabel_metrics.json
jq '.paired_flips | {rate:.flip_rate, mcnemar:.mcnemar_masking_vs_false_alarm}' \
   datasets/rq1_llm_synth_final/rq3_metrics.json
```

## Reproducibility & caveats

- **Synth is stochastic** (temperature 0.2), so a fresh build is *not*
  bit-identical to the committed run. The committed dataset **is the frozen D**
  (`FROZEN.json`, `frozen: true`); RQ2/RQ3 score *that* snapshot, not a re-run.
  Each sample records `provenance.synth_model` + `synth_prompt_id` (paper §3
  "Replayability").
- **Cost rate is a placeholder** ($15/$75 per Mtok, recorded in `cost_rate`).
  Token counts are exact; recompute $ with `--cost-in/--cost-out`.
- **κ scope.** The transitive cohort's re-labeler of record is **Pysa**
  (`pysa_relabel.py`); the construction V_stat is CodeQL, which is why CodeQL
  is refused as a rater (an engine must never rate its own labels — run_tool's
  A4 guard). `run_relabel.py --tool semgrep` remains for the legacy
  direct-import cohort only, and doubles as the shared relabel/DB plumbing.
- **unresolved** re-labels are logged, counted, and EXCLUDED from κ — never
  silently scored as agreement. κ is over the resolvable subset (8/10 seeds);
  see the paper's scope points.
- **RQ3's number of record is the paired flip rate** (with McNemar over the
  discordant pairs), not the marginal Δacc, which cancels opposite-direction
  flips. `rq3_metrics.py` writes both into one artifact.

## Support files

| file | role |
|---|---|
| `stats.py` | shared Wilson / Cohen's κ / Landis-Koch / McNemar |
| `cisa_mapping.json` | pre-registered NAT→CISA label mapping (frozen before scoring) |
| `run_relabel.py` | relabel plumbing (frozen_samples / run_tool / compute_metrics) + legacy Semgrep rater + `--check-disjoint` CI gate |
| `build_inputs_vexds.py` | builds the NAT input JSON per sample (imported by `run_rq2.py`) |
| `_retired/` | scripts outside the live flow (one-shot seed prep, single-seed tester, vstat shadow metric, seed-fidelity gate) — see `_retired/README.md` |
