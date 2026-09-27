# VEX-DS pipeline driver.
#
# Usage:
#   make venv            # create .venv-host and install in editable mode
#   make install         # editable install into the active venv
#   make example         # end-to-end run on a hand-crafted reference program
#                        # (skips Synth -> no API key required); writes labeled
#                        # JSON samples to examples/output/
#   make synth-one       # produce one affected sample + one not_affected mutant
#   make smoke           # alias for synth-one with verbose logging
#   make test            # run the offline (fast) test slice
#   make test-slow       # run the slow tests (creates per-CVE venv on first run)
#   make rq1             # RQ1: real-LLM Synth over all 10 seeds -> dataset D +
#                        # Table 5 + abstract N/j/d + yields/cost (needs .env +
#                        # the Claude proxy live; ~24 min, ~$0.5)
#   make rq1-smoke       # RQ1 on the first seed only (quick end-to-end check)
#   make rq1-table       # re-aggregate an existing D (Table 5 + freeze; no LLM)
#   make rq2             # RQ2: score the NVIDIA NAT generator (Qwen, de-confounded)
#                        # over the 40 canonical samples -> Table 6 + FNR/FPR/RAWR
#                        # (needs Ollama :11434 w/ qwen3.6-nothink + nomic-embed-text;
#                        # cache-first, ~1h on first run, instant if already scored)
#   make rq2-smoke       # RQ2 on one sample only (quick end-to-end check)
#   make rq2-table       # recompute Table 6 + rq2_metrics.json from stored
#                        # generator_verdicts (no LLM calls)
#   make rq3             # RQ3: score the held-out (Obf) partition -> Table 7
#                        # (Delta-acc); reuses RQ2 cache, writes rq3_metrics.json
#   make rq3-table       # recompute rq3_metrics.json incl. paired flips (no LLM)
#   make clean           # remove generated samples and sandbox venvs
#   make distclean       # clean + drop the host venv

VENV    := .venv-host
PY      := $(VENV)/bin/python
PIP     := $(VENV)/bin/pip
PYTHON  ?= python3.11
SEED    := seeds/pyyaml_cve_2020_14343.yaml
OUT     := samples
RQ1_OUT ?= datasets/rq1_llm_synth_final

SEMGREP_VER ?= 1.161.0

# run_rq1.py's default seed set is now the 10 transitive seeds, so rq1-transitive
# needs no explicit --seeds. The legacy direct-import cohort is pinned here.
DIRECT_SEEDS ?= smolagents-cve-2025-14931,mlflow-cve-2025-15379,kubectl-mcp-tool-cve-2025-65719,docling-core-cve-2026-24009,redshift-connector-cve-2026-8838,llm-cve-2026-31236,python-statemachine-cve-2026-47103
PYSA_DATASET ?= datasets/rq1_llm_synth_final

.PHONY: venv install example synth-one smoke test test-slow rq1 rq1-smoke rq1-docker rq1-table rq1-transitive rq1-reuse nat-up nat-down nat-plan nat-smoke rq2 rq2-smoke rq2-table rq3 rq3-table relabel relabel-check pysa-relabel pysa-relabel-report label-validity-table realism clean distclean

venv: $(VENV)/.ready

$(VENV)/.ready: pyproject.toml
	$(PYTHON) -m venv $(VENV)
	$(PIP) install --quiet --disable-pip-version-check -e . pytest
	touch $@

install: venv

example: venv
	$(PY) examples/run_end_to_end.py

synth-one: venv
	$(PY) -m vexds run --seed $(SEED) --out $(OUT)

smoke: venv
	$(PY) -m vexds run --seed $(SEED) --out $(OUT) --verbose

test: venv
	$(PY) -m pytest -q -m "not slow"

test-slow: venv
	$(PY) -m pytest -q

# --- RQ1: dataset D + Table 5 + yields/cost ---------------------------------
# Needs .env (Synth -> Claude proxy) and the proxy live on :8201. Every
# candidate's V = V_spec /\ V_stat /\ V_dyn runs inside a throwaway per-CVE
# Docker container (isolated canary + netns; no host-side port/canary races),
# so the docker daemon is REQUIRED -- Docker is the only backend.
# Legacy direct-import cohort (7 seeds, sink called directly in app.py).
rq1: venv
	$(PY) experiments/run_rq1.py --seeds $(DIRECT_SEEDS) --out $(RQ1_OUT)
	$(PY) experiments/rq1_table.py --dataset $(RQ1_OUT)

rq1-smoke: venv
	$(PY) experiments/run_rq1.py --seeds $(DIRECT_SEEDS) --out $(RQ1_OUT)_smoke --limit 1
	$(PY) experiments/rq1_table.py --dataset $(RQ1_OUT)_smoke

# Alias for `rq1`, retained for muscle memory: Docker is now the only backend so
# `rq1` already runs every candidate inside a per-CVE container.
rq1-docker: rq1

# Re-derive Table 5 + FROZEN.json from an already-generated D (no LLM calls).
rq1-table: venv
	$(PY) experiments/rq1_table.py --dataset $(RQ1_OUT)

# Transitive RQ1: LLM-synthesize the 10 P->M->L closures + full-gate verify (Docker sandbox).
# The 10 transitive seeds are run_rq1.py's default set, so no --seeds needed.
# Needs an LLM backend (.env), Docker, and the CodeQL CLI on PATH.
rq1-transitive: venv
	$(PY) experiments/run_rq1.py --synthesize --out $(RQ1_OUT)
	$(PY) experiments/rq1_table.py --dataset $(RQ1_OUT)

# Transitive RQ1 rerun that RE-STAGES the frozen LLM closures from an existing
# dataset (<REUSE_FROM>/<seed>/_app/) instead of calling the model -- no LLM key
# needed. Mutation, obfuscation, verification and archiving all run fresh under
# the current gate, so this is the post-fix regen path that keeps the affected
# cohort byte-identical to the frozen run. Writes to a NEW dataset dir.
REUSE_FROM    ?= datasets/rq1_llm_synth_final
RQ1_REUSE_OUT ?= datasets/rq1_llm_synth_v3
rq1-reuse: venv
	$(PY) experiments/run_rq1.py --reuse-app $(REUSE_FROM) --out $(RQ1_REUSE_OUT)
	$(PY) experiments/rq1_table.py --dataset $(RQ1_REUSE_OUT)

# Tool-disjoint re-labeler (Sec 6.2 check 1) for the TRANSITIVE cohort via Pysa.
# Needs Pyre/Pysa (in .venv-host) + the per-CVE venvs.
pysa-relabel: venv
	$(PY) experiments/pysa_relabel.py --dataset $(PYSA_DATASET)
	$(PY) experiments/pysa_relabel_report.py $(PYSA_DATASET)

# Recompute kappa/teeth/confusion from the relabels already cached in the DB
# (no pyre needed) -- refreshes pysa_relabel_metrics.json after compute_metrics
# gains fields, without re-analysis.
pysa-relabel-report: venv
	$(PY) experiments/pysa_relabel.py --dataset $(PYSA_DATASET) --report-only
	$(PY) experiments/pysa_relabel_report.py $(PYSA_DATASET)

# Render the label-validity table (per-justification: disjoint re-labeler +
# independence class) from the dataset's relabel metrics. Markdown to stdout;
# `make label-validity-table LATEX=1` also emits the tab:label-validity LaTeX.
# Source of truth for the tool map: experiments/relabel_independence.py.
label-validity-table: venv
	$(PY) experiments/label_validity_table.py --dataset $(PYSA_DATASET) $(if $(LATEX),--latex --md,)

# Realism analysis: structural metrics (files/imports/AST/wrappers/call-depth/
# dependency-closure), synthetic vs. real-consumer programs. Stdlib only, no
# credentials; writes results/realism/{realism_per_program.csv,realism_table.tex}.
realism: venv
	$(PY) experiments/realism_analysis.py --latex --out results/realism

# --- LEGACY: Semgrep re-labeler for the DIRECT-import cohort only ------------
# Installs the pinned Semgrep and runs it over a DB-backed frozen D. The
# transitive cohort of record is rated by Pysa (pysa-relabel above); on a
# transitive dataset this rater correctly refuses every sample (app.py-scope
# guard), so the default points at the frozen direct-import cohort. Idempotent:
# analysis results are cached in the `relabels` table.
RELABEL_DATASET ?= datasets/rq1_run5
relabel: venv
	$(PIP) install --quiet --disable-pip-version-check semgrep==$(SEMGREP_VER)
	$(PY) experiments/run_relabel.py --dataset $(RELABEL_DATASET) --tool semgrep

# Fail if any Bandit rule id / reference leaks into the re-labeler ruleset.
relabel-check: venv
	$(PY) experiments/run_relabel.py --check-disjoint

# --- Generators: which VEX generator to score (Sec 6.3) ---------------------
# GEN picks a registry entry from generators/registry.yml. Default nat-glm (NAT
# blueprint driven by GLM, in Docker). GEN=nat-qwen re-derives the frozen paper
# numbers (pure DB read). Verdicts + metrics are keyed per generator, so runs sit
# ALONGSIDE each other: nat-qwen -> rq2_metrics.json, nat-glm -> rq2_metrics.glm-4.6.json.
GEN ?= nat-glm
RQ2_DATASET ?= datasets/rq1_llm_synth_final
RQ3_DATASET ?= $(RQ2_DATASET)

# NAT Docker lifecycle (needs generators/nat/vuln-analysis submodule + .env).
nat-up: venv
	$(PY) generators/nat/runner.py --generator $(GEN) --dataset $(RQ2_DATASET) up

nat-down: venv
	$(PY) generators/nat/runner.py --generator $(GEN) --dataset $(RQ2_DATASET) down

# Print the exact docker/nat commands a run would issue (no Docker needed).
nat-plan: venv
	$(PY) generators/nat/runner.py --generator $(GEN) --dataset $(RQ2_DATASET) plan

# --- RQ2: score a VEX generator over the canonical frozen D -----------------
# Runs NAT-in-Docker with the GEN model, then renders Table 6 + FNR/FPR/RAWR.
# The runner brings the compose stack up and passes the model wiring from the
# registry. Cache-first: re-running skips already-scored samples, so `rq2` after
# a full run just recomputes metrics.
rq2: venv
	$(PY) experiments/run_rq2.py --dataset $(RQ2_DATASET) --generator $(GEN)
	$(PY) experiments/rq2_metrics.py --dataset $(RQ2_DATASET) --generator $(GEN)

# One-sample end-to-end check (container up, LLM responds, verdict parses).
rq2-smoke nat-smoke: venv
	$(PY) experiments/run_rq2.py --dataset $(RQ2_DATASET) --generator $(GEN) --limit 1
	$(PY) experiments/rq2_metrics.py --dataset $(RQ2_DATASET) --generator $(GEN)

# Recompute Table 6 + metrics json from stored generator_verdicts (no LLM/Docker).
rq2-table: venv
	$(PY) experiments/rq2_metrics.py --dataset $(RQ2_DATASET) --generator $(GEN)

# RQ3: obfuscation robustness. Scores the generator over the held-out (Obf)
# partition, then writes the marginal scopes (Delta-acc foil) AND the paired
# per-sample analysis (flip rate + directions + McNemar) -- the RQ3 result of
# record -- into a SEPARATE per-generator rq3 metrics file (never clobbers the
# rq2 one). Cache-first, so canonical samples already scored by `rq2` are reused
# and only held-out variants run.
rq3: venv
	$(PY) experiments/run_rq2.py --dataset $(RQ3_DATASET) --include-held-out --generator $(GEN)
	$(PY) experiments/rq3_metrics.py --dataset $(RQ3_DATASET) --generator $(GEN)

# Recompute RQ3 metrics (marginal scopes + paired flips/McNemar) from stored
# generator_verdicts (no LLM).
rq3-table: venv
	$(PY) experiments/rq3_metrics.py --dataset $(RQ3_DATASET) --generator $(GEN)

clean:
	rm -rf $(OUT)/*.json .venvs/*

distclean: clean
	rm -rf $(VENV)
