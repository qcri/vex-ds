# VEX-DS: thin wrappers over the `vexds` CLI. Every target is one CLI call;
# run `vexds --help` (or `vexds <cmd> --help`) for the full option set.
#
#   make venv                       create .venv-host with an editable install
#   make test / make test-slow      offline tests / all tests (Docker, venvs)
#   make build SEEDS_DIR=... DATASET=datasets/<name> [SYNTH=1]
#   make report DATASET=...         rq1 table (+ rq2/rq3 when GEN verdicts exist)
#   make relabel DATASET=...        Pysa re-labeler + per-seed report
#   make score DATASET=... GEN=...  score a VEX generator (RQ2); `make rq3` adds held-out
#   make nat-up / nat-down / nat-plan GEN=... DATASET=...
#   make clean / distclean

VENV     := .venv-host
PY       := $(VENV)/bin/python
VEXDS    := $(VENV)/bin/vexds
PYTHON   ?= python3.11

DATASET   ?=
SEEDS_DIR ?=
GEN       ?= nat-glm
SYNTH     ?=

.PHONY: venv test test-slow build report relabel score rq3 nat-up nat-down nat-plan clean distclean need-dataset need-seeds

venv: $(VENV)/.ready

$(VENV)/.ready: pyproject.toml Makefile
	$(PYTHON) -m venv $(VENV)
	$(VENV)/bin/pip install --quiet --disable-pip-version-check -e '.[foundry]' pytest
	touch $@

test: venv
	$(PY) -m pytest -m "not slow"

test-slow: venv
	$(PY) -m pytest

need-seeds:
	@test -n "$(SEEDS_DIR)" || { echo "set SEEDS_DIR=<dataset spec>/seeds"; exit 2; }

need-dataset:
	@test -n "$(DATASET)" || { echo "set DATASET=datasets/<name>"; exit 2; }

# Build a dataset from a seed directory. SYNTH=1 lets the LLM write the whole
# P->M->L closure for transitive seeds (needs .env); otherwise the seed's
# committed app is staged. Needs Docker (and the CodeQL CLI in the harness image).
build: venv need-dataset need-seeds
	$(VEXDS) build --seeds-dir $(SEEDS_DIR) --out $(DATASET) $(if $(SYNTH),--synthesize,)
	$(VEXDS) report rq1 --dataset $(DATASET)

report: venv need-dataset
	$(VEXDS) report rq1 --dataset $(DATASET)

relabel: venv need-dataset
	$(VEXDS) relabel pysa --dataset $(DATASET)
	$(VEXDS) relabel pysa-report $(DATASET)

score: venv need-dataset
	$(VEXDS) score --dataset $(DATASET) --generator $(GEN)
	$(VEXDS) report rq2 --dataset $(DATASET) --generator $(GEN)

rq3: venv need-dataset
	$(VEXDS) score --dataset $(DATASET) --include-held-out --generator $(GEN)
	$(VEXDS) report rq3 --dataset $(DATASET) --generator $(GEN)

nat-up: venv need-dataset
	$(VEXDS) nat up --generator $(GEN) --dataset $(DATASET)

nat-down: venv need-dataset
	$(VEXDS) nat down --generator $(GEN) --dataset $(DATASET)

nat-plan: venv need-dataset
	$(VEXDS) nat plan --generator $(GEN) --dataset $(DATASET)

clean:
	rm -rf .venvs/* build src/*.egg-info
	find . -name __pycache__ -prune -exec rm -rf {} +

distclean: clean
	rm -rf $(VENV)
