# Unified, pinned container for the tool-disjoint independent re-labeler
# (the label-validity check: does an ENGINE-DISJOINT rater reproduce the
# construction label?). One image carries BOTH re-labeler engines so a third
# party runs one `docker run` per cohort and gets the same kappa -- no host
# install of pyre/semgrep, which is the usual friction (pyre in particular is
# awkward to install and its upstream repo is now inactive; pinning it here is
# the reproducible path).
#
#   stage / engine        | driver                        | independence
#   ----------------------+-------------------------------+------------------
#   V_stat direct         | vexds.relabel.direct          | engine-disjoint vs
#     semgrep / opengrep  |   --tool semgrep | opengrep   |   Bandit construction
#   V_stat transitive     | vexds.relabel.pysa            | engine-disjoint vs
#     pysa                |                               |   CodeQL construction
#   V_spec structural     | (both drivers, in-process)    | structural-disjoint
#     tree-sitter / ast   |   structural_scan.py          |   vs libcst construction
#
# opengrep is the maintained LGPL Semgrep fork; it shares the "semgrep" engine
# family, so it is refused on semgrep-constructed samples (a fork is not disjoint
# from its parent) but is a better-maintained disjoint rater for the Bandit cohort.
#
# CodeQL is intentionally NOT a re-labeler here: it is the CONSTRUCTION-side
# V_stat engine for the transitive cohort, and an engine must never rate its
# own labels (kappa against itself is tautological -- PR #7 review A4). Its
# query lives under src/vexds/resources/rules/codeql/, next to the Semgrep rules.
#
# Both engines are PINNED and hashed into every `relabels` row (semgrep: the
# ruleset dir is sha256'd; pysa: MODEL_STRATEGY_VERSION + pyre --version), so a
# re-run on a frozen DB-backed dataset reproduces the shipped kappa.
#
# ---------------------------------------------------------------------------
# Build (from repo root):
#   DOCKER_BUILDKIT=1 docker build -f docker/relabel.Dockerfile -t vexds-relabel:all .
# (BuildKit is needed for the pip cache mount; it is the default on Docker >= 23.0.)
#
# Run the SEMGREP re-labeler over the direct cohort (results cache into the
# dataset's own vexds.db, so kappa lives WITH the dataset):
#   docker run --rm -v "$PWD/datasets/<name>:/data" \
#       vexds-relabel:all vexds.relabel.direct --dataset /data --tool semgrep
#
# Run the PYSA re-labeler over the transitive cohort. Pysa must resolve the
# real library L to model the sink + give Pyre a search_path, so the per-CVE
# sandbox venvs built at construction time are mounted read-only at /work/.venvs
# (rebuild them with `vexds build` if absent):
#   docker run --rm \
#       -v "$PWD/datasets/<name>:/data" \
#       -v "$PWD/.venvs:/work/.venvs:ro" \
#       vexds-relabel:all vexds.relabel.pysa --dataset /data
#
# Recompute kappa from cached relabels only (no engine needed -- refreshes the
# metrics artifact after compute_metrics changes):
#   docker run --rm -v "$PWD/datasets/<name>:/data" \
#       vexds-relabel:all vexds.relabel.pysa --dataset /data --report-only
# ---------------------------------------------------------------------------
FROM python:3.11-slim

# git: pyre analyze wants a repo root; build-essential: some transitive deps of
# the analyzed closures build from sdist during the per-CVE venv resolve;
# curl + ca-certificates: fetch the OpenGrep release binary below.
RUN apt-get update && apt-get install -y --no-install-recommends \
        git build-essential curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Pinned engines, one per verifier stage the re-labeler re-checks:
#   pyre-check 0.9.25  -- V_stat transitive (Pysa); the version that produced the
#                         shipped transitive labels (pysa_relabel_metrics.json).
#   semgrep 1.161.0    -- V_stat direct; matches docker/harness.Dockerfile so the
#                         in-container re-labeler and construction V_stat agree.
#   tree-sitter(-python)-- V_spec structural leg; an independent grammar, more
#                         disjoint from the construction's libcst than stdlib ast.
ARG PYRE_VERSION=0.9.25
ARG SEMGREP_VERSION=1.161.0
RUN --mount=type=cache,id=vexds-pip-tooling,target=/root/.cache/pip \
    pip install --upgrade pip \
    && pip install \
        "pyre-check==${PYRE_VERSION}" \
        "semgrep==${SEMGREP_VERSION}" \
        "tree-sitter>=0.21" "tree-sitter-python>=0.21" \
        pyyaml pydantic

# OpenGrep -- V_stat direct, the maintained LGPL Semgrep fork (restored
# interprocedural taint). Not on PyPI: install the standalone release binary.
ARG OPENGREP_VERSION=1.25.0
RUN curl -sSL -o /usr/local/bin/opengrep \
      "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_manylinux_x86" \
    && chmod +x /usr/local/bin/opengrep

# vexds.relabel.pysa._resolve_pyre_bin() checks $VEXDS_PYRE_BIN first; opengrep_bin()
# checks $VEXDS_OPENGREP_BIN. Point both at the in-image installs so the drivers
# never fall back to the author's host paths.
ENV VEXDS_PYRE_BIN=/usr/local/bin/pyre
ENV VEXDS_OPENGREP_BIN=/usr/local/bin/opengrep

WORKDIR /work
# The re-labelers live in the vexds package (src/vexds/relabel/), with their
# statistics (evaluate/stats.py) and rule files (resources/rules/semgrep).
COPY src /work/src
ENV PYTHONPATH=/work/src

# Pick the re-labeler module at `docker run` time
# (vexds.relabel.direct, vexds.relabel.pysa or vexds.relabel.validity_table).
ENTRYPOINT ["python", "-m"]
CMD ["vexds.relabel.pysa", "--dataset", "/data", "--report-only"]
