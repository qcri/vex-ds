# Base image for the VEX-DS Docker replay harness.
#
# Carries the pipeline package + the analyzers (libcst / bandit, pulled in as
# vexds dependencies; CodeQL, Pyre) so a per-program image can run the
# EXACT verify.py oracle -- V = V_spec /\ V_stat /\ V_dyn -- in isolation,
# re-deriving the same admit/reject verdict the pipeline made at generation
# time. The vulnerable libraries themselves are NOT installed here; each
# per-program image (FROM this base) pip-installs its own pinned library, so
# the base stays small and version-neutral.
#
# Two Python environments (2026-10-14, for CNP): the pipeline and its analysers
# live in their own venv, /opt/vexds-venv (the harness driver runs with
# /opt/vexds-venv/bin/python); the APP, its pinned library, V_dyn's chain tracer
# (stdlib only, copied into the workdir) and the PoC use the system interpreter (/usr/local/bin/python, plain `pip`). So a
# per-program image may install or UNINSTALL a library (a component_not_present
# mutant's image runs `pip uninstall`) without touching the oracle, even when the
# library is one the oracle itself needs (PyYAML). The venv's bin goes LAST on
# PATH: `python` and `pip` stay the system ones, `pyre` and `codeql` are still found.
#
# The framework builds and tags it itself as vexds-harness:base-py<ver>-v<version>
# (sandbox/docker.py harness_base_tag); the construction sandbox and
# store/replay.py share that tag. By hand, from the repo root:
#   docker build --build-arg PYVER=3.11 -f docker/harness.Dockerfile \
#       -t vexds-harness:base-py3.11-v0-2-1 .
# Refresh after changing framework code:
#   docker rmi vexds-harness:base-py3.11-v0-2-1
#
# The interpreter is parameterized: `--build-arg PYVER=3.14` selects the base
# python. The Docker-backed construction sandbox (sandbox/docker.py) builds one
# base per distinct seed python_version (default = the host's MAJOR.MINOR) so a
# seed that does not run on 3.11 keeps its own interpreter.
ARG PYVER=3.11
FROM python:${PYVER}-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/vex-ds

# CodeQL bundle (CLI + the codeql/python-all std pack): backs the V_stat
# "codeql" engine -- the taint-REACHABILITY analyzer used for transitive seeds
# (a tainted path app.py -> M -> L.c.loc across package boundaries), and the
# tool-disjoint re-labeler (which `import python` and depends on codeql/python-all). The *bundle* (not the bare
# CLI) ships the precompiled Python pack, so `codeql query run` resolves the
# query's dependency without a network fetch at analysis time. Pinned for
# re-verifiability (the re-labeler records the CLI version in its ruleset_hash).
# Placed BEFORE the pipeline COPY so a pipeline-code change reuses this (heavy,
# ~1GB) cached layer instead of re-downloading the bundle.
ARG CODEQL_BUNDLE=codeql-bundle-v2.25.6
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && curl -sSL -o /tmp/codeql.tar.gz \
       "https://github.com/github/codeql-action/releases/download/${CODEQL_BUNDLE}/codeql-bundle-linux64.tar.gz" \
    && tar -xzf /tmp/codeql.tar.gz -C /opt \
    && rm /tmp/codeql.tar.gz \
    && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
ENV PATH="/opt/codeql:${PATH}"

# Install the pipeline + its analyzer deps (libcst, bandit are declared in
# pyproject). Copy only what the editable install needs for good
# layer caching. pyre-check is added explicitly (not a pyproject dep): Pysa is
# V_stat's second reachability engine beside CodeQL (#78, verify/stat_pysa.py).
# Pinned to the version of the 2026-11-01 engine comparison. Semgrep no longer
# backs V_stat; the re-labeler image keeps it.
ARG PYRE_VERSION=0.9.25

# The pipeline needs Python >= 3.11 (pyproject). An app on an older Python (a past
# commit: PYVER 3.8-3.10; 3.8 is the floor, V_dyn's audit hook needs it) keeps this
# image's system interpreter like any other; only the pipeline's venv is built from a
# separate CPython 3.11, a standalone build fetched by uv into /opt/vexds-python (uv
# itself goes to a throwaway --target dir, not the app's site-packages). On 3.11+ the
# venv is made from the system interpreter, as before. The chosen interpreter's path is
# kept in /opt/vexds-python-path. uv is the version build/manifests.py pins
# (UV_VERSION; a unit test keeps the two equal).
ARG UV_VERSION=0.11.7
ARG PIPELINE_PYVER=3.11
RUN --mount=type=cache,id=vexds-pip-tooling,target=/root/.cache/pip \
    if python -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then \
        command -v python > /opt/vexds-python-path; \
    else \
        python -m pip install --disable-pip-version-check --target /opt/uv "uv==${UV_VERSION}" \
        && export UV_PYTHON_INSTALL_DIR=/opt/vexds-python \
        && PYTHONPATH=/opt/uv /opt/uv/bin/uv python install "${PIPELINE_PYVER}" \
        && PYTHONPATH=/opt/uv /opt/uv/bin/uv python find --python-preference only-managed "${PIPELINE_PYVER}" \
               > /opt/vexds-python-path \
        && rm -rf /opt/uv; \
    fi \
    && "$(cat /opt/vexds-python-path)" -c 'import sys; assert sys.version_info >= (3, 11), sys.version'

COPY pyproject.toml ./
COPY src ./src
# The pip downloads stay in a BuildKit cache outside the image, our tooling's own: no seed
# or app build mounts it (sandbox/docker.py PIP_CACHE_TOOLING_ID).
RUN --mount=type=cache,id=vexds-pip-tooling,target=/root/.cache/pip \
    "$(cat /opt/vexds-python-path)" -m venv /opt/vexds-venv \
    && /opt/vexds-venv/bin/pip install --upgrade pip \
    && /opt/vexds-venv/bin/pip install -e . "pyre-check==${PYRE_VERSION}" \
    && pip install --upgrade pip
ENV PATH="${PATH}:/opt/vexds-venv/bin"

# The CodeQL and Pysa rule files ship inside the package
# (src/vexds/resources/rules/), so the COPY src above already includes them.
