# Base image for the VEX-DS Docker replay harness.
#
# Carries the pipeline package + the three analyzers (libcst / bandit /
# coverage, pulled in as vexds dependencies) so a per-program image can run the
# EXACT verify.py oracle -- V = V_spec /\ V_stat /\ V_dyn -- in isolation,
# re-deriving the same admit/reject verdict the pipeline made at generation
# time. The vulnerable libraries themselves are NOT installed here; each
# per-program image (FROM this base) pip-installs its own pinned library, so
# the base stays small and version-neutral.
#
# Two Python environments (2026-10-14, for CNP): the pipeline and its analysers
# live in their own venv, /opt/vexds-venv (the harness driver runs with
# /opt/vexds-venv/bin/python); the APP, its pinned library, coverage and the PoC
# use the system interpreter (/usr/local/bin/python, plain `pip`). So a
# per-program image may install or UNINSTALL a library (a component_not_present
# mutant's image runs `pip uninstall`) without touching the oracle, even when the
# library is one the oracle itself needs (PyYAML). The venv's bin goes LAST on
# PATH: `python` and `pip` stay the system ones, `semgrep` is still found.
#
# The framework builds and tags it itself as vexds-harness:base-py<ver>-v<version>
# (sandbox/docker.py harness_base_tag); the construction sandbox and
# store/replay.py share that tag. By hand, from the repo root:
#   docker build --build-arg PYVER=3.11 -f docker/harness.Dockerfile \
#       -t vexds-harness:base-py3.11-v0-2-0 .
# Refresh after changing framework code:
#   docker rmi vexds-harness:base-py3.11-v0-2-0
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

# Install the pipeline + its analyzer deps (libcst, bandit, coverage are
# declared in pyproject). Copy only what the editable install needs for good
# layer caching. Semgrep is added explicitly (not a pyproject dep): it backs the
# V_stat "semgrep" engine for sinks Bandit has no rule for (utcp
# asyncio.create_subprocess_exec, bentoml httpx client.get). Pinned to match the
# re-labeler image so in-container V_stat and the re-labeler agree.
ARG SEMGREP_VERSION=1.161.0
COPY pyproject.toml ./
COPY src ./src
# The pip downloads stay in a BuildKit cache outside the image, our tooling's own: no seed
# or app build mounts it (sandbox/docker.py PIP_CACHE_TOOLING_ID).
RUN --mount=type=cache,id=vexds-pip-tooling,target=/root/.cache/pip \
    python -m venv /opt/vexds-venv \
    && /opt/vexds-venv/bin/pip install --upgrade pip \
    && /opt/vexds-venv/bin/pip install -e . "semgrep==${SEMGREP_VERSION}" \
    && pip install --upgrade pip
ENV PATH="${PATH}:/opt/vexds-venv/bin"

# The CodeQL and Semgrep rule files ship inside the package
# (src/vexds/resources/rules/), so the COPY src above already includes them.
