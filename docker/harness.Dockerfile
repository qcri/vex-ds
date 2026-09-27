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
# Built automatically by replay.ensure_base_image() on first replay; or by hand
# from the repo root:
#   docker build -f docker/harness.Dockerfile -t vexds-harness:base .
#
# Refresh after changing pipeline code:
#   docker rmi vexds-harness:base
#
# The interpreter is parameterized: `--build-arg PYVER=3.14` selects the base
# python. The Docker-backed construction sandbox (dockersandbox.py) builds one
# base per distinct seed python_version (default = the host's MAJOR.MINOR) so a
# seed that does not run on 3.11 (see run_rq1 DEFAULT_SEEDS) keeps its own
# interpreter -- exactly mirroring the host venv path's per-seed python_version.
ARG PYVER=3.11
FROM python:${PYVER}-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/vex-ds

# CodeQL bundle (CLI + the codeql/python-all std pack): backs the V_stat
# "codeql" engine -- the taint-REACHABILITY analyzer used for transitive seeds
# (a tainted path app.py -> M -> L.c.loc across package boundaries), and the
# tool-disjoint re-labeler (tools/relabel-rules/codeql/RelabelTaint.ql, which
# `import python` and depends on codeql/python-all). The *bundle* (not the bare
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
COPY pipeline ./pipeline
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -e . "semgrep==${SEMGREP_VERSION}"

# The CodeQL taint query the V_stat "codeql" engine runs. verify._v_stat_codeql
# resolves it at <repo_root>/tools/vstat-rules/codeql (parents[2] of verify.py
# == /opt/vex-ds in-container), so it MUST be present in the image for the
# in-container V_stat to find it. (PR #7 review A4 split the CONSTRUCTION query
# out of tools/relabel-rules into tools/vstat-rules so it can't be mistaken for
# an independent re-labeler -- both dirs are copied: vstat-rules for in-container
# V_stat, relabel-rules for any in-image re-labeler tooling.) Last layer so it
# never invalidates the codeql bundle download above.
COPY tools/vstat-rules ./tools/vstat-rules
COPY tools/relabel-rules ./tools/relabel-rules
