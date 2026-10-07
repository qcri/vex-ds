#!/usr/bin/env python3
"""Shared host/container layout contract for NAT scoring.

Both the input builder (vexds/evaluate/inputs.py) and the Docker runner
(vexds/evaluate/generators/nat/runner.py) must agree on WHERE staged programs, input messages,
and truth sidecars live on the host, and WHERE the workspace is mounted inside
the container. Keeping that contract in one place means the `file://` git repos
the builder emits always match the mount the runner sets up.

Host layout (all inside the dataset, so it is inspectable, rerunnable, and never
touches the frozen program dirs):

    <dataset>/nat_workspace/<sample_id>/        staged program git repo (app + wrapper + requirements)
    <dataset>/nat_workspace/_inputs/<sid>.json  NAT input message (scan + image ONLY, no truth)
    <dataset>/nat_inputs_meta/<sid>.json         truth + provenance sidecar (host-only, never mounted)

Container layout (the compose override binds nat_workspace here):

    /workspace/data/vexds/<sample_id>/           <- the staged program (NAT `git clone`s file://this)
    /workspace/data/vexds/_inputs/<sid>.json     <- passed to `nat run --input_file=...`
"""

from __future__ import annotations

from pathlib import Path

# ── Host paths ────────────────────────────────────────────────────────────────


def workspace_dir(dataset: Path) -> Path:
    return Path(dataset) / "nat_workspace"


def program_stage_dir(dataset: Path, sample_id: str) -> Path:
    return workspace_dir(dataset) / sample_id


def input_dir(dataset: Path) -> Path:
    return workspace_dir(dataset) / "_inputs"


def input_file(dataset: Path, sample_id: str) -> Path:
    return input_dir(dataset) / f"{sample_id}.json"


def meta_dir(dataset: Path) -> Path:
    return Path(dataset) / "nat_inputs_meta"


def meta_file(dataset: Path, sample_id: str) -> Path:
    return meta_dir(dataset) / f"{sample_id}.json"


# ── Container paths (must match configs/nat/docker-compose.vexds.yml) ──────

# nat_workspace is bind-mounted here; /workspace is the blueprint dir (base compose).
CONTAINER_MOUNT = "/workspace/data/vexds"


def container_git_repo(sample_id: str) -> str:
    """The `file://` URL NAT clones for this sample's staged program."""
    return f"file://{CONTAINER_MOUNT}/{sample_id}"


def container_input_relpath(sample_id: str) -> str:
    """Path passed to `nat run --input_file=` (relative to /workspace working dir)."""
    return f"data/vexds/_inputs/{sample_id}.json"


# ── The contamination guard ───────────────────────────────────────────────────

# Benchmark scaffolding that must NEVER reach the generator: run_harness.py
# prints the ground-truth `expect_affected` and reads seed.json; seed.json,
# the exploit scripts and, in datasets built before the V_dyn rework, poc.txt and
# poc.body carry the exploit; harness.json
# carries the truth label; the Dockerfile's CMD runs the harness, not the app.
# Staging copies only the program's code/ dir, which holds none of these by
# construction (store/progstore.py); the denylist is the second line of defence.
SCAFFOLDING_DENYLIST = frozenset(
    {"run_harness.py", "seed.json", "harness.json", "poc.txt", "poc.body",
     "poc.py", "gen_payload.py", "Dockerfile", "sample.json"}
)

# Directories never worth staging (build/test cruft, VCS).
STAGE_SKIP_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", ".mypy_cache"})
