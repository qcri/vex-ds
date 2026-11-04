"""Every pip install in an image build keeps its downloads in the shared BuildKit cache
(#88): a rebuild after a code change installs from local disk, not from PyPI again."""

from __future__ import annotations

import re

from vexds.paths import REPO_ROOT
from vexds.sandbox.docker import PIP_CACHE
from vexds.store import progstore

SOURCES = ["docker/harness.Dockerfile", "docker/relabel.Dockerfile",
           "src/vexds/sandbox/docker.py", "src/vexds/store/progstore.py"]


def test_no_build_turns_the_pip_cache_off():
    for rel in SOURCES:
        assert "--no-cache-dir" not in (REPO_ROOT / rel).read_text(), rel


def test_the_dockerfiles_on_disk_mount_the_same_cache():
    for rel in ("docker/harness.Dockerfile", "docker/relabel.Dockerfile"):
        text = re.sub(r"\\[ \t]*\n", " ", (REPO_ROOT / rel).read_text())   # one line per instruction
        runs = [line for line in text.splitlines() if line.startswith("RUN ") and "pip install" in line]
        assert runs, f"{rel}: no pip install found"     # the check must not pass on nothing (#95 review)
        for run in runs:
            assert PIP_CACHE in run, f"{rel}: {run[:80]}"


def test_a_replayed_program_installs_through_the_cache():
    for dockerfile in (progstore._direct_dockerfile("base"),
                       progstore._direct_dockerfile("base", uninstall="pyyaml")):
        pip = [line for line in dockerfile.splitlines() if "pip install" in line]
        assert pip and all(line.startswith(f"RUN {PIP_CACHE} pip install") for line in pip)


def test_every_image_build_turns_buildkit_on(monkeypatch):
    # The cache mount needs BuildKit; the legacy builder would fail on it (#95 review).
    from vexds.sandbox import docker
    seen = {}
    monkeypatch.setattr(docker.subprocess, "run", lambda cmd, **kw: seen.update(cmd=cmd, **kw))
    monkeypatch.setenv("DOCKER_BUILDKIT", "0")
    docker.docker_build(["-t", "x", "."], text=True)
    assert seen["cmd"] == ["docker", "build", "-t", "x", "."]
    assert seen["env"]["DOCKER_BUILDKIT"] == "1" and seen["text"] is True


def test_no_build_bypasses_the_buildkit_helper():
    for path in (REPO_ROOT / "src/vexds").rglob("*.py"):
        text = path.read_text()
        n = len(re.findall(r'"docker",\s*"build"', text))
        assert n == (1 if path.name == "docker.py" and path.parent.name == "sandbox" else 0), path
