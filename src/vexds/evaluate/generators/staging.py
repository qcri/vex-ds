"""Shared helpers for the other VEX tools (trivy, osv_scanner, depscan, agent_cli,
owasp_sbomvex): the tool's view of a sample, the tool cache, the label mapping.

`tool_view` is the sample's repository as a tool sees it: the same files as /app of the
sample's nat3 image (nat3/images.build_context: the shared manifests under its denylist,
the program's code, the program's manifest), plus `deps/` when the seed packages its
wrapper M there. A synthetic transitive project declares M as a path dependency
(pyproject.toml `[tool.uv.sources] config-ingest = { path = "deps/config-ingest" }`, uv.lock),
so a checkout of that project contains deps/; NAT 3 finds M installed in the image instead.
The view then passes nat3's leak scan (forbidden files and dirs, words that name the form,
the seed or the sample); a view that fails it is never handed to a tool.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from vexds.evaluate.generators.nat3.images import (FORBIDDEN_DIRS, FORBIDDEN_FILES,
                                                   leak_tokens)
from vexds.paths import RESOURCES
from vexds.store import progstore

#: Tool databases and downloads that outlive one sample (Trivy DB, dep-scan vdb,
#: library sources, pinned tool files). Never inside a dataset.
CACHE = Path(os.environ.get("VEXDS_TOOL_CACHE", Path.home() / ".cache" / "vexds"))

MAPPING_FILE = RESOURCES / "other_tools_cisa_mapping.json"

#: Like nat3's build_context, the program's own copies of the scaffolding files (an app's
#: Dockerfile in a subfolder) are left out rather than refused by the leak scan.
_SKIP = shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", ".mypy_cache",
                               *FORBIDDEN_FILES)


class LeakError(RuntimeError):
    """The tool's view of a sample holds something that names its form or label."""


def tool_view(sample: dict, dataset: Path, stage_dir: Path, dest: Path, *,
              manifest_as_txt: bool = False, git: bool = False) -> Path:
    """Write the sample's repository view into `dest` (fresh) and return it.

    manifest_as_txt: a program whose only manifest is requirements.lock (direct seeds keep
    requirements.txt; provided apps have the lock alone) gets it as requirements.txt, the
    name scanners read; same content, pip's format. git: make it a one-commit repo with a
    neutral author and message (agents read `git log`)."""
    dest = Path(dest)
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(stage_dir, dest, ignore=_SKIP)
    shared = progstore.seed_dir_of((Path(dataset) / sample["repo_path"]).resolve()) / progstore.SHARED_DIR
    if shared.is_dir():
        for entry in sorted(shared.iterdir()):
            if (entry.is_file() and entry.name != progstore.LOCK_FILE
                    and entry.name not in FORBIDDEN_FILES and not (dest / entry.name).exists()):
                shutil.copy2(entry, dest / entry.name)
        if (shared / progstore.DEPS_DIR).is_dir():
            shutil.copytree(shared / progstore.DEPS_DIR, dest / progstore.DEPS_DIR, ignore=_SKIP)
    problems = scan_view(dest, leak_tokens(sample, sample.get("seed_id")))
    if problems:
        raise LeakError(f"{sample['sample_id']}: tool view not handed over: "
                        + "; ".join(problems[:5]))
    lock = dest / progstore.LOCK_FILE
    if manifest_as_txt and lock.is_file() and not (dest / "requirements.txt").exists():
        lock.rename(dest / "requirements.txt")
    if git:
        git_init(dest, "Initial commit")
    return dest


def scan_view(root: Path, tokens: list[str]) -> list[str]:
    """nat3's leak rules over a directory: forbidden files and dirs at any depth, and
    forbidden words in paths and in the text of files under 2 MB."""
    problems = []
    lowered = [t.lower() for t in tokens]
    for p in sorted(Path(root).rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            continue
        if p.is_file() and p.name in FORBIDDEN_FILES:
            problems.append(f"forbidden file: {rel}")
        if p.is_dir() and p.name in FORBIDDEN_DIRS:
            problems.append(f"forbidden dir: {rel}")
        problems += [f"forbidden word {t!r} in path {rel}" for t in lowered if t in rel.lower()]
        if p.is_file() and p.stat().st_size < 2_000_000:
            text = p.read_text(errors="replace").lower()
            problems += [f"forbidden word {t!r} in {rel}" for t in lowered if t in text]
    return problems


def git_init(path: Path, message: str, tag: str | None = None) -> None:
    """A one-commit repo with a neutral author (agents read `git log`)."""
    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(path), "-c", "user.email=dev@localhost",
                        "-c", "user.name=dev", "-c", "commit.gpgsign=false", *args],
                       check=True, capture_output=True, text=True)
    git("init", "-q")
    git("add", "-A")
    git("commit", "-q", "-m", message)
    if tag:
        git("tag", tag)


def load_mapping(tool: str) -> dict:
    """One tool's section of the pre-registered mapping (resources/other_tools_cisa_mapping.json)."""
    doc = json.loads(MAPPING_FILE.read_text())
    if tool not in doc["tools"]:
        raise SystemExit(f"{MAPPING_FILE.name}: no mapping for {tool!r}")
    return doc["tools"][tool]


def map_label(mapping: dict, label: str | None) -> tuple[str, str | None]:
    """(status, justification) for a tool label; an unknown or missing label is Off/Off."""
    row = mapping.get("labels", {}).get(label or "")
    if row is None:
        return "Off", "Off"
    return row["status"], row["justification"]


def require_docker(what: str) -> None:
    cp = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                        capture_output=True, text=True)
    if cp.returncode != 0:
        raise SystemExit(f"docker not available for {what}")


def image_present(image: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", image],
                          capture_output=True, text=True).returncode == 0
