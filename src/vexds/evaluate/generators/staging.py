"""Shared helpers for the scanner and agent generators (trivy, osv_scanner, depscan,
agent_cli): the tool's view of a staged sample, the tool cache, the label mapping.

Every runner starts from the program `inputs.prepare_sample` staged (code + the
dependency manifest, scaffolding stripped, a one-commit git repo). A transitive or
provided-app program's manifest is `requirements.lock` (progstore.program_requirements),
a name no scanner reads, so `scan_copy` hands it over as `requirements.txt`: same
content, pip's format.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from vexds.paths import RESOURCES

#: Tool databases and downloads that outlive one sample (Trivy DB, dep-scan vdb,
#: library sources, pinned tool files). Never inside a dataset.
CACHE = Path(os.environ.get("VEXDS_TOOL_CACHE", Path.home() / ".cache" / "vexds"))

MAPPING_FILE = RESOURCES / "other_tools_cisa_mapping.json"


def scan_copy(stage_dir: Path, dest: Path, *, keep_git: bool = False) -> Path:
    """Copy a staged program to `dest` (fresh) for a tool, the manifest as requirements.txt."""
    if dest.exists():
        shutil.rmtree(dest)
    ignore = None if keep_git else shutil.ignore_patterns(".git")
    shutil.copytree(stage_dir, dest, ignore=ignore)
    lock = dest / "requirements.lock"
    if lock.is_file() and not (dest / "requirements.txt").exists():
        lock.rename(dest / "requirements.txt")
    return dest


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
