"""Filesystem anchors shared by the whole package.

REPO_ROOT is the checkout root: the nearest parent of this file that holds a
pyproject.toml (falls back to the current directory for a non-editable
install). Paths in seed files (app.source, app.lockfile, ...) resolve against it.

RESOURCES is the packaged data directory (CWE tables, CISA mapping, CodeQL and
Semgrep rules). It ships inside the package, so it works in the Docker harness
image and in a plain `pip install` too.
"""

from __future__ import annotations

from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
RESOURCES = PACKAGE_DIR / "resources"


def _find_repo_root() -> Path:
    for parent in PACKAGE_DIR.parents:
        if (parent / "pyproject.toml").is_file():
            return parent
    return Path.cwd()


REPO_ROOT = _find_repo_root()
CONFIGS = REPO_ROOT / "configs"
THIRD_PARTY = REPO_ROOT / "third_party"
