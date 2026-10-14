"""Fix commit -> the Python functions it changed, source files only.

Reads each linked commit's `.patch`; only when none is linked, falls back to the
`introduced...fixed` compare `.diff` from OSV's GIT range (noisy: it spans every
change between two releases). Test, doc and example files are dropped, and a
one-line change is attributed to its enclosing function via the `@@ ... def`
hunk header. Ported from qcri/vex-ds `tools/enrich/fixcommit.py`.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from .sources import CACHE_DIR, MultiAdvisory, _get

_HUNK_DEF = re.compile(r"^@@.*@@\s*(?:async\s+)?def\s+([A-Za-z_]\w*)", re.M)
_ADDED_DEF = re.compile(r"^\+\s*(?:async\s+)?def\s+([A-Za-z_]\w*)", re.M)
_ADDED_CLASS = re.compile(r"^\+\s*class\s+([A-Za-z_]\w*)", re.M)
_FILE = re.compile(r"^\+\+\+ b/(.+)$", re.M)

_PATCH_CACHE = CACHE_DIR / "patches"
# Set by `harvest(use_cache=False)` for the duration of one harvest, so
# `--no-cache` also refetches fix patches.
BYPASS_CACHE = False


def _fetch_text(url: str) -> str | None:
    """A fix commit's patch. Only a successful fetch is cached."""
    cf = _PATCH_CACHE / hashlib.sha1(url.encode()).hexdigest()
    if not BYPASS_CACHE and cf.exists():
        return cf.read_text(errors="replace")
    status, body = _get(url)
    if status != 200 or body is None:
        return None
    text = body.decode(errors="replace")
    try:
        _PATCH_CACHE.mkdir(parents=True, exist_ok=True)
        cf.write_text(text)
    except OSError:
        pass
    return text


def is_test_path(path: str) -> bool:
    p = path.lower()
    return ("test" in p or "/tests/" in p or p.endswith("_test.py")
            or "conftest" in p or "/docs/" in p or "example" in p)


@dataclass
class Changed:
    name: str
    files: set[str] = field(default_factory=set)
    added_def: bool = False
    hunk_ctx: bool = False

    def score(self) -> int:
        s = 3 if any(not is_test_path(f) for f in self.files) else -5
        s += 2 if self.added_def else 0
        s += 1 if self.hunk_ctx else 0
        s += 1 if not self.name.startswith("_") else 0
        return s


def _split_by_file(patch: str) -> list[tuple[str, str]]:
    out = []
    for part in re.split(r"(?m)^diff --git .*$", patch):
        fm = _FILE.search(part)
        if fm:
            out.append((fm.group(1), part))
    return out


def extract(patches: list[str]) -> dict[str, Changed]:
    cands: dict[str, Changed] = {}
    for patch in patches:
        for path, blob in _split_by_file(patch):
            if not path.endswith(".py") or is_test_path(path):
                continue
            for name in _HUNK_DEF.findall(blob):
                c = cands.setdefault(name, Changed(name))
                c.files.add(path)
                c.hunk_ctx = True
            for rex in (_ADDED_DEF, _ADDED_CLASS):
                for name in rex.findall(blob):
                    c = cands.setdefault(name, Changed(name))
                    c.files.add(path)
                    c.added_def = True
    return cands


def gather_patches(m: MultiAdvisory) -> list[str]:
    patches = [t for url in m.fix_commits if (t := _fetch_text(url.rstrip("/") + ".patch"))]
    if patches:
        return patches
    for spec in m.git_repos:
        repo, intro, fixed = (spec.split("|") + [None, None, None])[:3]
        if repo and intro and fixed and fixed != "None" and "github.com" in repo:
            t = _fetch_text(f"{repo.rstrip('/')}/compare/{intro}...{fixed}.diff")
            if t:
                patches.append(t)
    return patches
