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


_MAIL_START = re.compile(r"(?m)^From [0-9a-f]{40} ")


def _without_messages(patch: str) -> str:
    """A `git format-patch` text (a commit's or a pull request's `.patch`) without
    its mail headers and commit messages. Each commit is a mail starting
    `From <sha> `; its message ends at the first line that is exactly `---`, and
    only what follows (the diffstat and the diffs) is code. Text that is not in
    that form (a release diff) is returned unchanged."""
    starts = [m.start() for m in _MAIL_START.finditer(patch)]
    if not starts:
        return patch
    kept = []
    for i, s in enumerate(starts):
        mail = patch[s:starts[i + 1] if i + 1 < len(starts) else len(patch)]
        sep = re.search(r"(?m)^---$", mail)
        if sep:
            kept.append(mail[sep.end():])
    return "\n".join(kept)


def _split_by_file(patch: str) -> list[tuple[str, str]]:
    """(path, text) per file. Commit messages are authored by whoever wrote the
    commit, never code: they are dropped first (`_without_messages`), so a message
    line `diff --git ...` or `+++ b/x.py` cannot pass as a file, in any commit of a
    multi-commit pull request. A release diff is kept whole."""
    patch = _without_messages(patch)
    out = []
    parts = re.split(r"(?m)^diff --git .*$", patch)
    for part in (parts[1:] if len(parts) > 1 else parts):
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


# ------------------------------------------------------------------ fix patches with their source

@dataclass
class FixPatch:
    """One fix diff and where it came from. `source` is, from most to least
    precise: "commit", "pr", "osv-range" or "release-diff" (the two wide ones
    span unrelated changes too)."""
    source: str
    url: str
    text: str


_PR = re.compile(r"^https://github\.com/[^/]+/[^/]+/pull/\d+$")


def _release_py_files(name: str, version: str) -> dict[str, str]:
    """The .py files of a PyPI release: its sdist (tar or zip), else a wheel."""
    import io
    import tarfile
    import zipfile

    from .sources import _get_json

    def from_zip(data: bytes, strip_top: bool) -> dict[str, str]:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = [n for n in z.namelist() if n.endswith(".py")]
            return {(n.split("/", 1)[1] if strip_top and "/" in n else n): z.read(n).decode(errors="replace")
                    for n in names if not strip_top or "/" in n}

    def from_tar(data: bytes) -> dict[str, str]:
        out = {}
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            for mem in t.getmembers():
                if mem.isfile() and mem.name.endswith(".py") and "/" in mem.name:
                    f = t.extractfile(mem)
                    if f is not None:
                        out[mem.name.split("/", 1)[1]] = f.read().decode(errors="replace")
        return out

    info = _get_json(f"https://pypi.org/pypi/{name}/{version}/json") or {}
    urls = info.get("urls", [])
    candidates = ([u["url"] for u in urls if u.get("packagetype") == "sdist"]
                  + [u["url"] for u in urls if u.get("filename", "").endswith(".whl")])
    for url in candidates:                       # sdist first, then any wheel
        status, data = _get(url)
        if status != 200 or not data:
            continue
        try:
            if url.endswith(".whl"):
                files = from_zip(data, strip_top=False)
            elif url.endswith(".zip"):
                files = from_zip(data, strip_top=True)
            else:
                files = from_tar(data)
        except (tarfile.TarError, zipfile.BadZipFile, OSError):
            continue
        if files:
            return files
    return {}


def release_diff(name: str, old: str, new: str) -> str | None:
    """Unified diff of the non-test .py files between two PyPI releases (cached)."""
    import difflib
    safe = lambda s: re.sub(r"[^A-Za-z0-9._+-]", "_", s).lstrip(".")  # noqa: E731 (names from advisories)
    cf = _PATCH_CACHE / f"release-{safe(name)}-{safe(old)}-{safe(new)}.diff"
    if cf.exists():
        return cf.read_text(errors="replace") or None
    a, b = _release_py_files(name, old), _release_py_files(name, new)
    if not a or not b:
        return None
    parts = []
    for path in sorted(set(a) | set(b)):
        if is_test_path(path) or a.get(path) == b.get(path):
            continue
        parts.append("".join(difflib.unified_diff(
            (a.get(path) or "").splitlines(True), (b.get(path) or "").splitlines(True),
            f"a/{path}", f"b/{path}", n=3)))
    text = "\n".join(parts)
    try:
        _PATCH_CACHE.mkdir(parents=True, exist_ok=True)
        cf.write_text(text)
    except OSError:
        pass
    return text or None


def gather_fix(m: MultiAdvisory, affected: str | None = None, fixed: str | None = None) -> list[FixPatch]:
    """Every fix diff we can reach, most precise first: linked fix commits and pull
    requests; else OSV's introduced...fixed range; else the diff between the
    affected and fixed PyPI releases. (c.api ranking keeps using gather_patches,
    which leaves out PRs and release diffs.) GitHub's `.diff` carries no commit
    messages, so no message text can pose as code in the safe-alt prompt (#29
    review: a message line that is exactly `---` ended the message early)."""
    out = [FixPatch("commit", u, t) for u in m.fix_commits if (t := _fetch_text(u.rstrip("/") + ".diff"))]
    for ref in m.references:
        u = ref.split("#")[0].rstrip("/")
        if _PR.match(u) and (t := _fetch_text(u + ".diff")):
            out.append(FixPatch("pr", u, t))
    if out:
        return out
    for spec in m.git_repos:
        repo, intro, fix = (spec.split("|") + [None, None, None])[:3]
        if repo and intro and fix and fix != "None" and "github.com" in repo:
            u = f"{repo.rstrip('/')}/compare/{intro}...{fix}.diff"
            if (t := _fetch_text(u)):
                out.append(FixPatch("osv-range", u, t))
    if out or not (m.pypi_name and affected and fixed):
        return out
    t = release_diff(m.pypi_name, affected, fixed)
    return [FixPatch("release-diff", f"pypi:{m.pypi_name} {affected}..{fixed}", t)] if t else []


def source_hunks(patch: str, limit: int = 7000) -> str:
    """The non-test .py parts of a diff, cut to `limit` characters for a prompt."""
    keep = [b for p, b in _split_by_file(patch) if p.endswith(".py") and not is_test_path(p)]
    return "\n".join(keep)[:limit]
