"""Seed -> candidate `vulnerable_functions` from the upstream fix (#146, first version).

`sink.vulnerable_functions` lists the library functions where the harmful
operation runs (rule 4, `wiki/concepts/mutations.md`): usually what the fix
changes; for a fix that only adds a check in front of the operation, the
functions that check protects. Until now every list was read off the fix diff
by hand (#125, #138). This module does the mechanical part and says how sure it is:

1. **The fix** (`library.upstream_fix`): the seed's own value when set, else the
   first fixed release (the advisories, then the seed's `fixed_version`), else a
   linked fix commit, else `none`.
2. **Candidates**: an AST diff of the affected and the fixed code, function by
   function, with qualified names (`Class.method`) and installed paths
   (`pkg/mod.py`), so they are already in the seed's `file: Class.method` form.
   A release is read from its wheel (the installed layout); a commit from GitHub,
   at the commit and its parent, with repo paths mapped onto the wheel's.
3. **Pick**: a release diff spans every change between two versions (dulwich
   1.2.5 changes 25 functions), so the candidates are narrowed by what links them
   to this CVE: changed by a fix commit linked from the advisory, then named in
   the advisory text. A function whose change only adds a check that raises
   (`if ...: raise`) is a check-only fix; rule 4 maps it to the functions it calls
   that it protects, which are proposed as well and flagged.
4. **Output** with provenance (`by: auto`, the fix and the signals per entry)
   and `needs_human` with the reason whenever the pick is not clear-cut.

Step 2 of #146 (the library frames on the call stack when the PoC's effect
happens) is not here yet: it needs a record in V_dyn and will be a second source.
With `upstream_fix: none` there is no diff, so this module proposes nothing and
says so.

`vexds seed vulnerable-functions SEED_DIR...` prints the proposal per seed and,
with `--check`, compares it with the seed's hand-filled list (#146 step 5).
"""

from __future__ import annotations

import argparse
import ast
import copy
import difflib
import hashlib
import io
import json
import re
import sys
import zipfile
from dataclasses import asdict, dataclass, field
from itertools import zip_longest
from pathlib import Path

from .classify import _RULES
from .sources import CACHE_DIR, _get, _get_json

_SRC_CACHE = CACHE_DIR / "fix-sources"
_SHA = re.compile(r"^[0-9a-f]{7,40}$")
_COMMIT_URL = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{7,40})")


_SKIP_DIRS = {"test", "tests", "doc", "docs", "example", "examples"}


def is_test_path(path: str) -> bool:
    """Test, doc and example files, by directory and test-file name, so a
    module such as `jinja2/tests.py` or `pkg/attestation.py` is still read.
    (Stricter than `fixcommit.is_test_path`, which the harvester's commit
    scoring uses and which matches "test" anywhere in the path.)"""
    *dirs, base = path.lower().split("/")
    return (any(d in _SKIP_DIRS for d in dirs) or base == "conftest.py"
            or (base.startswith("test_") and base.endswith(".py")) or base.endswith("_test.py"))


# ------------------------------------------------------------------ fetching code

def _cached(key: str, fetch):
    cf = _SRC_CACHE / (hashlib.sha1(key.encode()).hexdigest() + ".json")
    if cf.exists():
        return json.loads(cf.read_text())
    files = fetch()
    if files:                                    # only a successful fetch is cached (not {} or None)
        try:
            _SRC_CACHE.mkdir(parents=True, exist_ok=True)
            cf.write_text(json.dumps(files))
        except OSError:
            pass
    return files


def release_files(name: str, version: str) -> dict[str, str]:
    """The .py files of a PyPI release as installed: from a wheel (pure-Python
    first), so paths are site-packages paths (`owlmixin/util.py`). {} when the
    release or its wheel cannot be had."""
    def fetch() -> dict[str, str]:
        info = _get_json(f"https://pypi.org/pypi/{name}/{version}/json") or {}
        wheels = [u for u in info.get("urls", []) if u.get("filename", "").endswith(".whl")]
        wheels.sort(key=lambda u: ("-none-any" not in u["filename"], "cp3" not in u["filename"]))
        for u in wheels:
            status, data = _get(u["url"])
            if status != 200 or not data:
                continue
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    out = {}
                    for n in z.namelist():
                        if not n.endswith(".py") or ".dist-info/" in n.split("/", 1)[0] + "/":
                            continue
                        top, _, rest = n.partition("/")
                        if top.endswith(".data"):
                            # purelib/platlib install into site-packages; scripts, data, headers do not
                            scheme, _, inst = rest.partition("/")
                            if scheme not in ("purelib", "platlib"):
                                continue
                            n_inst = inst
                        else:
                            n_inst = n
                        out[n_inst] = z.read(n).decode(errors="replace")
                    return out
            except (zipfile.BadZipFile, OSError):
                continue
        return {}
    return _cached(f"wheel2|{name}|{version}", fetch)


def wheel_programs(name: str, version: str) -> list[str]:
    """The programs a release's wheel installs (`<pkg>.data/scripts/`). Read only when the
    wheel holds no .py: a compiled tool packaged for pip (shamefile ships one Rust binary)
    has no Python API for a consumer to call. [] when there is no wheel or no program."""
    def fetch() -> list[str]:
        info = _get_json(f"https://pypi.org/pypi/{name}/{version}/json") or {}
        for u in [u for u in info.get("urls", []) if u.get("filename", "").endswith(".whl")]:
            status, data = _get(u["url"])
            if status != 200 or not data:
                continue
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    parts = [n.split("/", 2) for n in z.namelist()]
            except (zipfile.BadZipFile, OSError):
                continue
            return sorted(p[2] for p in parts
                          if len(p) == 3 and p[0].endswith(".data") and p[1] == "scripts" and p[2])
        return []
    return _cached(f"wheelprog|{name}|{version}", fetch)


def _commit_meta(owner: str, repo: str, sha: str) -> dict:
    """A GitHub commit's full sha, first parent and changed files (path, status,
    previous path). {} when GitHub cannot be read."""
    def fetch_meta() -> dict:
        # GitHub pages the changed files (100 a page here, 3000 at most): read them all;
        # a commit whose list cannot be read in full counts as unread
        files: list[dict] = []
        meta = {}
        for page in range(1, _MAX_FILE_PAGES + 1):
            meta = _get_json(f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}"
                             f"?per_page={_FILES_PER_PAGE}&page={page}") or {}
            if not meta.get("parents"):
                return {}
            got = meta.get("files", [])
            files += got
            if len(got) < _FILES_PER_PAGE:
                break
        else:
            return {}
        return {"sha": meta["sha"], "parent": meta["parents"][0]["sha"],
                "files": [{"path": f["filename"], "status": f.get("status", "modified"),
                           "previous": f.get("previous_filename")} for f in files]}
    return _cached(f"ghmeta3|{owner}/{repo}|{sha}", fetch_meta)


_FILES_PER_PAGE, _MAX_FILE_PAGES = 100, 30


_COMPILED = (".pyx", ".pxd", ".pxi", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs")


def compiled_sources(owner: str, repo: str, sha: str) -> list[str]:
    """The non-Python sources (Cython, C, C++, Rust) a GitHub commit changes:
    the diff does not read them and VCNP cannot stub what they build."""
    return [f["path"] for f in _commit_meta(owner, repo, sha).get("files", [])
            if f["path"].endswith(_COMPILED) and not is_test_path(f["path"])]


def commit_files(owner: str, repo: str, sha: str) -> tuple[dict[str, str], dict[str, str]] | None:
    """(before, after): the non-test .py files a GitHub commit changes, at its
    first parent and at the commit, keyed by the path at the parent (a renamed
    file keeps its affected-version name, the one installed). None when GitHub
    cannot be read, or when a file that should exist could not be downloaded: a
    partial pair would make changed functions look added or removed."""
    meta = _commit_meta(owner, repo, sha)
    if not meta:
        return None
    full, parent = meta["sha"], meta["parent"]
    files = [f for f in meta["files"] if f["path"].endswith(".py") and not is_test_path(f["path"])]

    def at(ref: str, before: bool):
        def fetch() -> dict[str, str] | None:
            out = {}
            for f in files:
                p = (f["previous"] or f["path"]) if before else f["path"]
                absent_ok = f["status"] == ("added" if before else "removed")
                status, data = _get(f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{p}")
                if status == 200 and data is not None:
                    out[f["previous"] or f["path"]] = data.decode(errors="replace")
                elif not (absent_ok and status == 404):
                    return None              # incomplete: not cached, so a rerun fetches again
            return out
        side = "before" if before else "after"
        return _cached(f"gh3|{owner}/{repo}|{ref}|{side}|{json.dumps(files, sort_keys=True)}", fetch)
    before, after = at(parent, True), at(full, False)
    if before is None or after is None:
        return None
    return before, after


def map_paths(files: dict[str, str], installed: list[str]) -> dict[str, str]:
    """Repo paths -> installed paths: the longest installed path that a repo path
    ends with (`src/copier/_main.py` -> `copier/_main.py`). Unmatched paths stay."""
    out = {}
    for p, text in files.items():
        best = max((q for q in installed if p == q or p.endswith("/" + q)), key=len, default=p)
        out[best] = text
    return out


# ------------------------------------------------------------------ the AST diff

def _defs(src: str) -> dict[str, list[ast.AST]] | None:
    """qualname -> its def nodes in source order, for every function and method
    (nested defs as `outer.inner`, as the seed lists write them). A name can
    have several: `@overload` stubs and the implementation, a property's getter
    and setter, defs under `if`/`else`. None when the file does not parse."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError):
        return None
    out: dict[str, list[ast.AST]] = {}

    def walk(node, prefix):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                q = prefix + ch.name
                out.setdefault(q, []).append(ch)
                walk(ch, q + ".")
            elif isinstance(ch, ast.ClassDef):
                walk(ch, prefix + ch.name + ".")
            elif not isinstance(ch, (ast.expr,)):
                walk(ch, prefix)               # defs under if/try at module or class level
    walk(tree, "")
    return out


_DOC_OWNERS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)


def _strip_doc(node: ast.AST) -> ast.AST:
    """A copy of `node` without docstrings, its own and those of every def and
    class inside it."""
    node = copy.deepcopy(node)
    for n in ast.walk(node):
        body = getattr(n, "body", None)
        if isinstance(n, _DOC_OWNERS) and body and isinstance(body[0], ast.Expr) \
                and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
            n.body = body[1:]
    return node


def _dump(node: ast.AST) -> str:
    return ast.dump(_strip_doc(node), include_attributes=False)


def _code(node: ast.AST) -> str:
    """The def's code without position info and without docstrings (nested
    ones too), so a reformat or a docstring edit is not a change."""
    return _dump(node)


def _lines(src: str, node: ast.AST) -> list[str]:
    """The def's own code lines, comments and blank lines dropped."""
    seg = src.splitlines()[node.lineno - 1:node.end_lineno]
    return [ln.strip() for ln in seg if ln.strip() and not ln.strip().startswith("#")]


def _diff_lines(old_src: str, old: ast.AST, new_src: str, new: ast.AST) -> tuple[list[str], list[str]]:
    """(removed, added) code lines of one def."""
    diff = list(difflib.ndiff(_lines(old_src, old), _lines(new_src, new)))
    return [d[2:] for d in diff if d.startswith("- ")], [d[2:] for d in diff if d.startswith("+ ")]


_BLOCKS = ("body", "orelse", "finalbody")


def _header(st: ast.AST) -> str:
    """A statement without its blocks (`if x:` without its body and else)."""
    c = copy.copy(st)
    for f in _BLOCKS + ("handlers",):
        if hasattr(c, f):
            setattr(c, f, [])
    return _dump(c)


def _insertions(a: list[ast.stmt], b: list[ast.stmt]) -> list[tuple[ast.stmt, list[ast.stmt], int]] | None:
    """The statements `b` adds to `a`, as (statement, its block, its index),
    matched by position on docstring-free ASTs (formatting and docstring edits
    do not count, and a statement that repeats an existing one is still new).
    None when `b` also removes or changes a statement of `a`."""
    out = []
    ops = difflib.SequenceMatcher(None, [_dump(s) for s in a], [_dump(s) for s in b], autojunk=False)
    for tag, i1, i2, j1, j2 in ops.get_opcodes():
        if tag == "equal":
            continue
        if tag == "insert":
            out += [(b[j], b, j) for j in range(j1, j2)]
            continue
        if tag != "replace" or i2 - i1 > j2 - j1:
            return None
        # each old statement pairs, in order, with a new one of the same kind and
        # header (code added inside it); the new ones left over are added
        matched, i = [], i1
        for j in range(j1, j2):
            if i < i2 and type(a[i]) is type(b[j]) and _header(a[i]) == _header(b[j]):
                matched.append((a[i], b[j]))
                i += 1
            else:
                out.append((b[j], b, j))
        if i < i2:
            return None
        for x, y in matched:
            hx, hy = getattr(x, "handlers", None) or [], getattr(y, "handlers", None) or []
            if len(hx) != len(hy) or any(_header(p) != _header(q) for p, q in zip(hx, hy)):
                return None
            pairs = [(getattr(x, f, None) or [], getattr(y, f, None) or []) for f in _BLOCKS]
            for p, q in pairs + [(p.body, q.body) for p, q in zip(hx, hy)]:
                r = _insertions(p, q)
                if r is None:
                    return None
                out += r
    return out


def _guarded(old: ast.AST, new: ast.AST) -> tuple[ast.stmt, list[ast.stmt]] | None:
    """For a fix that only adds a check (rule 4): (the guard, the statements it
    guards). The change must only add statements, one of them holding a
    `raise`; that one is the guard (an `if` or the `raise`), and what it guards
    is the statements after it in the same block. None when the change is not
    of that kind."""
    old, new = _strip_doc(old), _strip_doc(new)
    if _header(old) != _header(new):
        return None
    for st, block, j in _insertions(old.body, new.body) or []:
        if any(isinstance(n, ast.Raise) for n in ast.walk(st)):
            return st, block[j + 1:]
    return None


def _checked_attrs(guard: ast.stmt, fn: ast.AST) -> list[str]:
    """The `self` attributes a guard checks: read in its test, or assigned from
    a local the test depends on (`scheme = urlparse(uri)...; if scheme ...:
    raise` then `self.uri = uri` -> `uri`)."""
    test = guard.test if isinstance(guard, ast.If) else guard
    names = {n.id for n in ast.walk(test) if isinstance(n, ast.Name)}
    attrs = {n.attr for n in ast.walk(test) if isinstance(n, ast.Attribute)
             and isinstance(n.value, ast.Name) and n.value.id == "self"}
    assigns = [(n.targets if isinstance(n, ast.Assign) else [n.target], n.value)
               for n in ast.walk(fn) if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None]
    grew = True
    while grew:                                     # the locals the test depends on
        grew = False
        for targets, value in assigns:
            if {t.id for t in targets if isinstance(t, ast.Name)} & names:
                more = {n.id for n in ast.walk(value) if isinstance(n, ast.Name)} - names
                if more:
                    names |= more
                    grew = True
    for targets, value in assigns:
        if {n.id for n in ast.walk(value) if isinstance(n, ast.Name)} & names:
            attrs |= {t.attr for t in targets if isinstance(t, ast.Attribute)
                      and isinstance(t.value, ast.Name) and t.value.id == "self"}
    return sorted(attrs)


def _readers(attrs: list[str], qualname: str, defs: dict[str, list[ast.AST]]) -> list[str]:
    """The other methods of the def's class that read any of `self.<attrs>`."""
    if "." not in qualname or not attrs:
        return []
    cls = qualname.rsplit(".", 1)[0] + "."
    return [q for q, nodes in defs.items()
            if q.startswith(cls) and q != qualname and "." not in q[len(cls):]
            and any(isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "self"
                    and n.attr in attrs and isinstance(n.ctx, ast.Load)
                    for node in nodes for n in ast.walk(node))]


def _callees(nodes: list[ast.AST], qualname: str, defs: dict[str, list[ast.AST]]) -> list[str]:
    """Functions of the same file called in `nodes`: `self.m(...)` / `cls.m(...)`
    as methods of the def's own class, `f(...)` as module-level defs. In source order."""
    cls = qualname.rsplit(".", 1)[0] + "." if "." in qualname else ""
    out = []
    calls = [n for node in nodes for n in ast.walk(node) if isinstance(n, ast.Call)]
    for n in sorted(calls, key=lambda n: (n.lineno, n.col_offset)):
        f = n.func
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in ("self", "cls"):
            q = cls + f.attr
        elif isinstance(f, ast.Name):
            q = f.id
        else:
            continue
        if q in defs and q != qualname and q not in out:
            out.append(q)
    return out


def _loose_statements(src: str) -> list[ast.stmt]:
    """Module- and class-level statements that are not defs: registrations,
    tables, assignments. (A fix can live here alone: PyYAML 5.4 fixes
    CVE-2020-14343 by removing FullConstructor's registrations of
    construct_python_object and friends, and changes none of their bodies.)"""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError):
        return []
    out = []
    for st in tree.body:
        if isinstance(st, ast.ClassDef):
            out.extend(x for x in st.body if not isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))
        elif not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Import, ast.ImportFrom)):
            out.append(st)
    return out


def _referenced(old_src: str, new_src: str, defs: dict[str, list[ast.AST]]) -> dict[str, list[str]]:
    """Defs of the old file that its module- or class-level code refers to in a
    statement the fix removes or changes (`Name.attr` or `name`), in order, each
    with the lines of those statements (for the class keywords: the removed
    `add_constructor(..., construct_python_object)` is the security change)."""
    new = {ast.dump(st, include_attributes=False) for st in _loose_statements(new_src)}
    out: dict[str, list[str]] = {}
    for st in _loose_statements(old_src):
        if ast.dump(st, include_attributes=False) in new:
            continue
        for n in ast.walk(st):
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
                q = f"{n.value.id}.{n.attr}"
            elif isinstance(n, ast.Name):
                q = n.id
            else:
                continue
            if q in defs:
                lines = out.setdefault(q, [])
                lines += [ln for ln in _lines(old_src, st) if ln not in lines]
    return out


@dataclass
class Change:
    path: str
    qualname: str
    kind: str                     # changed | added | removed | referenced (see diff_functions) | protected
    check_only: bool = False
    protects: list[str] = field(default_factory=list)   # callees, when check_only
    via: list[str] = field(default_factory=list)   # self attributes the check guards, when protects are their readers
    in_fix_commit: bool = False
    named_in_advisory: bool = False
    touches_class: bool = False   # changed lines match the CVE class's keywords (classify._RULES)
    lines: list[str] = field(default_factory=list, repr=False)   # removed and added code lines

    @property
    def entry(self) -> dict[str, str]:
        return {self.path: self.qualname}


def diff_functions(old: dict[str, str], new: dict[str, str],
                   unparsed: list[str] | None = None) -> list[Change]:
    """Every function whose code differs between two trees of .py files (test,
    doc and example files dropped), in file then source order. A file that does
    not parse on either side is not compared (it would make every function look
    removed or added); its path goes to `unparsed`."""
    out: list[Change] = []
    for path in sorted(set(old) | set(new)):
        if not path.endswith(".py") or is_test_path(path) or old.get(path) == new.get(path):
            continue
        a_src, b_src = old.get(path, ""), new.get(path, "")
        a, b = _defs(a_src), _defs(b_src)
        if a is None or b is None:
            if unparsed is not None:
                unparsed.append(path)
            continue
        for q, nodes in a.items():
            if q not in b:     # its old lines, so the class keywords can match a deleted function
                out.append(Change(path, q, "removed", lines=[ln for n in nodes for ln in _lines(a_src, n)]))
                continue
            # every def under this name, paired in source order (overloads, getter/setter)
            pairs = [(x, y) for x, y in zip_longest(nodes, b[q])
                     if x is None or y is None or _code(x) != _code(y)]
            if not pairs:
                continue
            lines: list[str] = []
            for x, y in pairs:
                if x is not None and y is not None:
                    removed, added = _diff_lines(a_src, x, b_src, y)
                    lines += removed + added
                else:
                    lines += _lines(a_src, x) if x is not None else _lines(b_src, y)
            c = Change(path, q, "changed", lines=lines)
            if len(pairs) == 1 and None not in pairs[0]:
                g = _guarded(*pairs[0])
                if g is not None:
                    guard, after = g
                    c.check_only = True
                    c.protects = [x for x in _callees(after, q, b) if x in a]
                    if not c.protects:
                        # a check that calls nothing after it (a constructor validating an
                        # argument): the methods that read what it checks
                        c.via = _checked_attrs(guard, pairs[0][1])
                        c.protects = [x for x in _readers(c.via, q, b) if x in a]
                        if not c.protects:
                            c.via = []
            out.append(c)
        out.extend(Change(path, q, "added") for q in b if q not in a)
        listed = {c.qualname for c in out if c.path == path}
        out.extend(Change(path, q, "referenced", lines=lines)
                   for q, lines in _referenced(a_src, b_src, a).items() if q not in listed)
    # A nested def is part of its enclosing def's code: when that one is listed,
    # its stub covers the nested one too.
    named = {(c.path, c.qualname) for c in out}
    return [c for c in out if not any((c.path, c.qualname[:i]) in named
                                      for i in range(len(c.qualname)) if c.qualname[i] == ".")]


# ------------------------------------------------------------------ the proposal

@dataclass
class Proposal:
    seed_id: str
    upstream_fix: str | None
    upstream_fix_from: str
    vulnerable_functions: list[dict[str, str]]
    candidates: list[Change]
    why: str
    needs_human: str | None = None
    root_cause: dict | None = None       # rootcause.judge's labels, with --judge (chain redesign step 2)

    def as_dict(self) -> dict:
        d = asdict(self)
        d["candidates"] = [{k: v for k, v in asdict(c).items() if k != "lines"} for c in self.candidates]
        return d


def _named(text: str, qualname: str) -> bool:
    """The advisory names the function. A plain lowercase word (`load`,
    `target`) counts only when written as code: `name`, name(, .name. A
    constructor is named by its class (`PyJWKClient` for `PyJWKClient.__init__`)."""
    parts = qualname.split(".")
    name = parts[-2] if parts[-1] == "__init__" and len(parts) > 1 else parts[-1]
    if len(name) < 3 or name.startswith("__"):
        return False
    n = re.escape(name)
    if re.fullmatch(r"[a-z]+", name):
        return re.search(rf"`{n}`|(?<![\w]){n}\(|\.{n}\b", text) is not None
    return re.search(rf"(?<![\w]){n}\b", text) is not None


def _class_patterns(cwes: list[str]) -> list[str]:
    """The harvester's keyword rules (classify._RULES) for the seed's CWEs."""
    return [pat for pat, _cat, cwe in _RULES if cwe in cwes]


def _pick(cands: list[Change]) -> tuple[list[Change], str, str | None]:
    """The proposed entries, why, and why a human must look (None when clear)."""
    live = [c for c in cands if c.kind != "added"]       # an added def did not exist in the affected version
    if not live:
        return [], "the fix changes no function that exists in the affected version", \
            "no candidate: the fix only adds code (or the diff could not be read)"
    for label, sel in (("changed by a fix commit linked from the advisory", lambda c: c.in_fix_commit),
                       ("named in the advisory", lambda c: c.named_in_advisory)):
        hit = [c for c in live if sel(c)]
        if hit:
            break
    else:
        hit, label = live, "every function the fix changes"
    if len(hit) > 1 and 0 < sum(c.touches_class for c in hit) < len(hit):
        hit = [c for c in hit if c.touches_class]
        label += ", whose changed lines match the CVE class"
    picked: list[Change] = []
    for c in hit:
        if c.check_only and c.protects:
            picked.extend(Change(c.path, q, "protected", in_fix_commit=c.in_fix_commit) for q in c.protects)
        else:
            picked.append(c)
    flags = []
    if label == "every function the fix changes":
        flags.append(f"nothing links the {len(live)} changed function(s) to this CVE "
                     "(no linked fix commit changes them, the advisory names none)")
    elif label.startswith("every function") and len(live) > 1:
        flags.append("only the CVE class's keywords single these out of the "
                     f"{len(live)} changed functions")
    if len(hit) > 3:
        flags.append(f"{len(hit)} functions {label}: pick the security change")
    for c in hit:
        if c.check_only and c.via:
            attrs = ", ".join(f"self.{x}" for x in c.via)
            flags.append(f"check-only fix in {c.qualname}: the check guards {attrs}, so the list is "
                         "the methods that read it (rule 4); confirm which runs the harmful operation")
    if any(c.check_only and c.protects and not c.via for c in hit):
        flags.append("check-only fix: the list is what the function calls after the added check "
                     "(rule 4); confirm those run the harmful operation")
    if any(c.check_only and not c.protects for c in hit):
        flags.append("check-only fix that calls nothing after its check: name the function that "
                     "uses what the check guards (rule 4)")
    return picked, label, ("; ".join(flags) or None)


def _unresolved(entries: list[dict[str, str]], files: dict[str, str]) -> list[str]:
    """Entries that VCNP (`verify.vcnp.find_def`: module and class bodies only)
    cannot find in the affected release's files."""
    from vexds.verify.vcnp import find_def
    out = []
    for e in entries:
        for path, q in e.items():
            try:
                ok = path in files and find_def(ast.parse(files[path]), q) is not None
            except (SyntaxError, ValueError):
                continue                       # reported as unparsed
            if not ok:
                out.append(f"{path}: {q}")
    return out


def _commit_from(searched, sha: str) -> str:
    f = next((f for f in (searched.found if searched else []) if f.used and f.url.endswith(sha)), None)
    return f"fix commit found in the repository ({f.how}: {f.evidence})" if f else "fix commit linked from the advisory"


def propose(seed: dict, advisory=None, judge: bool = False) -> Proposal:
    """The proposal for one seed (schema v2 dict). `advisory` is the harvester's
    MultiAdvisory for the seed's CVE (aggregate() is called when it is None). With
    `judge`, the LLM root-cause judge (rootcause.py) labels the candidates too; the
    rule-based `vulnerable_functions` is not changed by it."""
    lib, adv = seed.get("library", {}), seed.get("advisory", {})
    seed_id = seed.get("seed_id", "?")
    name = lib.get("purl", "").split("/")[-1]
    affected = lib.get("affected_version")
    if advisory is None:
        from .sources import aggregate
        advisory = aggregate(adv["id"], use_cache=True)
    searched = None
    if advisory is not None:
        from . import fixsearch
        searched = fixsearch.augment(advisory, affected)         # only when the advisories link none
    text = "\n".join([adv.get("description") or "", advisory.merged_text if advisory else ""])
    commits = [m.groups() for u in (advisory.fix_commits if advisory else []) if (m := _COMMIT_URL.match(u))]

    # 1. the fix
    up, up_from = lib.get("upstream_fix"), "the seed's library.upstream_fix"
    if up is None:
        fixed = (advisory.fixed if advisory else None) or lib.get("fixed_version")
        if fixed:
            up, up_from = fixed, "first fixed release (the advisories, else the seed's fixed_version)"
        elif commits:
            up, up_from = f"commit {commits[0][2][:10]}", _commit_from(searched, commits[0][2])
        else:
            up, up_from = "none", "no fixed release and no fix commit in the advisories"
    if up == "none":
        return Proposal(seed_id, up, up_from, [], [], "no upstream fix, so no diff",
                        "no upstream fix: name the def that holds the dangerous line (advisory, code, "
                        "or the effect's call stack once #146 step 2 lands)")

    # 2. candidates
    affected_files = release_files(name, affected) if affected else {}
    installed = list(affected_files)
    commit_changed: set[tuple[str, str]] = set()
    unread, unparsed, unmapped, compiled = [], [], set(), {}
    inst = set(installed)

    def mapped(pair):
        # repo paths -> installed paths; a path the affected wheel does not have
        # (setup.py, scripts, a helper outside the package) cannot be a VCNP target
        out = []
        for t in pair:
            m_ = map_paths(t, installed)
            unmapped.update(p for p in m_ if p not in inst)
            out.append({p: x for p, x in m_.items() if p in inst})
        return out

    for owner, repo, sha in commits:
        pair = commit_files(owner, repo, sha)
        if not pair:
            unread.append(sha[:10])
        if pair:
            if cs := compiled_sources(owner, repo, sha):
                compiled[sha[:10]] = cs
            before, after = (map_paths(t, installed) for t in pair)
            commit_changed |= {(c.path, c.qualname) for c in diff_functions(before, after, unparsed)}
    m = re.fullmatch(r"commit ([0-9a-f]{7,40})", up)
    if m:
        if not installed:
            # without the affected wheel, repo paths (`src/pkg/m.py`) cannot be
            # mapped to the installed paths VCNP reads
            return Proposal(seed_id, up, up_from, [], [], "the affected release could not be read",
                            f"could not read a wheel of {name} {affected or '(no affected_version)'} "
                            "from PyPI, so the fix commit's paths cannot be mapped to installed paths "
                            "(not released as a wheel, or the fetch failed: rerun)")
        hit = [(o, r, s) for o, r, s in commits if s.startswith(m.group(1)) or m.group(1).startswith(s)]
        repo = hit[0] if hit else None
        pair = commit_files(repo[0], repo[1], m.group(1)) if repo else None
        if not pair:
            return Proposal(seed_id, up, up_from, [], [], "the fix commit could not be read",
                            f"fix commit {m.group(1)} not found among the advisory's fix commits on GitHub")
        if cs := compiled_sources(repo[0], repo[1], m.group(1)):
            compiled[m.group(1)[:10]] = cs
        old, new = mapped(pair)
    else:
        if not affected:
            return Proposal(seed_id, up, up_from, [], [], "no affected version", "seed has no affected_version")
        old, new = affected_files, release_files(name, up)
        from_commit = False
        if old and not new and commits and lib.get("upstream_fix") is None:
            # the advisories' fixed release is not on PyPI: read the fix commits instead
            old, new = {}, {}
            missing = up
            for owner, repo, sha in commits:
                pair = commit_files(owner, repo, sha)
                if pair and diff_functions(*mapped(pair)):
                    old, new = mapped(pair)
                    up = f"commit {sha[:10]}"
                    up_from = f"fix commit linked from the advisory ({name} {missing} is not on PyPI)"
                    from_commit = True      # a commit that deletes a module leaves one side empty
                    break
            if not from_commit:
                return Proposal(seed_id, up, up_from, [], [], "a release could not be read",
                                f"{name} {missing} is not on PyPI and no linked fix commit could be "
                                "read with a change (rerun with GITHUB_TOKEN)")
        if not from_commit and (not old or not new):
            return Proposal(seed_id, up, up_from, [], [], "a release could not be read",
                            f"could not read a wheel of {name} {affected if not old else up} from PyPI "
                            "(not released as a wheel, or the fetch failed: rerun)")
    cands = diff_functions(old, new, unparsed)
    pats =_class_patterns(list(adv.get("cwe") or []) + (advisory.cwe_ids if advisory else []))
    for c in cands:
        c.in_fix_commit = (c.path, c.qualname) in commit_changed
        c.named_in_advisory = _named(text, c.qualname)
        c.touches_class = any(re.search(p, ln.lower()) for p in pats for ln in c.lines)

    # 3. pick
    picked, why, flag = _pick(cands)
    if unread:
        more = (f"fix commit(s) {', '.join(unread)} could not be read from GitHub (rate limit? "
                "set GITHUB_TOKEN and rerun), so they did not narrow the list")
        flag = f"{flag}; {more}" if flag else more
    if failed := list(getattr(advisory, "fetch_failures", None) or []):
        more = (f"advisory source(s) {', '.join(failed)} could not be reached, so a fix commit or "
                "fixed release they list may be missing: rerun")
        flag = f"{flag}; {more}" if flag else more
    if missing_defs := _unresolved([c.entry for c in picked], affected_files):
        more = (f"{', '.join(missing_defs)} not found where VCNP looks in {name} {affected} "
                "(module or class level): defined under if/try, nested in a function, or not in "
                "this version; name the def by hand")
        flag = f"{flag}; {more}" if flag else more
    if unparsed:
        more = (f"{', '.join(sorted(set(unparsed)))} did not parse (Python syntax this interpreter "
                "does not read), so its functions were not compared")
        flag = f"{flag}; {more}" if flag else more
    if compiled:
        more = "; ".join(f"fix commit {k} changes compiled sources ({', '.join(v[:3])}"
                         f"{', ...' if len(v) > 3 else ''})" for k, v in compiled.items())
        more += (": the diff reads only .py files, so a fix there is not among the candidates, "
                 "and VCNP cannot stub compiled code")
        flag = f"{flag}; {more}" if flag else more
    if up.startswith("commit ") and not cands and unmapped:
        more = (f"the fix commit changes only files the affected wheel does not install "
                f"({', '.join(sorted(unmapped)[:3])})")
        flag = f"{flag}; {more}" if flag else more
    if up.startswith("commit ") and len(commits) > 1 and lib.get("upstream_fix") is None:
        more = f"the advisory links {len(commits)} fix commits; this read {up}: check the others"
        flag = f"{flag}; {more}" if flag else more
    rc = None
    if judge:
        from . import rootcause
        cwes = list(dict.fromkeys(list(adv.get("cwe") or []) + (advisory.cwe_ids if advisory else [])))
        rc = rootcause.judge(adv.get("id") or seed_id, cwes, text, cands, old, new).as_dict()
    return Proposal(seed_id, up, up_from, [c.entry for c in picked], cands, why, flag, rc)


# ------------------------------------------------------------------ CLI

def _load_seed(path: Path) -> dict:
    import yaml
    f = path / "seed.yaml" if path.is_dir() else path
    return yaml.safe_load(f.read_text())


def _hand_list(seed: dict) -> list[dict[str, str]]:
    return list((seed.get("sink") or {}).get("vulnerable_functions") or [])


def _key(entries) -> set[tuple[str, str]]:
    """(path, qualname) pairs from either spelling the seed schema accepts
    (spec.models.LibraryFunction): `{path: qualname}` or `{file: ..., function: ...}`."""
    out = set()
    for e in entries:
        if "file" in e and "function" in e:
            out.add((e["file"], e["function"]))
        else:
            out.update(e.items())
    return out


def check(seed: dict, prop: Proposal) -> dict:
    """Agreement with the seed's hand-filled list (#146 step 5)."""
    hand, auto = _key(_hand_list(seed)), _key(prop.vulnerable_functions)
    cand = _key(c.entry for c in prop.candidates) | _key(
        {c.path: q} for c in prop.candidates for q in c.protects)
    hand_up = (seed.get("library") or {}).get("upstream_fix")
    return {
        "seed_id": prop.seed_id,
        "cve": (seed.get("advisory") or {}).get("id"),
        "hand": sorted(f"{p}: {q}" for p, q in hand),
        "auto": sorted(f"{p}: {q}" for p, q in auto),
        "same_list": hand == auto,
        "hand_in_candidates": sorted(f"{p}: {q}" for p, q in hand & cand),
        "hand_missed": sorted(f"{p}: {q}" for p, q in hand - cand),
        "extra": sorted(f"{p}: {q}" for p, q in auto - hand),
        "upstream_fix": {"hand": hand_up, "auto": prop.upstream_fix},
        "needs_human": prop.needs_human,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vexds seed vulnerable-functions",
        description="Propose sink.vulnerable_functions and library.upstream_fix from the upstream "
                    "fix (AST diff of the affected and fixed code), with provenance (#146).")
    ap.add_argument("seeds", nargs="+", type=Path, help="seed directories (or seed.yaml files)")
    ap.add_argument("--check", action="store_true",
                    help="compare with each seed's hand-filled list and upstream_fix; "
                         "the seed's own upstream_fix is ignored when proposing")
    ap.add_argument("--json", action="store_true", help="one JSON object per seed")
    ap.add_argument("--judge", action="store_true",
                    help="also ask the LLM root-cause judge to label each changed function root cause / "
                         "supporting fix / incidental (needs the harvester's LLM backend in .env)")
    a = ap.parse_args(argv)
    rows = []
    for p in a.seeds:
        seed = _load_seed(p)
        if a.check:
            seed = {**seed, "library": {k: v for k, v in (seed.get("library") or {}).items()
                                        if k != "upstream_fix"}}
        prop = propose(seed, judge=a.judge)
        if a.check:
            row = check(_load_seed(p), prop)
            rows.append(row)
            if a.json:
                print(json.dumps(row))
            continue
        if a.json:
            print(json.dumps(prop.as_dict()))
            continue
        print(f"{prop.seed_id}\n  upstream_fix: {prop.upstream_fix}   ({prop.upstream_fix_from})")
        print(f"  vulnerable_functions ({prop.why}):")
        for e in prop.vulnerable_functions:
            for path, q in e.items():
                print(f"  - {path}: {q}")
        if prop.needs_human:
            print(f"  needs_human: {prop.needs_human}")
        print(f"  candidates: {len(prop.candidates)} functions changed by the fix")
        if (rc := prop.root_cause) is not None:
            if rc["error"]:
                print(f"  root cause (judge): not run: {rc['error']}")
            else:
                print(f"  root cause (judge, {rc['model']}, {rc['shown']} of {rc['live']} shown: {rc['pool_from']}):"
                      + ("  none (abstained)" if rc["abstained"] else ""))
                for e in rc["functions"]:
                    for path, q in e.items():
                        print(f"  - {path}: {q}")
                print(f"    why: {rc['why']}")
    if a.check and not a.json:
        for r in rows:
            mark = ("nolist" if not r["hand"] else "same" if r["same_list"]
                    else "found" if not r["hand_missed"] else "MISSED")
            up = r["upstream_fix"]
            print(f"{mark:6} {r['seed_id']}\n       hand: {r['hand']}\n       auto: {r['auto']}"
                  + (f"\n       missed: {r['hand_missed']}" if r["hand_missed"] else "")
                  + f"\n       upstream_fix hand={up['hand']} auto={up['auto']}"
                  + (f"\n       needs_human: {r['needs_human']}" if r["needs_human"] else ""))
        # only seeds with a hand list are compared: an empty list would count as found
        # (and an empty proposal as the same list)
        listed = [r for r in rows if r["hand"]]
        same = sum(r["same_list"] for r in listed)
        found = sum(not r["hand_missed"] for r in listed)
        # seeds of one CVE (several apps on one library bug) share one diff: count CVEs too;
        # a CVE counts when all its seeds do
        cves: dict[str, list[dict]] = {}
        for r in listed:
            cves.setdefault(r["cve"] or r["seed_id"], []).append(r)
        c_same = sum(all(r["same_list"] for r in rs) for rs in cves.values())
        c_found = sum(all(not r["hand_missed"] for r in rs) for rs in cves.values())
        unlisted = len(rows) - len(listed)
        flagged = sum(bool(r["needs_human"]) for r in rows if not r["hand"])
        print(f"\n{len(listed)} seeds with a hand list: same list {same}, hand list within the candidates {found}"
              f"\n{len(cves)} CVEs with a hand list: same list {c_same}, hand list within the candidates {c_found}"
              + (f"\n{unlisted} seeds with no hand list (not compared; {flagged} flagged)" if unlisted else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
