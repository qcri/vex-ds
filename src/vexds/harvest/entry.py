"""Chain step 4: from the root cause up to the entry points an app can call.

A reverse call graph over one release's own source (the installed .py files of its
wheel): from each root-cause function, walk the callers up to the public names that
reach it, with the call path and how sure each edge is. Static only; nothing imports
or runs the library. A missing path is not evidence of no path (registries, plugins,
callbacks, `getattr`): `entry_points()` says when it found none, and the fuzzing /
dynamic step decides then.

Edges
  call   a call the resolver is sure of: a def or class in scope or imported, `self.m()` /
         `cls.m()` / `super().m()` along the class hierarchy (and the subclasses' overrides,
         dynamic dispatch), `Class.m()`, `module.f()`
  name   `x.m()` on a receiver of unknown type: every method `m` in the release (only when
         few have that name)
  ref    a def used as a value (passed as a callback, stored in a table), not called here
  registry  a def stored in a table and called from it later: a module or class attribute
         that names it (or its dotted path as a string, fsspec's `known_implementations`),
         or a registrar method that stores its argument in an attribute (PyYAML's
         `add_multi_constructor` into `yaml_multi_constructors`); the edge goes from every
         function that reads that attribute

Public names: a def or class is public under every dotted name a user can import it by
(the modules with no `_` component, and what their `__init__` re-exports), and a
method under each public class that has it in its hierarchy (`LabelModel.load` for
`BaseLabeler.load`). A class's constructor is the class itself.
"""
from __future__ import annotations

import argparse
import ast
import heapq
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

COST = {"call": 1.0, "name": 2.0, "ref": 2.0, "registry": 2.0}
NAME_FANOUT = 6          # a `name` edge only when at most this many methods share the name
MAX_COST = 12.0
CTOR = ("__init__", "__new__", "__post_init__")
HTTP_DECOS = {"route", "get", "post", "put", "patch", "delete", "websocket", "api_route", "view"}
CLI_DECOS = {"command", "group", "callback"}
_SKIP_DIRS = ("tests/", "test/", "testing/", "docs/", "examples/", "benchmarks/")


@dataclass
class Def:
    id: str                  # "<module>:<qualname>", e.g. "copier._main:Worker.run_copy"
    path: str
    module: str
    qualname: str
    kind: str                # function | method | class | module
    cls: str | None = None   # owning class id, for methods
    decorators: list[str] = field(default_factory=list)
    node: ast.AST | None = field(default=None, repr=False)


@dataclass
class _Cls:
    id: str
    module: str
    node: ast.ClassDef
    bases: list[str] = field(default_factory=list)          # resolved class ids in the release
    methods: dict[str, str] = field(default_factory=dict)   # name -> def id


@dataclass
class Graph:
    defs: dict[str, Def] = field(default_factory=dict)
    classes: dict[str, _Cls] = field(default_factory=dict)
    callers: dict[str, list[tuple[str, str]]] = field(default_factory=dict)   # callee -> [(caller, edge)]
    modules: dict[str, dict[str, tuple]] = field(default_factory=dict)        # module -> name -> binding
    subclasses: dict[str, set[str]] = field(default_factory=dict)
    by_method: dict[str, list[str]] = field(default_factory=dict)
    paths: dict[str, str] = field(default_factory=dict)                       # module -> path
    main_guard: set[str] = field(default_factory=set)                         # modules with __main__
    stars: dict[str, list[str]] = field(default_factory=dict)                 # module -> `import *` sources
    tables: dict[str, set[str]] = field(default_factory=dict)                 # attribute name -> defs stored
    readers: dict[str, set[str]] = field(default_factory=dict)                # attribute name -> reading defs

    def add_edge(self, caller: str, callee: str, edge: str) -> None:
        lst = self.callers.setdefault(callee, [])
        if (caller, edge) not in lst and caller != callee:
            lst.append((caller, edge))


def module_name(path: str) -> str:
    parts = path[:-3].split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _dotted(expr: ast.AST) -> str | None:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        head = _dotted(expr.value)
        return f"{head}.{expr.attr}" if head else None
    if isinstance(expr, ast.Subscript):
        return _dotted(expr.value)
    if isinstance(expr, ast.Call):
        return _dotted(expr.func)
    return None


def _abs_module(cur: str, is_pkg: bool, level: int, mod: str | None) -> str:
    if not level:
        return mod or ""
    parts = cur.split(".") if cur else []
    base = parts if is_pkg else parts[:-1]
    base = base[: len(base) - (level - 1)] if level > 1 else base
    return ".".join([*base, mod] if mod else base)


# ------------------------------------------------------------------ building the graph

def build(files: dict[str, str]) -> Graph:
    g = Graph()
    trees: dict[str, tuple[ast.Module, str, bool]] = {}
    for path, src in files.items():
        if not path.endswith(".py") or any(f"/{d}" in f"/{path}" for d in _SKIP_DIRS):
            continue
        try:
            tree = ast.parse(src)
        except (SyntaxError, ValueError):
            continue
        mod = module_name(path)
        trees[mod] = (tree, path, path.endswith("__init__.py"))
        g.paths[mod] = path

    # pass 1: definitions and module bindings
    for mod, (tree, path, is_pkg) in trees.items():
        binds = g.modules.setdefault(mod, {})
        g.defs[f"{mod}:<module>"] = Def(f"{mod}:<module>", path, mod, "<module>", "module")
        for node in tree.body:
            if isinstance(node, ast.If) and _is_main_guard(node.test):
                g.main_guard.add(mod)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.names and node.names[0].name == "*":
                g.stars.setdefault(mod, []).append(_abs_module(mod, is_pkg, node.level, node.module))
            elif isinstance(node, ast.ImportFrom) and node.names:
                src = _abs_module(mod, is_pkg, node.level, node.module)
                for a in node.names:
                    binds.setdefault(a.asname or a.name, ("from", src, a.name))
            elif isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        binds.setdefault(a.asname, ("module", a.name))
                    else:
                        binds.setdefault(a.name.split(".")[0], ("module", a.name.split(".")[0]))

        def walk(body, prefix: str, owner: _Cls | None):
            for node in body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    q = prefix + node.name
                    did = f"{mod}:{q}"
                    g.defs[did] = Def(did, path, mod, q, "method" if owner else "function",
                                      owner.id if owner else None,
                                      [d for d in (_dotted(x) for x in node.decorator_list) if d], node)
                    if owner:
                        owner.methods.setdefault(node.name, did)
                        g.by_method.setdefault(node.name, []).append(did)
                    elif not prefix:
                        binds[node.name] = ("def", did)
                elif isinstance(node, ast.ClassDef):
                    q = prefix + node.name
                    cid = f"{mod}:{q}"
                    c = _Cls(cid, mod, node)
                    g.classes[cid] = c
                    g.defs[cid] = Def(cid, path, mod, q, "class",
                                      decorators=[d for d in (_dotted(x) for x in node.decorator_list) if d])
                    if not prefix:
                        binds[node.name] = ("def", cid)
                    walk(node.body, q + ".", c)
                elif isinstance(node, (ast.If, ast.Try, ast.With)):
                    for sub in ("body", "orelse", "finalbody"):
                        walk(getattr(node, sub, []) or [], prefix, owner)
                    for h in getattr(node, "handlers", []) or []:
                        walk(h.body, prefix, owner)

        walk(tree.body, "", None)

    # resolve class bases inside the release
    for c in g.classes.values():
        for b in c.node.bases:
            t = _resolve(g, c.module, _dotted(b) or "")
            if t and t in g.classes:
                c.bases.append(t)
                g.subclasses.setdefault(t, set()).add(c.id)

    # a module-level __getattr__ that forwards to another module re-exports it (copier: `_main`)
    for mod, (tree, _path, _pkg) in trees.items():
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "__getattr__":
                for n in ast.walk(node):
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "getattr" \
                            and n.args and isinstance(n.args[0], ast.Name):
                        b = _binding(g, mod, n.args[0].id)
                        if b and b[0] == "module":
                            g.stars.setdefault(mod, []).append(b[1])

    # pass 2: edges, then the tables
    for mod, (tree, _path, _pkg) in trees.items():
        _edges(g, mod, tree.body, "", None, f"{mod}:<module>")
    _registries(g, trees)
    return g


_STORE_METHODS = {"append", "add", "setdefault", "update", "insert", "register", "extend"}


def _stored_defs(g: Graph, mod: str, expr: ast.AST) -> set[str]:
    """Defs an expression names: references, or dotted-path strings (`"a.b.Class"`, `"a.b:f"`)."""
    out = set()
    for n in ast.walk(expr):
        if isinstance(n, (ast.Name, ast.Attribute)) and isinstance(getattr(n, "ctx", None), ast.Load):
            t = _resolve(g, mod, _dotted(n) or "")
            if t and not t.startswith("module:"):
                out.add(t)
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and 2 < len(n.value) < 200 \
                and " " not in n.value and (n.value.count(".") >= 1 or ":" in n.value):
            t = _resolve_path_string(g, n.value)
            if t:
                out.add(t)
    return out


def _resolve_path_string(g: Graph, text: str) -> str | None:
    text = text.replace(":", ".")
    parts = text.split(".")
    for i in range(len(parts) - 1, 0, -1):
        m = ".".join(parts[:i])
        if m in g.modules:
            t = _resolve(g, m, ".".join(parts[i:]))
            return t if t and not t.startswith("module:") else None
    return None


def _registries(g: Graph, trees) -> None:
    # registrars: a def that stores one of its parameters into `<x>.A[...]` / `<x>.A.append(...)`
    registrars: dict[str, list[tuple[str, int, bool]]] = {}         # def name -> [(attr, param index, method)]
    registrar_ids: set[str] = set()
    for did, d in list(g.defs.items()):
        if d.kind not in ("function", "method"):
            continue
        node = d.node
        if node is None:
            continue
        params = [a.arg for a in node.args.posonlyargs + node.args.args]
        for n in ast.walk(node):
            attr, val = None, None
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Subscript):
                tgt = n.targets[0].value
                attr = tgt.attr if isinstance(tgt, ast.Attribute) else (tgt.id if isinstance(tgt, ast.Name) else None)
                val = n.value
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _STORE_METHODS:
                tgt = n.func.value
                attr = tgt.attr if isinstance(tgt, ast.Attribute) else (tgt.id if isinstance(tgt, ast.Name) else None)
                val = n.args[-1] if n.args else None
            if attr and isinstance(val, ast.Name) and val.id in params:
                registrars.setdefault(node.name, []).append((attr, params.index(val.id), d.kind == "method"))
                registrar_ids.add(did)

    for mod, (tree, _path, _pkg) in trees.items():
        # tables: module- and class-level assignments that name defs
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) or isinstance(node, ast.Module):
                for st in node.body:
                    targets = st.targets if isinstance(st, ast.Assign) else \
                        [st.target] if isinstance(st, ast.AnnAssign) and st.value is not None else []
                    for t in targets:
                        if isinstance(t, ast.Name):
                            stored = _stored_defs(g, mod, st.value)
                            if stored:
                                g.tables.setdefault(t.id, set()).update(stored)
        # registrations: calls of a registrar with a def as the stored argument
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = node.func.attr if isinstance(node.func, ast.Attribute) else \
                node.func.id if isinstance(node.func, ast.Name) else None
            for attr, idx, is_method in registrars.get(name, ()):
                i = idx - 1 if is_method and isinstance(node.func, ast.Attribute) else idx
                if 0 <= i < len(node.args):
                    stored = _stored_defs(g, mod, node.args[i])
                    if stored:
                        g.tables.setdefault(attr, set()).update(stored)
        # readers: defs that load a table's name (`self.A`, `cls.A`, `A`)
        for d in [d for d in g.defs.values() if d.module == mod and d.kind in ("function", "method")]:
            node = d.node
            if node is None:
                continue
            for n in ast.walk(node):
                key = n.attr if isinstance(n, ast.Attribute) else n.id if isinstance(n, ast.Name) else None
                if key and isinstance(getattr(n, "ctx", None), ast.Load):
                    g.readers.setdefault(key, set()).add(d.id)

    for attr, stored in g.tables.items():
        for reader in g.readers.get(attr, set()) - registrar_ids:
            for s in stored:
                g.add_edge(reader, s, "registry")


def _is_main_guard(test: ast.AST) -> bool:
    return (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == "__name__"
            and any(isinstance(c, ast.Constant) and c.value == "__main__" for c in test.comparators))


def _binding(g: Graph, mod: str, name: str, seen: frozenset = frozenset()):
    """What `name` is bound to in module `mod`: ("def", id) | ("module", modname) | None."""
    if (mod, name) in seen:
        return None
    seen = seen | {(mod, name)}
    b = g.modules.get(mod, {}).get(name)
    if b is None:
        if f"{mod}.{name}" in g.modules:
            return ("module", f"{mod}.{name}")
        for src in g.stars.get(mod, ()):
            if src in g.modules and not name.startswith("_"):
                r = _binding(g, src, name, seen)
                if r:
                    return r
        return None
    if b[0] in ("def", "module"):
        return b
    _, src, attr = b                                   # ("from", src module, attr)
    if f"{src}.{attr}" in g.modules:
        return ("module", f"{src}.{attr}")
    if src in g.modules:
        return _binding(g, src, attr, seen)
    return None


def _resolve(g: Graph, mod: str, dotted: str) -> str | None:
    """A dotted name in module `mod` -> the def/class id it names in the release, or a
    module name prefixed "module:"."""
    if not dotted:
        return None
    head, *rest = dotted.split(".")
    b = _binding(g, mod, head)
    if b is None:
        return None
    cur = b
    for part in rest:
        if cur[0] == "module":
            cur = _binding(g, cur[1], part)
            if cur is None:
                return None
        elif cur[0] == "def" and cur[1] in g.classes:
            m = mro_lookup(g, cur[1], part)
            if m is None:
                inner = f"{cur[1]}.{part}"
                if inner in g.classes:
                    cur = ("def", inner)
                    continue
                return None
            cur = ("def", m)
        else:
            return None
    return cur[1] if cur[0] == "def" else f"module:{cur[1]}"


def mro(g: Graph, cid: str) -> list[str]:
    """Python's method resolution order (C3) over the release's own classes; bases from outside
    the release are left out. With B(A), an unrelated C and D(B, C) it is D, B, A, C, as Python
    searches (breadth-first gave D, B, C, A: #191 review). A hierarchy C3 cannot order falls
    back to depth-first, left to right."""
    memo: dict[str, list[str]] = {}

    def lin(c: str, stack: tuple = ()) -> list[str]:
        if c in memo:
            return memo[c]
        if c in stack:                                  # a cycle from unresolved names
            return [c]
        bases = [x for x in g.classes[c].bases if x in g.classes]
        seqs = [list(lin(x, stack + (c,))) for x in bases] + [list(bases)]
        out = [c]
        while any(seqs):
            seqs = [q for q in seqs if q]
            head = next((q[0] for q in seqs if not any(q[0] in r[1:] for r in seqs)), None)
            if head is None:                            # not C3-consistent: depth-first rest
                for q in seqs:
                    out += [x for x in q if x not in out]
                break
            out.append(head)
            seqs = [q[1:] if q[0] == head else q for q in seqs]
        memo[c] = out
        return out

    return lin(cid) if cid in g.classes else []


def mro_lookup(g: Graph, cid: str, name: str, skip_first: bool = False) -> str | None:
    for c in mro(g, cid)[1 if skip_first else 0:]:
        if name in g.classes[c].methods:
            return g.classes[c].methods[name]
    return None


def _all_subclasses(g: Graph, cid: str) -> list[str]:
    out, todo = [], list(g.subclasses.get(cid, ()))
    while todo:
        c = todo.pop()
        if c not in out:
            out.append(c)
            todo.extend(g.subclasses.get(c, ()))
    return out


def _dispatch(g: Graph, cid: str, name: str, skip_first: bool = False) -> list[str]:
    """`self.name()` in class `cid`: the def along the hierarchy, and every override in a subclass."""
    out = []
    first = mro_lookup(g, cid, name, skip_first)
    if first:
        out.append(first)
    for sub in _all_subclasses(g, cid):
        m = g.classes[sub].methods.get(name)
        if m and m not in out:
            out.append(m)
    return out


def _ctor_targets(g: Graph, cid: str) -> list[str]:
    return [m for m in (mro_lookup(g, cid, n) for n in CTOR) if m]


def _edges(g: Graph, mod: str, body, prefix: str, cls: _Cls | None, loose: str) -> None:
    """Mirror pass 1: a def's body counts for that def (nested defs included); everything
    else at module or class level (decorators, bases, class attributes) for the module."""
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            did = f"{mod}:{prefix}{node.name}"
            for d in node.decorator_list:
                _scan(g, mod, d, loose, cls)
            for st in node.body:
                _scan(g, mod, st, did if did in g.defs else loose, cls)
        elif isinstance(node, ast.ClassDef):
            c = g.classes.get(f"{mod}:{prefix}{node.name}")
            for b in node.bases + node.decorator_list:
                _scan(g, mod, b, loose, cls)
            if c is not None:
                _edges(g, mod, node.body, f"{prefix}{node.name}.", c, loose)
        elif isinstance(node, (ast.If, ast.Try, ast.With)):
            for fld, val in ast.iter_fields(node):
                if fld in ("body", "orelse", "finalbody"):
                    _edges(g, mod, val, prefix, cls, loose)
                elif fld == "handlers":
                    for h in val:
                        _edges(g, mod, h.body, prefix, cls, loose)
                elif isinstance(val, ast.AST):
                    _scan(g, mod, val, loose, cls)
                elif isinstance(val, list):
                    for v in val:
                        if isinstance(v, ast.AST):
                            _scan(g, mod, v, loose, cls)
        else:
            _scan(g, mod, node, loose, cls)


def _scan(g: Graph, mod: str, tree: ast.AST, caller: str, cls: _Cls | None) -> None:
    called: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            called.add(id(node.func))
            for t, edge in _call_targets(g, mod, node.func, cls):
                g.add_edge(caller, t, edge)
    for node in ast.walk(tree):
        if id(node) in called or not isinstance(node, (ast.Name, ast.Attribute)):
            continue
        if not isinstance(getattr(node, "ctx", None), ast.Load):
            continue
        d = _dotted(node)
        t = _resolve(g, mod, d) if d else None
        if t and not t.startswith("module:") and g.defs.get(t) and g.defs[t].kind != "class":
            g.add_edge(caller, t, "ref")
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
                and node.value.id in ("self", "cls") and cls is not None:
            for m in _dispatch(g, cls.id, node.attr):            # self.prop / self.cb (property, callback)
                g.add_edge(caller, m, "ref")


def _call_targets(g: Graph, mod: str, func: ast.AST, cls: _Cls | None) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(func, ast.Attribute):
        recv = func.value
        if isinstance(recv, ast.Name) and recv.id in ("self", "cls") and cls is not None:
            return [(m, "call") for m in _dispatch(g, cls.id, func.attr)]
        if isinstance(recv, ast.Call) and isinstance(recv.func, ast.Name) and recv.func.id == "super" \
                and cls is not None:
            return [(m, "call") for m in _dispatch(g, cls.id, func.attr, skip_first=True)][:1]
    d = _dotted(func) if isinstance(func, (ast.Name, ast.Attribute)) else None
    t = _resolve(g, mod, d) if d else None
    if t and not t.startswith("module:"):
        return [(t, "call")]
    if isinstance(func, ast.Attribute) and not t:
        cands = g.by_method.get(func.attr, [])
        if 0 < len(cands) <= NAME_FANOUT and not (func.attr.startswith("__") and func.attr.endswith("__")):
            out.extend((c, "name") for c in cands)
    return out


def _class_edges(g: Graph) -> None:
    """A class "calls" its constructor: calling the class runs __init__ / __new__."""
    for cid in g.classes:
        for m in _ctor_targets(g, cid):
            g.add_edge(cid, m, "call")


# ------------------------------------------------------------------ public names

def _public_part(p: str) -> bool:
    return not p.startswith("_")


def public_names(g: Graph) -> dict[str, list[str]]:
    """def id -> the dotted names a user can import or reach it by."""
    out: dict[str, list[str]] = {}

    def add(did, name):
        lst = out.setdefault(did, [])
        if name not in lst:
            lst.append(name)

    pub_mods = [m for m in g.modules if all(_public_part(p) for p in m.split("."))]
    for m in sorted(pub_mods, key=lambda s: (s.count("."), s)):
        names = set(g.modules[m])
        for src in g.stars.get(m, ()):
            names |= {n for n in g.modules.get(src, {}) if _public_part(n)}
        for name in sorted(names):
            if not _public_part(name):
                continue
            b = _binding(g, m, name)
            if not b or b[0] != "def":
                continue
            did = b[1]
            add(did, f"{m}.{name}")
            if did in g.classes:
                # Only the method lookup selects for this class: an overridden base method is
                # not reachable as `Class.meth` (#191 review).
                for meth in dict.fromkeys(x for c in mro(g, did) for x in g.classes[c].methods):
                    if _public_part(meth) or (meth.startswith("__") and meth.endswith("__")
                                               and meth not in CTOR):
                        mid = mro_lookup(g, did, meth)
                        if mid and (mid not in out or f"{m}.{name}.{meth}" not in out[mid]):
                            add(mid, f"{m}.{name}.{meth}")
    return out


def entry_kind(g: Graph, did: str) -> str:
    d = g.defs[did]
    last = {x.rsplit(".", 1)[-1] for x in d.decorators}
    if last & HTTP_DECOS:
        return "http"
    if last & CLI_DECOS or (d.qualname == "main" and d.module in g.main_guard):
        return "cli"
    if d.kind == "module":
        return "import"
    if d.qualname.endswith(".__call__"):
        return "callable"
    meth = d.qualname.rsplit(".", 1)[-1]
    if d.kind == "method" and meth.startswith("__") and meth.endswith("__"):
        return "protocol"
    return "call"


# ------------------------------------------------------------------ the walk up

@dataclass
class Entry:
    id: str
    names: list[str]
    kind: str
    cost: float
    hops: int
    path: list[str]            # entry ... root cause, def ids
    edges: list[str]           # edge kind per hop
    front_door: bool           # importable from the package's top module
    reported: list[str] = field(default_factory=list)   # names the CVE's report calls (reports.py)

    def to_dict(self):
        return asdict(self)


def display_name(e: dict) -> str:
    """How a user reaches an entry (an `Entry.to_dict()`): its first public name, else, for a
    `__main__` module's function (a command line, no importable name), `python -m <package>`,
    else its def id."""
    if e.get("names"):
        return e["names"][0]
    module = e["id"].split(":", 1)[0]
    if module == "__main__" or module.endswith(".__main__"):
        return f"python -m {module.rsplit('.__main__', 1)[0]}" if "." in module else e["id"]
    return e["id"]


def locate(g: Graph, path: str, qualname: str) -> str | None:
    """A seed's {path: qualname} -> a def id. The path may be a repo path (`src/x/a.py`)."""
    cands = [m for m, p in g.paths.items() if p == path or path.endswith("/" + p) or p.endswith("/" + path)]
    for m in sorted(cands, key=lambda m: -len(g.paths[m])):
        did = f"{m}:{qualname}"
        if did in g.defs:
            return did
    hits = [d for d in g.defs.values() if d.qualname == qualname]
    return hits[0].id if len(hits) == 1 else None


def walk_up(g: Graph, roots: list[str], max_cost: float = MAX_COST) -> dict[str, tuple[float, list[str], list[str]]]:
    """Cheapest caller path from each reached def down to a root: id -> (cost, path, edges)."""
    best: dict[str, tuple[float, list[str], list[str]]] = {}
    heap = [(0.0, r, [r], []) for r in roots if r in g.defs]
    while heap:
        cost, did, path, edges = heapq.heappop(heap)
        if did in best:
            continue
        best[did] = (cost, path, edges)
        for caller, edge in g.callers.get(did, ()):
            c = cost + COST[edge]
            if caller not in best and c <= max_cost:
                heapq.heappush(heap, (c, caller, [caller, *path], [edge, *edges]))
    return best


def entry_points(files: dict[str, str], root_cause: list[dict[str, str]], top: str | None = None,
                 report=None) -> dict:
    """Entries ranked by: called in the CVE's report (when one is given), then path cost.
    The report only reorders entries the walk found: a name it calls that does not reach
    the root cause is not added."""
    g = build(files)
    _class_edges(g)
    roots, missing = [], []
    for ent in root_cause:
        for p, q in ent.items():
            did = locate(g, p, q)
            (roots if did else missing).append(did or f"{p}:{q}")
    reached = walk_up(g, roots)
    pub = public_names(g)
    tops = {top} if top else {m.split(".")[0] for m in g.modules}
    out = []
    for did, (cost, path, edges) in reached.items():
        names = pub.get(did, [])
        kind = entry_kind(g, did)
        if not names and kind not in ("http", "cli"):
            continue
        want = 3 if g.defs[did].kind == "method" else 2
        front = any(n.split(".")[0] in tops and n.count(".") + 1 == want for n in names)
        out.append(Entry(did, names, kind, cost, len(path) - 1, path, edges, front))
    if report is not None:
        from .reports import mentions
        for e in out:
            e.reported = mentions(report, e.names)
    out.sort(key=lambda e: (not e.reported, e.cost, not e.front_door, e.id))
    return {"roots": roots, "missing": missing, "defs": len(g.defs),
            "edges": sum(len(v) for v in g.callers.values()),
            "entries": [e.to_dict() for e in out]}


def matches(entry: dict, fq_call: str) -> bool:
    """A seed's fq_call names this entry: a public name ends with it (`copier.run_copy`,
    `LabelModel.load`), or it is the entry's class (`jwt.PyJWKClient` for a constructor)."""
    for n in entry["names"]:
        if n == fq_call or n.endswith("." + fq_call):
            return True
        owner = n.rsplit(".", 1)[0]                 # a method of the class the seed names
        if entry["id"].split(":", 1)[1].count(".") and (owner == fq_call or owner.endswith("." + fq_call)):
            return True
    return False


# ------------------------------------------------------------------ CLI

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vexds seed entry-points",
                                 description="Walk up from a seed's root cause (sink.vulnerable_functions) to the "
                                             "public entry points of the affected release (chain step 4, static).")
    ap.add_argument("seeds", nargs="+", type=Path, help="v2 seed folders")
    ap.add_argument("--top", type=int, default=10, help="entries to print per seed (default 10)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--report", action="store_true",
                    help="rank first the entries the CVE's report calls (advisory PoC sections, linked "
                         "GitHub issues before the fix; needs network)")
    a = ap.parse_args(argv)
    import yaml

    from .vulnfuncs import release_files
    rows = []
    for d in a.seeds:
        s = yaml.safe_load((d / "seed.yaml").read_text())
        lib, sink = s["library"], s["sink"]
        name = lib["purl"].split("/")[-1]
        rc = sink.get("vulnerable_functions") or []
        files = release_files(name, lib["affected_version"]) if rc else {}
        rep_ = None
        if a.report and rc:
            from .reports import gather
            from .sources import aggregate
            rep_ = gather(aggregate(s["advisory"]["id"], use_cache=True))
        res = entry_points(files, rc, lib.get("import_name"), rep_) if files else \
            {"roots": [], "missing": [], "entries": [], "why": "no root cause" if not rc else "no wheel source"}
        fq = sink.get("fq_call")
        rank = next((i + 1 for i, e in enumerate(res["entries"]) if fq and matches(e, fq)), None)
        rows.append({"seed": d.name, "fq_call": fq, "rank_of_fq_call": rank, **res})
    if a.json:
        json.dump(rows, sys.stdout, indent=1)
        print()
        return 0
    for r in rows:
        print(f"{r['seed']}: fq_call {r['fq_call']} -> rank {r['rank_of_fq_call']}  "
              f"({len(r['entries'])} entries; roots {len(r['roots'])}, missing {r['missing'] or 'none'})"
              + (f"  [{r['why']}]" if r.get("why") else ""))
        for e in r["entries"][:a.top]:
            via = " <- ".join(p.split(":", 1)[1] for p in e["path"])
            print(f"   {e['cost']:4.1f} {e['kind']:8} {'*' if e['front_door'] else ' '}"
                  f"{'R' if e.get('reported') else ' '} {display_name(e)}   [{via}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
