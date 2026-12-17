"""What a c.api candidate IS in the pinned release, read statically from its wheel.

The harvest-scale review (2026-12-16) audited 16 harvested seeds against their fix
commits: 7 named a symbol that is not vulnerable code at all (an exception class, a
stdlib or typing name the package only imports, a Protocol stub, a base method that
only raises NotImplementedError, a UI component class), and 4 named one the pinned
release does not have. Nothing checked what the name is, only that it exists.

`symbol_kind(name, index)` parses the release's .py files (`vulnfuncs.release_files`:
the wheel, no Docker, nothing imported or run) and gives the candidate a kind:

    function, method, constructor          can be an entry point (KEEP)
    exception, protocol, stub, inert_class,
    reexport, inherited, outside_package,
    module, not_found                      cannot (REJECT), with the reason

A class named on its own is its constructor: kept only when the package defines an
`__init__`, `__new__` or `__post_init__` that does more than store its arguments
(pyjwt's `PyJWKClient(uri)` fetches nothing in `__init__`, but stores, so a bare class
with only stores is `inert_class`: settings objects, pydantic models, UI components).
The check is static: a name made at run time (`__getattr__`, decorators that replace a
function) reads as not_found, so a rejection sends the name to review, it proves nothing.
"""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass, field

#: Kinds that can be the public entry point a consumer calls.
KEEP = frozenset({"function", "method", "constructor"})

_EXC_BASES = ("Exception", "BaseException", "Warning")
_INIT_NAMES = ("__init__", "__new__", "__post_init__")
_STDLIB = frozenset(getattr(sys, "stdlib_module_names", ())) | {"typing", "typing_extensions"}


@dataclass
class Kind:
    kind: str
    reason: str
    where: str | None = None           # file of the definition, when found

    @property
    def keep(self) -> bool:
        return self.kind in KEEP


@dataclass
class _Class:
    node: ast.ClassDef
    path: str
    bases: list[str]                    # last segment of each base expression
    methods: dict[str, ast.AST] = field(default_factory=dict)


@dataclass
class Index:
    """The release's definitions by bare name (every module), and its imports."""
    funcs: dict[str, list[tuple[ast.AST, str]]] = field(default_factory=dict)
    classes: dict[str, list[_Class]] = field(default_factory=dict)
    imports: dict[str, list[str]] = field(default_factory=dict)       # bound name -> source modules
    module_parts: set[str] = field(default_factory=set)              # package/module path components
    roots: set[str] = field(default_factory=set)                     # top-level import names


def _last(expr: ast.AST) -> str:
    if isinstance(expr, ast.Subscript):                 # Protocol[T], Generic[T]
        expr = expr.value
    if isinstance(expr, ast.Attribute):
        return expr.attr
    if isinstance(expr, ast.Name):
        return expr.id
    return ""


def build_index(files: dict[str, str], skip=lambda path: False) -> Index:
    """Parse `files` ({installed path: source}); unparseable files are skipped."""
    ix = Index()
    for path, src in files.items():
        if not path.endswith(".py") or skip(path):
            continue
        parts = path[:-3].split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if parts:
            ix.roots.add(parts[0])
        ix.module_parts.update(parts)
        try:
            tree = ast.parse(src)
        except (SyntaxError, ValueError):
            continue
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                ix.funcs.setdefault(node.name, []).append((node, path))
            elif isinstance(node, ast.ClassDef):
                c = _Class(node, path, [_last(b) for b in node.bases])
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        c.methods[item.name] = item
                ix.classes.setdefault(node.name, []).append(c)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                for a in node.names:
                    ix.imports.setdefault(a.asname or a.name, []).append(node.module)
            elif isinstance(node, ast.Import):
                for a in node.names:
                    ix.imports.setdefault(a.asname or a.name.split(".")[0], []).append(a.name)
    return ix


def _decorators(fn: ast.AST) -> set[str]:
    return {_last(d.func if isinstance(d, ast.Call) else d) for d in getattr(fn, "decorator_list", [])}


def _trivial(stmt: ast.stmt) -> bool:
    """A statement that does nothing: a docstring or `...`, `pass`, `raise NotImplementedError`."""
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
        return True
    if isinstance(stmt, ast.Raise) and stmt.exc is not None:
        return _last(stmt.exc.func if isinstance(stmt.exc, ast.Call) else stmt.exc) == "NotImplementedError"
    return False


def _stores_only(stmt: ast.stmt) -> bool:
    """An `__init__` statement that only stores (self.x = y) or calls super().__init__."""
    if _trivial(stmt):
        return True
    if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
        value = stmt.value
        return (all(isinstance(t, ast.Attribute) for t in targets)
                and (value is None or isinstance(value, (ast.Name, ast.Constant, ast.Attribute))))
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        f = stmt.value.func
        return (isinstance(f, ast.Attribute) and f.attr in _INIT_NAMES
                and isinstance(f.value, ast.Call) and _last(f.value.func) == "super")
    return False


def _function_kind(fn: ast.AST, path: str, owner: _Class | None, ix: Index, name: str) -> Kind:
    if owner is not None and _is_protocol(owner, ix):
        return Kind("protocol", f"{name} is a method of the Protocol {owner.node.name}: a type, "
                                f"not code that runs", path)
    if "abstractmethod" in _decorators(fn):
        return Kind("stub", f"{name} is an @abstractmethod: subclasses implement it", path)
    if all(_trivial(s) for s in fn.body):
        return Kind("stub", f"{name}'s body does nothing (pass / ... / raise NotImplementedError)", path)
    return Kind("method" if owner is not None else "function", f"{name} is defined in {path}", path)


def _is_protocol(c: _Class, ix: Index, seen: frozenset = frozenset()) -> bool:
    if "Protocol" in c.bases:
        return True
    return any(_is_protocol(b, ix, seen | {c.node.name})
               for base in c.bases if base not in seen for b in ix.classes.get(base, []))


def _is_exception(c: _Class, ix: Index, seen: frozenset = frozenset()) -> bool:
    if any(b in _EXC_BASES or b.endswith(("Error", "Exception", "Warning")) for b in c.bases):
        return True
    return any(_is_exception(b, ix, seen | {c.node.name})
               for base in c.bases if base not in seen for b in ix.classes.get(base, []))


def _find_method(c: _Class, meth: str, ix: Index, seen: frozenset = frozenset()):
    """(the method's node and class, or None; the first base not in the package)."""
    if meth in c.methods:
        return (c.methods[meth], c), None
    foreign = None
    for base in c.bases:
        if base in seen or base in ("object", "Protocol", "Generic", "ABC"):
            continue
        inner = ix.classes.get(base, [])
        if not inner:
            foreign = foreign or base
        for b in inner:
            hit, f = _find_method(b, meth, ix, seen | {c.node.name})
            if hit:
                return hit, None
            foreign = foreign or f
    return None, foreign


def _class_kind(c: _Class, ix: Index, name: str) -> Kind:
    if _is_exception(c, ix):
        return Kind("exception", f"{name} is an exception class", c.path)
    if _is_protocol(c, ix):
        return Kind("protocol", f"{name} is a Protocol: a type, not code that runs", c.path)
    for init in _INIT_NAMES:
        hit, _ = _find_method(c, init, ix)
        if hit and not all(_stores_only(s) for s in hit[0].body):
            return Kind("constructor", f"{name}() runs {hit[1].node.name}.{init}", c.path)
    return Kind("inert_class", f"constructing {name} only stores its arguments (no {'/'.join(_INIT_NAMES)} "
                               f"that does work in the package)", c.path)


def _reexport(name: str, ix: Index) -> Kind | None:
    srcs = ix.imports.get(name)
    if not srcs:
        return None
    src = srcs[0]
    root = src.split(".")[0]
    if root in ix.roots:
        return None                                          # an import from this package
    what = "stdlib" if root in _STDLIB else f"package {root}"
    return Kind("reexport", f"{name} is imported from {src} ({what}), not defined in this package")


def symbol_kind(name: str, ix: Index) -> Kind:
    """The kind of candidate `name` (`func`, `Class`, `Class.method`, `pkg.mod.func`)."""
    parts = [p for p in name.split(".") if p]
    if not parts:
        return Kind("not_found", "empty name")
    # Leading module path components (`pkg.sub.func`, `cli.go`) say where, not what.
    i = 0
    while i < len(parts) - 1 and parts[i] in ix.module_parts and parts[i] not in ix.classes:
        i += 1
    rest = parts[i:]
    if len(rest) == 1 and rest[0] in ix.module_parts and rest[0] not in ix.funcs \
            and rest[0] not in ix.classes and len(parts) > 1:
        return Kind("module", f"{name} is a module, not something a consumer calls")
    if i == 0 and len(parts) > 1 and parts[0][:1].islower() and parts[0] not in ix.classes \
            and parts[0] not in ix.funcs and parts[0] not in ix.module_parts:
        return Kind("outside_package", f"{name} is rooted in {parts[0]}, which is not a module of this "
                                       f"package (another package, the stdlib, or a wrong module path)")
    if len(rest) == 1:
        sym = rest[0]
        if sym in ix.funcs:
            fn, path = ix.funcs[sym][0]
            return _function_kind(fn, path, None, ix, sym)
        if sym in ix.classes:
            kinds = [_class_kind(c, ix, sym) for c in ix.classes[sym]]
            return next((k for k in kinds if k.keep), kinds[0])
        if (k := _reexport(sym, ix)):
            return k
        # A bare name that is only a method somewhere (`preprocess`, `load_data`).
        owners = [(c, c.methods[sym]) for cs in ix.classes.values() for c in cs if sym in c.methods]
        if owners:
            kinds = [_function_kind(m, c.path, c, ix, f"{c.node.name}.{sym}") for c, m in owners]
            return next((k for k in kinds if k.keep), kinds[0])
        return Kind("not_found", f"no definition or import of {sym} in the pinned release")
    cls, meth = rest[-2], rest[-1]
    if cls not in ix.classes:
        if (k := _reexport(cls, ix)):
            return Kind("reexport", f"{name}: {k.reason}")
        return Kind("not_found", f"no class {cls} in the pinned release")
    best = None
    for c in ix.classes[cls]:
        hit, foreign = _find_method(c, meth, ix)
        if hit:
            k = _function_kind(hit[0], hit[1].path, hit[1], ix, f"{cls}.{meth}")
        elif foreign:
            k = Kind("inherited", f"{cls}.{meth} is not defined in this package: {cls} gets it from "
                                  f"{foreign}, a class of another package", c.path)
        else:
            k = Kind("not_found", f"{cls} has no method {meth} in the pinned release", c.path)
        if k.keep:
            return k
        best = best or k
    return best
