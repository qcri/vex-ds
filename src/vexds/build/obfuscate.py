"""Obfuscator: identifier renames in T_equiv, checked before they are emitted.

Each rewrite renames identifiers only, so Obf(P) should carry the same VEX label
as P. The pipeline re-runs V on Obf(P) to *confirm* the label was preserved
(paper §2.3).

The current registry contains two obfuscators:
  - rename_locals  : rename in-function simple `name = ...` assignment
                     targets to deterministic aliases. Function (and lambda)
                     parameters are never renamed: a keyword caller
                     (`f(value=1)`, a framework calling a handler by keyword)
                     would no longer match.
  - alias_imports  : rewrite a module-level `import X` to `import X as <alias>`
                     and every use of that import to `<alias>`.

What is guaranteed, and by what (P11, 2026-11-17):

  1. Rename by binding, not by spelling. Both obfuscators resolve names with
     libcst's scope analysis (`ScopeProvider`): a rename is a *binding* (a name
     in one scope), and only the Name nodes that resolve to that binding are
     rewritten. Attribute members (`signal.signal`, `time.time`), keyword
     labels (`f(time=1)`), `from X.y import z`, strings, def/class names and
     same-spelled names bound in another scope are not references to the
     binding, so they stay. The earlier string-based passes renamed some of
     those and broke real apps (`signal_<h>.signal_<h>(...)`,
     `from server_<h>.extensions import ...`).
  2. Rename-back check (`check_rename_back`). After every obfuscation the new
     names are mapped back to the originals in the obfuscated AST; the result
     must be `ast.dump`-equal to the original program. So the rewrite touched
     identifiers in reference positions and nothing else, and no alias
     collides with a name the program already had. `apply_obfuscator` raises
     `ObfuscationRefused` when the check fails, and the build does not emit
     that twin (build/run.py `_emit_obfs`).

Not guaranteed statically: that no code looks a renamed name up by its
spelling at run time (`getattr(mod, "x")`, another module's `from app import
x`). The obfuscators skip the visible cases (a scope that calls `eval`, `exec`,
`locals`, `vars` or `globals`); V re-runs every twin, and a twin whose app does
not start is not emitted either (`_emit_obfs`).

More invasive rewrites (statement reordering, control-flow flattening) need
more soundness analysis and are out of scope.
"""

from __future__ import annotations

import ast
import hashlib
from dataclasses import dataclass, field
from typing import Callable

import libcst as cst
from libcst.metadata import (ComprehensionScope, ExpressionContext, ExpressionContextProvider,
                             FunctionScope, ImportAssignment, MetadataWrapper, ScopeProvider)


@dataclass
class ObfuscationResult:
    new_source: str
    obfuscator_id: str
    description: str
    #: new name -> original name for every rename made (the rename-back map).
    renames: dict[str, str] = field(default_factory=dict)


class ObfuscationRefused(ValueError):
    """The obfuscated program is not the original with identifiers renamed (the
    rename-back check failed). The message is a short reason for metrics.json;
    `new_source` is the refused rewrite (set by `apply_obfuscator`), kept in D_rej
    as `obf_refused`."""

    new_source: str | None = None


def _deterministic_alias(name: str, salt: str) -> str:
    """Stable alias: name_<6 hex chars of sha256(salt|name)>."""
    h = hashlib.sha256(f"{salt}|{name}".encode("utf-8")).hexdigest()[:6]
    return f"{name}_{h}"


_RESERVED = {
    "True", "False", "None", "self", "cls",
    "__init__", "__name__", "__main__", "__file__",
}

#: Calls that read a scope's names by their spelling. A scope that calls one
#: (shadowed or not: kept simple) is not renamed.
_NAME_READERS = {"eval", "exec", "locals", "vars", "globals"}

_REFERENCE = (ExpressionContext.LOAD, ExpressionContext.STORE, ExpressionContext.DEL)


# --------------------------------------------------------------------------
# Scope resolution shared by both obfuscators
# --------------------------------------------------------------------------


class _Index(cst.CSTVisitor):
    """One walk over the module: every reference Name with the scope that binds
    it, plus the facts the obfuscators' guards need."""

    METADATA_DEPENDENCIES = (ScopeProvider, ExpressionContextProvider)

    def __init__(self) -> None:
        super().__init__()
        self.refs: list[tuple[cst.Name, object]] = []   # (Name, the scope binding it)
        self.def_names: set[cst.Name] = set()            # def/class names: never renamed
        self.import_alias_of: dict[cst.CSTNode, cst.ImportAlias] = {}  # ImportAlias.name -> it
        self.declared: set[str] = set()                  # names in a global/nonlocal statement
        self.walrus_in_comp: set[str] = set()            # `[(y := ...) for ...]` targets
        self.reader_scopes: list[object] = []            # scopes calling eval/exec/locals/...
        self.assign_targets: list[cst.Name] = []         # simple `name = ...` targets

    def visit_FunctionDef(self, node: cst.FunctionDef) -> None:
        self.def_names.add(node.name)

    def visit_ClassDef(self, node: cst.ClassDef) -> None:
        self.def_names.add(node.name)

    def visit_ImportAlias(self, node: cst.ImportAlias) -> None:
        self.import_alias_of[node.name] = node

    def visit_Global(self, node: cst.Global) -> None:
        self.declared.update(n.name.value for n in node.names)

    def visit_Nonlocal(self, node: cst.Nonlocal) -> None:
        self.declared.update(n.name.value for n in node.names)

    def visit_NamedExpr(self, node: cst.NamedExpr) -> None:
        # libcst records a walrus inside a comprehension in the comprehension's
        # scope, Python binds it in the enclosing function: never rename those names.
        if isinstance(node.target, cst.Name) and isinstance(
                self.get_metadata(ScopeProvider, node.target, None), ComprehensionScope):
            self.walrus_in_comp.add(node.target.value)

    def visit_Call(self, node: cst.Call) -> None:
        if isinstance(node.func, cst.Name) and node.func.value in _NAME_READERS:
            self.reader_scopes.append(self.get_metadata(ScopeProvider, node, None))

    def visit_Assign(self, node: cst.Assign) -> None:
        for t in node.targets:
            if isinstance(t.target, cst.Name):
                self.assign_targets.append(t.target)

    def visit_Name(self, node: cst.Name) -> None:
        if node in self.def_names:
            return
        scope = self.get_metadata(ScopeProvider, node, None)
        if scope is None:         # import names, attribute members, keyword labels, `global x`
            return
        if self.get_metadata(ExpressionContextProvider, node, None) not in _REFERENCE:
            return
        owners = {a.scope for a in scope[node.value]}
        if len(owners) == 1:      # unbound or builtin names resolve to no module scope
            self.refs.append((node, owners.pop()))


def _index(source: str) -> tuple[MetadataWrapper, _Index, dict]:
    wrapper = MetadataWrapper(cst.parse_module(source))
    idx = _Index()
    wrapper.visit(idx)
    return wrapper, idx, wrapper.resolve(ScopeProvider)


def _binding_scope(name: cst.Name, scopes) -> object | None:
    """The one scope that binds `name` where it appears, or None."""
    scope = scopes.get(name)
    owners = {a.scope for a in scope[name.value]} if scope is not None else set()
    return owners.pop() if len(owners) == 1 else None


class _Rename(cst.CSTTransformer):
    """Rewrite exactly the given Name nodes, and add `as <alias>` to the given
    ImportAlias nodes. Nothing else changes."""

    def __init__(self, names: dict[cst.Name, str], aliases: dict[cst.ImportAlias, str]) -> None:
        super().__init__()
        self._names = names
        self._aliases = aliases

    def leave_Name(self, original_node: cst.Name, updated_node: cst.Name) -> cst.Name:
        new = self._names.get(original_node)
        return updated_node.with_changes(value=new) if new is not None else updated_node

    def leave_ImportAlias(self, original_node: cst.ImportAlias,
                          updated_node: cst.ImportAlias) -> cst.ImportAlias:
        alias = self._aliases.get(original_node)
        if alias is None:
            return updated_node
        return updated_node.with_changes(asname=cst.AsName(name=cst.Name(alias)))


# --------------------------------------------------------------------------
# Obfuscator 1: rename_locals
# --------------------------------------------------------------------------


def _obf_rename_locals(source: str, salt: str, preserve: set[str] | None = None) -> ObfuscationResult:
    """Rename, per function, the simple `name = ...` targets.

    The candidates are the Name targets of an `Assign` that binds a function's
    local. Function (and lambda) parameters are not candidates, and a local that
    is also a parameter of its function (`def f(value): value = ...`, one
    binding) is not renamed either: renaming a parameter breaks every caller
    that passes it by keyword (`f(value=1)`), and frameworks call handlers that
    way (Flask's `hello(name=...)`); the rename-back check cannot see a caller.
    Each candidate is renamed as a binding, (function scope, name): every
    Name resolving to it changes -- its uses (in nested functions and
    comprehensions too) and its other assignments in that function (a `for` or
    `with` target of the same local), which must follow for the rename to stay
    consistent. Skipped, conservatively:
      - a name in any `global`/`nonlocal` statement of the module: where it is
        declared it is not a local, and a `nonlocal x` would still name the
        renamed local by its old spelling;
      - a name the function also binds by def/class/import (those keep their name);
      - every local of a function in which (nested scopes included) `eval`,
        `exec`, `locals`, `vars` or `globals` is called: it may read its locals
        by name, which no static analysis here can follow;
      - a walrus target inside a comprehension (libcst puts it in the wrong scope);
      - `preserve` and `_RESERVED`.

    `preserve` holds the receiver of a method-call sink (fq_call
    `receiver.method`). That receiver name is part of the sink specification the
    benchmark is keyed on (V_spec/V_stat match `receiver.method`), so renaming it
    would move the transform outside T_equiv for method sinks and make an
    otherwise label-preserving variant unlabelable. Module-level sinks (yaml.load,
    subprocess.run, ...) are unaffected: their receiver is a module name, which
    rename_locals never renames.
    """
    wrapper, idx, scopes = _index(source)
    keep = (preserve or set()) | _RESERVED | idx.declared | idx.walrus_in_comp

    candidates: set[tuple[object, str]] = set()
    for t in idx.assign_targets:
        owner = _binding_scope(t, scopes)
        if isinstance(owner, FunctionScope):
            candidates.add((owner, t.value))

    # A call to eval/... taints its scope and every scope around it.
    tainted: set[int] = set()
    for scope in idx.reader_scopes:
        while scope is not None and id(scope) not in tainted:
            tainted.add(id(scope))
            scope = None if scope.parent is scope else scope.parent

    # Every binding must be a plain Name: a cst.Param among them means the
    # local is a parameter (never renamed); def/class/import bindings keep their name.
    units = {(scope, name) for scope, name in candidates
             if name not in keep and id(scope) not in tainted
             and all(isinstance(a.node, cst.Name) for a in scope.assignments[name])}
    names = {node: _deterministic_alias(node.value, salt)
             for node, owner in idx.refs if (owner, node.value) in units}
    return ObfuscationResult(
        new_source=wrapper.module.visit(_Rename(names, {})).code,
        obfuscator_id="rename_locals",
        description="Consistently rename function-local assigns (not parameters) to deterministic aliases.",
        renames={_deterministic_alias(n, salt): n for _, n in units},
    )


# --------------------------------------------------------------------------
# Obfuscator 2: alias_imports
# --------------------------------------------------------------------------

_ALIAS_DESC = "Rewrite `import X` to `import X as <alias>` and update every X.* call site."


def _obf_alias_imports(source: str, salt: str) -> ObfuscationResult:
    """Alias each module X that has a plain `import X` among the top-level statements.

    The binding is the module-level name X. Its plain `import X` statements
    (wherever they sit at module level) become `import X as <alias>`; a dotted
    `import X.y` stays as it is (it binds X to the same package object); every
    Name resolving to the module-level X becomes `<alias>`. A function that binds
    its own X (a local, or its own `import X`) keeps it. X is skipped when anything
    else binds it at module level (`X = ...`, `def X`, `from m import X`,
    `import m as X`), a `global X` exists, or a walrus inside a comprehension
    targets X (`[(X := ...) for ...]`: Python binds it in the enclosing scope,
    possibly the module, but libcst records it in the comprehension's); the module
    is left as it is when it calls `eval`, `exec`, `locals`, `vars` or `globals`.
    """
    wrapper, idx, scopes = _index(source)
    module = wrapper.module
    if idx.reader_scopes:
        return ObfuscationResult(source, "alias_imports", _ALIAS_DESC)
    gscope = scopes[module]

    candidates: list[str] = []
    for stmt in module.body:
        if isinstance(stmt, cst.SimpleStatementLine):
            for line in stmt.body:
                if isinstance(line, cst.Import):
                    candidates.extend(n.name.value for n in line.names
                                      if n.asname is None and isinstance(n.name, cst.Name))

    aliases: dict[cst.ImportAlias, str] = {}
    modules: dict[str, str] = {}
    for mod in dict.fromkeys(candidates):
        if mod in idx.declared or mod in idx.walrus_in_comp:
            continue
        bindings = list(gscope.assignments[mod])
        imports = [idx.import_alias_of.get(getattr(a, "as_name", None)) for a in bindings]
        if not all(isinstance(a, ImportAssignment) and isinstance(a.node, cst.Import)
                   and ia is not None and ia.asname is None
                   for a, ia in zip(bindings, imports)):
            continue            # bound otherwise too (assign, def, from-import, `as`)
        modules[mod] = _deterministic_alias(mod, salt)
        aliases.update({ia: modules[mod] for ia in imports if isinstance(ia.name, cst.Name)})

    names = {node: modules[node.value] for node, owner in idx.refs
             if owner is gscope and node.value in modules}
    return ObfuscationResult(
        new_source=module.visit(_Rename(names, aliases)).code,
        obfuscator_id="alias_imports",
        description=_ALIAS_DESC,
        renames={alias: mod for mod, alias in modules.items()},
    )


# --------------------------------------------------------------------------
# Rename-back check
# --------------------------------------------------------------------------


class _RenameBack(ast.NodeTransformer):
    """Map new names back: Name ids, parameter names (rename_locals), and the
    `as <alias>` alias_imports added."""

    def __init__(self, back: dict[str, str], obfuscator_id: str) -> None:
        self.back = back
        self.params = obfuscator_id == "rename_locals"
        self.imports = obfuscator_id == "alias_imports"

    def visit_Name(self, node: ast.Name) -> ast.Name:
        node.id = self.back.get(node.id, node.id)
        return node

    def visit_arg(self, node: ast.arg) -> ast.arg:
        if self.params:
            node.arg = self.back.get(node.arg, node.arg)
        self.generic_visit(node)
        return node

    def visit_Import(self, node: ast.Import) -> ast.Import:
        if self.imports:
            for a in node.names:
                if a.asname is not None and self.back.get(a.asname) == a.name:
                    a.asname = None
        return node


def _identifiers(tree: ast.AST) -> set[str]:
    out: set[str] = set()
    for node in ast.walk(tree):
        for attr in ("id", "arg", "name", "asname", "attr"):
            v = getattr(node, attr, None)
            if isinstance(v, str):
                out.add(v)
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            out.update(node.names)
        if isinstance(node, ast.ImportFrom) and node.module:
            out.update(node.module.split("."))
    return out


def check_rename_back(original: str, obfuscated: str, renames: dict[str, str],
                      obfuscator_id: str) -> None:
    """Raise `ObfuscationRefused` unless `obfuscated` is `original` with only the
    `renames` (new name -> original) made, at reference positions.

    Mapped back: Name ids (both obfuscators), parameter names (rename_locals),
    `import X as <alias>` -> `import X` (alias_imports). Nothing else is mapped,
    so an alias written into an attribute member, a keyword label, a
    `from X.y import` module or a def name stays, and the ASTs differ. An alias
    already present in the original is refused too: mapping it back would hide
    a capture. Compared with `ast.dump` (no line/column)."""
    orig_tree = ast.parse(original)
    try:
        obf_tree = ast.parse(obfuscated)
    except SyntaxError as exc:
        raise ObfuscationRefused(f"rename-back: the obfuscated program does not parse ({exc.msg})") \
            from None
    clash = sorted(set(renames) & _identifiers(orig_tree))
    if clash:
        raise ObfuscationRefused(f"rename-back: alias {clash[0]} already occurs in the original")
    back = _RenameBack(renames, obfuscator_id).visit(obf_tree)
    if ast.dump(back) != ast.dump(orig_tree):
        raise ObfuscationRefused("rename-back: " + _first_difference(orig_tree.body, back.body, original))


def _first_difference(orig: list, back: list, original: str) -> str:
    """The innermost first statement that differs, for the refusal reason."""
    for a, b in zip(orig, back):
        if ast.dump(a) == ast.dump(b):
            continue
        for f in ("body", "orelse", "finalbody", "handlers"):
            sa, sb = getattr(a, f, None), getattr(b, f, None)
            if isinstance(sa, list) and isinstance(sb, list) and len(sa) == len(sb) \
                    and any(ast.dump(x) != ast.dump(y) for x, y in zip(sa, sb)):
                return _first_difference(sa, sb, original)
        line = original.splitlines()[a.lineno - 1].strip()
        return f"line {a.lineno} differs once renamed back: {line[:120]}"
    return "the renamed-back program differs from the original"


# --------------------------------------------------------------------------
# Registry
# --------------------------------------------------------------------------


_OBF_FN = Callable[..., ObfuscationResult]

_REGISTRY: dict[str, _OBF_FN] = {
    "rename_locals":  _obf_rename_locals,
    "alias_imports":  _obf_alias_imports,
}


def supported_obfuscators() -> list[str]:
    return list(_REGISTRY.keys())


def sink_receiver(fq_call: str) -> str | None:
    """The receiver identifier of a method-call sink `receiver.method`, or None
    for a bare/module sink. Only single-token receivers are returned (the case
    that can collide with a local variable, e.g. `client.get` -> `client`)."""
    parts = fq_call.split(".")
    if len(parts) == 2 and parts[0].isidentifier():
        return parts[0]
    return None


def apply_obfuscator(
    source: str, obfuscator_id: str, salt: str = "vexds",
    *, preserve: set[str] | None = None,
) -> ObfuscationResult:
    """Obfuscate `source` and run the rename-back check on the result.
    Raises `ObfuscationRefused` (a ValueError) when the check fails, carrying the
    refused rewrite."""
    fn = _REGISTRY.get(obfuscator_id)
    if fn is None:
        raise NotImplementedError(f"unknown obfuscator: {obfuscator_id}")
    if obfuscator_id == "rename_locals":
        result = fn(source, salt, preserve=preserve)
    else:
        result = fn(source, salt)
    if result.new_source != source:
        try:
            check_rename_back(source, result.new_source, result.renames, obfuscator_id)
        except ObfuscationRefused as exc:
            exc.new_source = result.new_source
            raise
    return result
