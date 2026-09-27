"""Obfuscator: semantics-preserving rewrites in T_equiv.

Each rewrite is intended to be semantics-preserving, so Obf(P) should
carry the same VEX label as P. The pipeline re-runs V on Obf(P) to
*confirm* the label was preserved (paper §2.3): a rewrite that
accidentally changes behavior is caught and routed to the disagreement
stream rather than admitted on faith.

The current registry contains two obfuscators:
  - rename_locals  : consistently rename local variables / function
                     parameters; does not touch module-level names,
                     built-ins, or attribute accesses (so AST shape
                     around imports and library calls is preserved).
  - alias_imports  : rewrite `import X` to `import X as <alias>` and
                     `X.foo()` call sites to `<alias>.foo()`.

These two are demonstrably semantics-preserving for the synthesized
programs we ship: renames are confined to fresh names that don't shadow
built-ins; aliasing is a straightforward attribute-base rewrite. More
invasive rewrites (statement reordering under verified no-data-
dependence, control-flow flattening) require additional soundness
analysis and are out of scope for the current implementation.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable

import libcst as cst


@dataclass
class ObfuscationResult:
    new_source: str
    obfuscator_id: str
    description: str


# --------------------------------------------------------------------------
# Obfuscator 1: rename_locals
# --------------------------------------------------------------------------


def _deterministic_alias(name: str, salt: str) -> str:
    """Stable alias: name_<6 hex chars of sha256(salt|name)>."""
    h = hashlib.sha256(f"{salt}|{name}".encode("utf-8")).hexdigest()[:6]
    return f"{name}_{h}"


_RESERVED = {
    "True", "False", "None", "self", "cls",
    "__init__", "__name__", "__main__", "__file__",
}


class _CollectLocals(cst.CSTVisitor):
    """First pass: gather the names that are function parameters or
    in-function assignment targets -- the 'locals' we will rename.

    Collecting the full set *before* rewriting is what makes the rename
    consistent. libcst leaves a child node before its parent, so a
    single-pass transformer registers an assignment target only *after*
    it has already walked (and so failed to rename) that target; it then
    renames the later uses but not the binding itself -- a guaranteed
    NameError. Two passes avoid that ordering trap.
    """

    def __init__(self) -> None:
        super().__init__()
        self.names: set[str] = set()
        self._function_depth = 0

    def visit_FunctionDef(self, node: cst.FunctionDef) -> None:
        self._function_depth += 1

    def leave_FunctionDef(self, node: cst.FunctionDef) -> None:
        self._function_depth -= 1

    def visit_Param(self, node: cst.Param) -> None:
        # Params only exist inside a function, so they are always local.
        if isinstance(node.name, cst.Name) and node.name.value not in _RESERVED:
            self.names.add(node.name.value)

    def visit_Assign(self, node: cst.Assign) -> None:
        if self._function_depth == 0:
            return  # leave module-level bindings alone
        for target in node.targets:
            if isinstance(target.target, cst.Name) and target.target.value not in _RESERVED:
                self.names.add(target.target.value)


class _ApplyRename(cst.CSTTransformer):
    """Second pass: rename Name occurrences of a collected local, binding
    and use alike, so the rewrite stays self-consistent.

    ``leave_Name`` fires for *every* Name in the tree, but only true
    local-variable references may be renamed. The ``leave_*`` guards below
    restore names that are not variable references -- attribute members
    (``yaml.load`` must stay ``yaml.load``), function/class binding names,
    imported module names, and keyword-argument labels -- because renaming
    any of those would change program meaning and break the obfuscator's
    semantics-preserving contract. libcst leaves children before parents,
    so each guard simply restores the original child that ``leave_Name``
    may have rewritten.
    """

    def __init__(self, rename: dict[str, str]) -> None:
        super().__init__()
        self._rename = rename

    def leave_Name(self, original_node: cst.Name, updated_node: cst.Name) -> cst.Name:
        new = self._rename.get(updated_node.value)
        return updated_node.with_changes(value=new) if new is not None else updated_node

    def leave_Attribute(self, original_node: cst.Attribute, updated_node: cst.Attribute) -> cst.Attribute:
        # Never rename the member in `obj.member`; only the base (handled by
        # leave_Name on `.value`) can legitimately be a local.
        return updated_node.with_changes(attr=original_node.attr)

    def leave_FunctionDef(self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef) -> cst.FunctionDef:
        return updated_node.with_changes(name=original_node.name)

    def leave_ClassDef(self, original_node: cst.ClassDef, updated_node: cst.ClassDef) -> cst.ClassDef:
        return updated_node.with_changes(name=original_node.name)

    def leave_ImportAlias(self, original_node: cst.ImportAlias, updated_node: cst.ImportAlias) -> cst.ImportAlias:
        # Keep the imported module name intact (e.g. `import json`); a
        # function-local that happens to share the name must not rewrite it.
        return updated_node.with_changes(name=original_node.name)

    def leave_Arg(self, original_node: cst.Arg, updated_node: cst.Arg) -> cst.Arg:
        # Keyword labels (`f(Loader=...)`) name the callee's parameter, not a
        # local; leave them unchanged.
        if updated_node.keyword is not None:
            return updated_node.with_changes(keyword=original_node.keyword)
        return updated_node


def _obf_rename_locals(source: str, salt: str, preserve: set[str] | None = None) -> ObfuscationResult:
    tree = cst.parse_module(source)
    collector = _CollectLocals()
    tree.visit(collector)
    # `preserve` holds identifiers that must NOT be renamed even though they are
    # locals -- specifically the receiver of a method-call sink (fq_call
    # `receiver.method`). That receiver name is part of the sink specification
    # the benchmark is keyed on (V_spec/V_stat match `receiver.method`), so
    # renaming it would move the transform outside T_equiv for method sinks and
    # make an otherwise label-preserving variant unlabelable. Module-level sinks
    # (yaml.load, subprocess.run, ...) are unaffected: their receiver is a module
    # name, which rename_locals already never collects.
    keep = preserve or set()
    rename = {
        name: _deterministic_alias(name, salt)
        for name in collector.names
        if name not in keep
    }
    new_tree = tree.visit(_ApplyRename(rename))
    return ObfuscationResult(
        new_source=new_tree.code,
        obfuscator_id="rename_locals",
        description="Consistently rename function parameters and local assigns to deterministic aliases.",
    )


# --------------------------------------------------------------------------
# Obfuscator 2: alias_imports
# --------------------------------------------------------------------------


class _AliasImports(cst.CSTTransformer):
    r"""Rewrite `import M` to `import M as <alias>` and rewrite every
    reference to `M` (both attribute heads `M.foo` and bare `M`) to
    `<alias>`.

    Restricted to top-level `import X` (not `from X import Y`,
    not relative imports). Bare-name rewriting is essential for
    semantics preservation: after the import statement is aliased,
    the bare name `M` no longer exists in the module namespace, so
    any bare reference (e.g. passing `M` as a value) would raise
    `NameError` if not rewritten too.

    Implementation: a first pre-scan (over the module's top-level
    `Import` statements) discovers every module that will be
    aliased and populates `_alias_for`. A second pass rewrites the
    import statements themselves and every Name occurrence whose
    value matches an aliased module -- except for Name nodes
    sitting inside an Import node (which name the original module
    and must not be touched).
    """

    def __init__(self, salt: str) -> None:
        super().__init__()
        self.salt = salt
        self._alias_for: dict[str, str] = {}  # module-name -> alias
        self._import_depth = 0

    def _alias(self, mod: str) -> str:
        if mod in self._alias_for:
            return self._alias_for[mod]
        new = _deterministic_alias(mod, self.salt)
        self._alias_for[mod] = new
        return new

    def visit_Module(self, node: cst.Module) -> None:
        # Pre-scan: discover all top-level `import M` statements so that
        # leave_Name can rewrite uses that appear textually before the
        # import (rare, but possible inside function bodies).
        for stmt in node.body:
            if isinstance(stmt, cst.SimpleStatementLine):
                for line in stmt.body:
                    if isinstance(line, cst.Import):
                        for n in line.names:
                            if n.asname is not None:
                                continue
                            if isinstance(n.name, cst.Name):
                                self._alias(n.name.value)

    def visit_Import(self, node: cst.Import) -> None:
        self._import_depth += 1

    def leave_Import(self, original_node: cst.Import, updated_node: cst.Import) -> cst.Import:
        self._import_depth -= 1
        new_names = []
        for n in updated_node.names:
            # `n` is ImportAlias with .name (the imported module) and optional .asname.
            if n.asname is not None:
                # Already aliased; keep as-is.
                new_names.append(n)
                continue
            if not isinstance(n.name, cst.Name):
                # Dotted imports (`import a.b`) are left untouched in the
                # interest of soundness -- they require more care.
                new_names.append(n)
                continue
            mod = n.name.value
            if mod not in self._alias_for:
                new_names.append(n)
                continue
            alias = self._alias_for[mod]
            new_names.append(
                n.with_changes(
                    asname=cst.AsName(name=cst.Name(alias))
                )
            )
        return updated_node.with_changes(names=new_names)

    def leave_Name(self, original_node: cst.Name, updated_node: cst.Name) -> cst.Name:
        # Do not rewrite Name nodes that sit inside an Import statement:
        # the imported module's name in `import M` (or `import M as A`)
        # must remain `M`, only the asname is the alias.
        if self._import_depth > 0:
            return updated_node
        if updated_node.value in self._alias_for:
            return updated_node.with_changes(value=self._alias_for[updated_node.value])
        return updated_node


def _obf_alias_imports(source: str, salt: str) -> ObfuscationResult:
    tree = cst.parse_module(source)
    new_tree = tree.visit(_AliasImports(salt))
    return ObfuscationResult(
        new_source=new_tree.code,
        obfuscator_id="alias_imports",
        description="Rewrite `import X` to `import X as <alias>` and update every X.* call site.",
    )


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
    fn = _REGISTRY.get(obfuscator_id)
    if fn is None:
        raise NotImplementedError(f"unknown obfuscator: {obfuscator_id}")
    if obfuscator_id == "rename_locals":
        return fn(source, salt, preserve=preserve)
    return fn(source, salt)
