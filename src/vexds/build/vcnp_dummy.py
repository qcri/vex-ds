"""VCNP, form `dummy_function` (wiki/concepts/mutation-vcnp.md; Jawed, 2026-10-21):
the seed's fq_call, resolved to its def in the installed library, becomes a
renamed dummy whose body is the feature-off raise (verify/feature_off.py), the
library's own references follow the rename, and the app is rewritten to call the
new name. The pinned version and the manifest stay the same.

`rename_with_dummy` rewrites the SOURCE of the installed library's files;
building the mutant's image around them is a separate step (sandbox/docker.py
`ensure_patched_image`). What a dummy looks like and the V_spec check are in
`vexds.verify.vcnp`.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

import libcst as cst
from libcst.metadata import GlobalScope, MetadataWrapper, ScopeProvider

from vexds.verify.feature_off import RAISE_SOURCE


class _Replace(cst.CSTTransformer):
    def __init__(self, targets: set[str]) -> None:
        self.targets = targets          # qualnames
        self.stack: list[str] = []      # enclosing classes and functions
        self.done: set[str] = set()

    def visit_ClassDef(self, node: cst.ClassDef) -> bool:
        self.stack.append(node.name.value)
        return True

    def leave_ClassDef(self, original: cst.ClassDef, updated: cst.ClassDef) -> cst.ClassDef:
        self.stack.pop()
        return updated

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool:
        self.stack.append(node.name.value)
        return True

    def leave_FunctionDef(self, original: cst.FunctionDef, updated: cst.FunctionDef) -> cst.FunctionDef:
        qualname = ".".join(self.stack)
        self.stack.pop()
        if qualname not in self.targets:
            return updated
        self.done.add(qualname)
        return updated.with_changes(body=cst.IndentedBlock(body=[cst.parse_statement(RAISE_SOURCE)]))


def apply_dummies(source: str, functions: list[str]) -> str:
    """Replace each function's body in `source` (one library file) by the
    feature-off raise; the name, signature, decorators and the rest of the file
    stay byte-identical. Raises ValueError when a target is not a top-level
    function or a method in that file (a function nested in another function is
    refused: its qualname is ambiguous)."""
    if not functions:
        raise ValueError("no dummy target given")
    from vexds.verify.vcnp import find_function
    tree = ast.parse(source)
    for qualname in functions:
        if find_function(tree, qualname) is None:
            raise ValueError(f"{qualname!r} is not a function or method in this file")
    replacer = _Replace(set(functions))
    out = cst.parse_module(source).visit(replacer)
    left = set(functions) - replacer.done
    if left:   # find_function and the transformer disagree: never write half a mutant
        raise ValueError(f"not replaced: {sorted(left)}")
    return out.code


# --------------------------------------------------------------------------
# The renamed dummy on fq_call (Jawed, 2026-10-21; wiki/concepts/mutation-vcnp.md).
# The target is the seed's fq_call, resolved to its def in the installed library;
# its body becomes the feature-off raise (the constructor's, when fq_call is a class), the def
# is renamed (`renamed`, verify/vcnp.py) together with the library's own
# references to it, and the app is rewritten to call the new name. V_spec:
# `verify.vcnp.renamed_dummy_applied`.
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class RenameTarget:
    """fq_call's def in the installed library. `file` is its path inside
    site-packages, `old` its qualname in that file (`Prompt.text`; `BaseLabeler.load`
    for snorkel's inherited `LabelModel.load`; `PyJWKClient`, a class)."""
    file: str
    old: str
    is_class: bool = False

    @property
    def new(self) -> str:
        from vexds.verify.vcnp import renamed
        *outer, last = self.old.split(".")
        return ".".join([*outer, renamed(last)])

    @property
    def dummy(self) -> str:
        """The function whose body becomes the dummy, after the rename."""
        return f"{self.new}.__init__" if self.is_class else self.new

    def record(self, fq_call: str) -> dict:
        """The mutant's VCNP record (`verify.vcnp.VCNP_KEYS`): what V_spec checks
        and where the runner finds the raise."""
        from vexds.verify.vcnp import renamed
        *head, last = fq_call.split(".")
        return {"file": self.file, "old": self.old, "new": self.new, "dummy": self.dummy,
                "fq_call": fq_call, "new_fq_call": ".".join([*head, renamed(last)])}


def resolve_fq_call(module: str, fq_call: str) -> tuple[str, str, bool]:
    """Where fq_call is defined, read from the INSTALLED library (run it in the
    image): (source file, qualname of the def, is a class). `module` is the
    seed's `cve.location.module`; fq_call's head is that module's last part
    (`yaml.full_load`, `utils.pickle_operations`) or a class in it
    (`Prompt.text`). An inherited method resolves to the base class's def."""
    import importlib
    import inspect
    mod = importlib.import_module(module)
    parts = fq_call.split(".")
    head, last = (parts[-2], parts[-1]) if len(parts) > 1 else (None, parts[-1])
    owner = mod if head is None or head == module.rsplit(".", 1)[-1] else getattr(mod, head)
    obj = inspect.unwrap(getattr(owner, last))
    if getattr(obj, "__name__", last) != last:
        # `full_load = _impl`: the def is `_impl`, the app calls `full_load`; renaming
        # the def would leave the name the app calls (#57 review, 7c).
        raise ValueError(f"{fq_call} is bound by assignment to {obj.__qualname__}: "
                         f"the rename would miss it")
    return inspect.getsourcefile(obj), obj.__qualname__, inspect.isclass(obj)


def _all_strings(node: cst.BaseExpression) -> list[cst.SimpleString]:
    found: list[cst.SimpleString] = []

    class _S(cst.CSTVisitor):
        def visit_SimpleString(self, s: cst.SimpleString) -> None:
            found.append(s)

    node.visit(_S())
    return found


class _RenameNames(cst.CSTTransformer):
    """Rename the module-level name `old` (and its `__all__` entry) in a module:
    only names that resolve to a module-level binding (scope analysis), so a
    parameter or local that shadows it, an attribute (`x.old`) or a keyword
    argument is kept. With `methods_of`, rename instead `self.old` / `cls.old` /
    `<Class>.old` for a method of that class. Run it through `_visit`."""

    METADATA_DEPENDENCIES = (ScopeProvider,)

    def __init__(self, old: str, new: str, *, methods_of: str | None = None,
                 def_path: str | None = None, family: set[str] | None = None) -> None:
        self.old, self.new, self.methods_of, self.def_path = old, new, methods_of, def_path
        # The classes whose `self.old` / `cls.old` is the renamed method: its class
        # and that class's subclasses in the same file (`_class_family`); another
        # class's own `self.old` is kept (#57 review, 7a).
        self.family = family if family is not None else ({methods_of} if methods_of else set())
        self.skip: set[int] = set()
        self.stack: list[str] = []
        self.classes: list[str] = []
        self.renamed_def = False

    # the def itself (found by its path, so a same-named def elsewhere is kept)
    def visit_ClassDef(self, node: cst.ClassDef) -> bool:
        self.skip.add(id(node.name))
        self.stack.append(node.name.value)
        self.classes.append(node.name.value)
        return True

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool:
        self.skip.add(id(node.name))
        self.stack.append(node.name.value)
        return True

    def _leave_def(self, original, updated):
        path = ".".join(self.stack)
        self.stack.pop()
        if path == self.def_path:
            self.renamed_def = True
            return updated.with_changes(name=cst.Name(self.new))
        return updated

    def leave_ClassDef(self, original, updated):
        self.classes.pop()
        return self._leave_def(original, updated)

    def leave_FunctionDef(self, original, updated):
        return self._leave_def(original, updated)

    def visit_Attribute(self, node: cst.Attribute) -> bool:
        self.skip.add(id(node.attr))
        return True

    def visit_Arg(self, node: cst.Arg) -> bool:
        if node.keyword is not None:
            self.skip.add(id(node.keyword))
        return True

    def visit_Param(self, node: cst.Param) -> bool:
        self.skip.add(id(node.name))
        return True

    def visit_ImportAlias(self, node: cst.ImportAlias) -> bool:
        return False                    # imports are `_rename_imports`' job

    def leave_Name(self, original: cst.Name, updated: cst.Name) -> cst.Name:
        if self.methods_of is not None or original.value != self.old or id(original) in self.skip:
            return updated
        scope = self.get_metadata(ScopeProvider, original, None)
        bindings = scope[self.old] if scope is not None else set()
        if bindings and all(isinstance(b.scope, GlobalScope) for b in bindings):
            return updated.with_changes(value=self.new)
        return updated


    def leave_Attribute(self, original: cst.Attribute, updated: cst.Attribute) -> cst.Attribute:
        if self.methods_of is None or original.attr.value != self.old \
                or not isinstance(original.value, cst.Name):
            return updated
        receiver = original.value.value
        if receiver in self.family or (receiver in ("self", "cls") and self.classes
                                       and self.classes[-1] in self.family):
            return updated.with_changes(attr=cst.Name(self.new))
        return updated

    def leave_Assign(self, original: cst.Assign, updated: cst.Assign) -> cst.Assign:
        if self.methods_of is None and any(
                isinstance(t.target, cst.Name) and t.target.value == "__all__" for t in original.targets):
            for s in _all_strings(updated.value):
                if s.evaluated_value == self.old:
                    updated = updated.deep_replace(s, s.with_changes(value=s.value.replace(self.old, self.new)))
        return updated


def _class_family(tree: cst.Module, name: str) -> set[str]:
    """`name` and the classes of this module that inherit from it, directly or
    not (by the base's last name: `class B(A)`, `class B(mod.A)`)."""
    bases: dict[str, set[str]] = {}

    class _C(cst.CSTVisitor):
        def visit_ClassDef(self, node: cst.ClassDef) -> None:
            bases[node.name.value] = {
                (a.value.attr.value if isinstance(a.value, cst.Attribute) else
                 a.value.value if isinstance(a.value, cst.Name) else "") for a in node.bases}

    tree.visit(_C())
    family, grew = {name}, True
    while grew:
        grew = False
        for cls, of in bases.items():
            if cls not in family and of & family:
                family.add(cls)
                grew = True
    return family


def _visit(tree: cst.Module, transformer: cst.CSTTransformer) -> cst.Module:
    """Visit with metadata (the scopes `_RenameNames` reads)."""
    return MetadataWrapper(tree).visit(transformer)


def _module_of(file: str) -> str:
    """The dotted module a library file is imported as (`jwt/jwks_client.py` ->
    `jwt.jwks_client`, `yaml/__init__.py` -> `yaml`)."""
    parts = list(Path(file).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _resolve_from(node: cst.ImportFrom, importer: str) -> str:
    """The absolute module a `from ... import` names, relative ones resolved
    against the importing file (`from . import x` in `yaml/cyaml.py` -> `yaml`)."""
    mod = cst.Module(body=[]).code_for_node(node.module) if node.module is not None else ""
    if not node.relative:
        return mod
    package = _module_of(importer).split(".")
    if not Path(importer).name == "__init__.py":
        package = package[:-1]
    base = package[:len(package) - (len(node.relative) - 1)] if len(node.relative) > 1 else package
    return ".".join([*base, *([mod] if mod else [])])


def _rename_imports(source: str, def_file: str, old: str, new: str,
                    importer: str = "") -> str | None:
    """In another file of the library: `from <the def's module> import old` ->
    `import new` (relative imports resolved: `from . import full_load`); with no
    `as` alias, the names that import bound are renamed too. A module object bound
    to the def's module (`import yaml`, `from . import loader`, `import a.b as m`)
    has its `<module>.old` renamed. None when the file does neither (#57 review, 7b)."""
    tree = cst.parse_module(source)
    def_mod, hit, bare = _module_of(def_file), False, False
    modules: set[str] = set()           # expressions naming the def's module

    class _Imp(cst.CSTTransformer):
        def leave_Import(self, original: cst.Import, updated: cst.Import):
            for alias in original.names:
                name = cst.Module(body=[]).code_for_node(alias.name)
                if name == def_mod:
                    modules.add(alias.asname.name.value if alias.asname is not None
                                and isinstance(alias.asname.name, cst.Name) else name)
            return updated

        def leave_ImportFrom(self, original: cst.ImportFrom, updated: cst.ImportFrom):
            nonlocal hit, bare
            if isinstance(updated.names, cst.ImportStar):
                return updated
            mod = _resolve_from(original, importer)
            names = []
            for alias in updated.names:
                if isinstance(alias.name, cst.Name):
                    bound = (alias.asname.name.value if alias.asname is not None
                             and isinstance(alias.asname.name, cst.Name) else alias.name.value)
                    if mod == def_mod and alias.name.value == old:
                        hit = True
                        bare = bare or alias.asname is None
                        alias = alias.with_changes(name=cst.Name(new))
                    elif f"{mod}.{alias.name.value}" == def_mod:
                        modules.add(bound)
                names.append(alias)
            return updated.with_changes(names=names)

    out = tree.visit(_Imp())
    if bare:
        # The uses first, on the original tree, where the import still binds `old`
        # (the scopes `_RenameNames` reads), then the import itself.
        out = _visit(tree, _RenameNames(old, new)).visit(_Imp())
    renamed_attr = False
    if modules:
        from vexds.verify.spec import dotted_expr

        class _Attr(cst.CSTTransformer):
            def leave_Attribute(self, original: cst.Attribute, updated: cst.Attribute):
                nonlocal renamed_attr
                if original.attr.value == old and dotted_expr(original.value) in modules:
                    renamed_attr = True
                    return updated.with_changes(attr=cst.Name(new))
                return updated

        out = out.visit(_Attr())
    if not hit and not renamed_attr:
        return None
    return out.code


def rename_with_dummy(files: dict[str, str], target: RenameTarget) -> dict[str, str]:
    """The library side. `files` maps each file of the library package (paths
    inside site-packages, at least `target.file`) to its source; returns the
    files that change: the def's file (dummy body, then the def renamed with its
    references in that file) and, for a top-level def, every other file that
    imports it by name. Raises ValueError when the target is not in its file or
    the rename leaves the old name defined."""
    from vexds.verify.vcnp import find_def
    if target.file not in files:
        raise ValueError(f"{target.file} is not among the library's files")
    src = files[target.file]
    if find_def(ast.parse(src), target.old) is None:
        raise ValueError(f"{target.old!r} is not defined in {target.file}")
    old_dummy = f"{target.old}.__init__" if target.is_class else target.old
    src = apply_dummies(src, [old_dummy])
    *outer, last = target.old.split(".")
    new_last = target.new.rsplit(".", 1)[-1]
    if last.startswith("__"):
        raise ValueError(f"refusing to rename the special method {target.old!r}")
    tree = cst.parse_module(src)
    renamer = _RenameNames(last, new_last, methods_of=outer[-1] if outer else None,
                           def_path=target.old,
                           family=_class_family(tree, outer[-1]) if outer else None)
    src = _visit(tree, renamer).code
    if not renamer.renamed_def or find_def(ast.parse(src), target.old) is not None:
        raise ValueError(f"{target.old!r} was not renamed in {target.file}")
    out = {target.file: src}
    if not outer:                       # a top-level def can be imported elsewhere
        for rel, other in files.items():
            if rel != target.file and rel.endswith(".py"):
                changed = _rename_imports(other, target.file, last, new_last, rel)
                if changed is not None:
                    out[rel] = changed
    return out


def dummy_in_place(files: dict[str, str], target: RenameTarget) -> dict[str, str]:
    """The library side, without a rename (Jawed, 2026-10-22): fq_call's def keeps
    its name and only its body becomes the feature-off raise (the constructor's,
    when fq_call is a class). Nothing else in the library or the app changes, so
    every caller, the app included, reaches the dummy. Returns the one file that
    changes; ValueError when the target is not in its file."""
    from vexds.verify.vcnp import find_def, find_function, is_dummy
    if target.file not in files:
        raise ValueError(f"{target.file} is not among the library's files")
    src = files[target.file]
    if find_def(ast.parse(src), target.old) is None:
        raise ValueError(f"{target.old!r} is not defined in {target.file}")
    dummy = f"{target.old}.__init__" if target.is_class else target.old
    out = apply_dummies(src, [dummy])
    fn = find_function(ast.parse(out), dummy)
    if fn is None or not is_dummy(fn):
        raise ValueError(f"{dummy!r} in {target.file} could not be made a dummy")
    return {target.file: out}


def in_place_record(target: RenameTarget, fq_call: str) -> dict:
    """The VCNP record (`verify.vcnp.VCNP_KEYS`) of an in-place dummy: the names
    do not change (`new` is `old`, `new_fq_call` is `fq_call`)."""
    return {"file": target.file, "old": target.old, "new": target.old,
            "dummy": f"{target.old}.__init__" if target.is_class else target.old,
            "fq_call": fq_call, "new_fq_call": fq_call}


def rename_app_calls(app_source: str, fq_call: str) -> tuple[str, int]:
    """The app side: every call V_spec counts as a call to fq_call (the shared
    matcher, so the rewrite and the check cannot disagree) now calls the renamed
    def; a `from x import <name>` the calls go through is renamed with them.
    Returns (new source, calls rewritten); ValueError when there is none."""
    from vexds.verify.spec import _call_matches_symbol, _receiver_maps
    from vexds.verify.vcnp import renamed
    tree = cst.parse_module(app_source)
    aliases, var_to_class = _receiver_maps(tree)
    old = fq_call.rsplit(".", 1)[-1]
    new = renamed(old)
    count, bare = 0, False

    class _Calls(cst.CSTTransformer):
        def leave_Call(self, original: cst.Call, updated: cst.Call) -> cst.Call:
            nonlocal count, bare
            if not _call_matches_symbol(original.func, fq_call, aliases, var_to_class):
                return updated
            count += 1
            if isinstance(updated.func, cst.Attribute):
                return updated.with_changes(func=updated.func.with_changes(attr=cst.Name(new)))
            bare = True
            return updated.with_changes(func=cst.Name(new))

    out = tree.visit(_Calls())
    if not count:
        raise ValueError(f"the app has no call to {fq_call!r}")
    if bare:                            # `from mod import old`: the import and other uses
        out = _visit(out, _RenameNames(old, new))

        class _Imp(cst.CSTTransformer):
            def leave_ImportAlias(self, original: cst.ImportAlias, updated: cst.ImportAlias):
                if isinstance(updated.name, cst.Name) and updated.name.value == old:
                    return updated.with_changes(name=cst.Name(new))
                return updated

        out = out.visit(_Imp())
    return out.code, count
