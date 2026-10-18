"""VCNP, form `dummy_function`: the functions the CVE's upstream fix changes
become dummies in one library file (wiki/concepts/mutation-vcnp.md, "Current:
the dummy function", a test decided 2026-10-18).

`apply_dummies` rewrites the SOURCE of one installed library file; building the
mutant's image around it (the library copy in site-packages, version unchanged)
is a separate step. Only the target bodies change: the name, signature,
decorators and everything else in the file stay byte-identical (libcst).

What a dummy looks like, and the V_spec check that a file holds one, are in
`vexds.verify.vcnp`.
"""

from __future__ import annotations

import ast
import builtins
from dataclasses import dataclass

import libcst as cst

from vexds.verify.vcnp import ERROR_CLASS, MARKER


@dataclass(frozen=True)
class DummyTarget:
    """One function to replace. `file` is its path inside site-packages
    (`utcp_cli/cli_communication_protocol.py`), `function` its qualname in that
    file (`CliCommunicationProtocol._substitute_utcp_args`), `raises` the base
    error of the dummy's exception: a builtin, or a name the module binds at
    top level (`ConstructorError` in yaml/constructor.py)."""
    file: str
    function: str
    raises: str = "RuntimeError"


def _module_binds(tree: ast.Module, name: str) -> bool:
    """`name` is bound at the module's top level (class, def, import, assignment)."""
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return True
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                if bound == name:
                    return True
        if isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                return True
    return False


def _is_builtin_error(name: str) -> bool:
    obj = getattr(builtins, name, None)
    return isinstance(obj, type) and issubclass(obj, BaseException)


def _dummy_body(base: str) -> list[cst.BaseStatement]:
    text = f"class {ERROR_CLASS}({base}):\n    pass\nraise {ERROR_CLASS}({MARKER!r})\n"
    return list(cst.parse_module(text).body)


class _Replace(cst.CSTTransformer):
    def __init__(self, targets: dict[str, str]) -> None:
        self.targets = targets          # qualname -> base error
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
        base = self.targets.get(qualname)
        if base is None:
            return updated
        self.done.add(qualname)
        return updated.with_changes(body=cst.IndentedBlock(body=_dummy_body(base)))


def apply_dummies(source: str, targets: list[DummyTarget]) -> str:
    """Replace each target function's body in `source` (one library file) by a
    dummy. Raises ValueError when a target is not a top-level function or a
    method in that file (a function nested in another function is refused: its
    qualname is ambiguous), or when its `raises` is neither a builtin error nor a
    name the module binds."""
    if not targets:
        raise ValueError("no dummy target given")
    files = {t.file for t in targets}
    if len(files) != 1:
        raise ValueError(f"apply_dummies rewrites one file at a time, got {sorted(files)}")
    tree = ast.parse(source)
    from vexds.verify.vcnp import find_function
    wanted: dict[str, str] = {}
    for t in targets:
        if find_function(tree, t.function) is None:
            raise ValueError(f"{t.function!r} is not a function or method in {t.file}")
        if not (_is_builtin_error(t.raises) or _module_binds(tree, t.raises)):
            raise ValueError(f"raises {t.raises!r} is neither a builtin error nor a name "
                             f"{t.file} binds at top level")
        wanted[t.function] = t.raises
    replacer = _Replace(wanted)
    out = cst.parse_module(source).visit(replacer)
    left = set(wanted) - replacer.done
    if left:   # find_function and the transformer disagree: never write half a mutant
        raise ValueError(f"not replaced: {sorted(left)}")
    return out.code
