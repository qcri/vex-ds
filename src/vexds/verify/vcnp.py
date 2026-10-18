"""VCNP's dummy function: what one looks like, and the V_spec check that a
library file holds it (wiki/concepts/mutation-vcnp.md, "Current: the dummy
function", a test decided 2026-10-18).

Every function the CVE's upstream fix changes is replaced, in the mutant's image,
by a dummy with the same name and signature whose body only raises:

    def _substitute_utcp_args(self, command, tool_args):
        class VexdsVcnpRemoved(RuntimeError):
            pass
        raise VexdsVcnpRemoved('VEXDS-VCNP: vulnerable code removed')

The error is a subclass of an error the real function already raises (else the
library's base error, else RuntimeError), so the app's own `except` still catches
it; its class name, `VexdsVcnpRemoved`, is what the runner's trace records for an
unhandled error, and the message is what an app that echoes errors shows. The
transformer that writes dummies is `vexds.build.vcnp_dummy`; the probes that read
them at run time are `vcnp_dummy_reached` and `vcnp_handled`.
"""

from __future__ import annotations

import ast

#: The class every dummy raises (a local subclass of the chosen base error).
ERROR_CLASS = "VexdsVcnpRemoved"
#: The message every dummy raises with, and the text an echoing app shows.
MARKER = "VEXDS-VCNP: vulnerable code removed"


def find_function(tree: ast.Module, qualname: str) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    """The def named by `qualname` (`func`, `Class.method`, `Outer.Inner.method`):
    each leading part must be a class at that level, the last a function."""
    *classes, name = qualname.split(".")
    body: list[ast.stmt] = tree.body
    for part in classes:
        cls = next((n for n in body if isinstance(n, ast.ClassDef) and n.name == part), None)
        if cls is None:
            return None
        body = cls.body
    return next((n for n in body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                 and n.name == name), None)


def is_dummy(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """The body is exactly a dummy: the local error class, then the raise of it
    with the marker."""
    body = fn.body
    if len(body) != 2:
        return False
    cls, stmt = body
    if not (isinstance(cls, ast.ClassDef) and cls.name == ERROR_CLASS and len(cls.bases) == 1):
        return False
    if not isinstance(stmt, ast.Raise) or not isinstance(stmt.exc, ast.Call):
        return False
    call = stmt.exc
    return (isinstance(call.func, ast.Name) and call.func.id == ERROR_CLASS
            and len(call.args) == 1 and isinstance(call.args[0], ast.Constant)
            and call.args[0].value == MARKER and not call.keywords)


def dummies_applied(source: str, functions: list[str]) -> tuple[bool, str]:
    """V_spec for a VCNP mutant: in the installed library file `source`, every
    function in `functions` (qualnames) is a dummy. Returns (ok, detail)."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return False, f"the library file does not parse: {exc.msg}"
    missing, real = [], []
    for qualname in functions:
        fn = find_function(tree, qualname)
        if fn is None:
            missing.append(qualname)
        elif not is_dummy(fn):
            real.append(qualname)
    if not functions:
        return False, "no dummy target given"
    if missing or real:
        parts = ([f"not found: {', '.join(missing)}"] if missing else []) + \
                ([f"still the real code: {', '.join(real)}"] if real else [])
        return False, "; ".join(parts)
    return True, f"dummy in place: {', '.join(functions)}"


def dummies_in(source: str) -> list[str]:
    """The qualnames of every dummy in a file (any nesting of classes), in
    source order. The runner uses the same rule to find the dummies a run
    reached without being told the targets."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    out: list[str] = []

    def walk(body: list[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                walk(node.body, f"{prefix}{node.name}.")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and is_dummy(node):
                out.append(prefix + node.name)

    walk(tree.body, "")
    return out
