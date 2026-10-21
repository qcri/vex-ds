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


# --------------------------------------------------------------------------
# The renamed dummy (Jawed, 2026-10-21): the dummy goes on the seed's fq_call,
# the def is renamed in the library so the old name no longer exists there, and
# the app is rewritten to call the new name. V_spec checks the library first,
# then the app (`renamed_dummy_applied`).
# --------------------------------------------------------------------------

#: How a renamed def is spelled: a neutral name (option b, 2026-10-21), so the
#: app does not announce the label. The sample records the old -> new mapping.
RENAME_SUFFIX = "_v2"


def renamed(name: str) -> str:
    """The new name of a renamed def (`full_load` -> `full_load_v2`)."""
    return name + RENAME_SUFFIX


def find_def(tree: ast.Module, qualname: str) -> ast.AST | None:
    """Like `find_function`, but the last part may also be a class."""
    *classes, name = qualname.split(".")
    body: list[ast.stmt] = tree.body
    for part in classes:
        cls = next((n for n in body if isinstance(n, ast.ClassDef) and n.name == part), None)
        if cls is None:
            return None
        body = cls.body
    return next((n for n in body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                 and n.name == name), None)


def renamed_dummy_applied(library_source: str, app_source: str, *, old: str, new: str,
                          dummy: str, fq_call: str, new_fq_call: str) -> tuple[bool, str]:
    """V_spec for a renamed-dummy VCNP mutant, library first, then the app.

    Library (the installed file that defined fq_call): `old` (the def's qualname
    before, `Prompt.text`) is gone, `new` (`Prompt.text_v2`) is there, and `dummy`
    (the function whose body was replaced: `new` itself, or `new.__init__` when
    fq_call is a class) is a dummy. App: no call to `fq_call` is left, and at
    least one call to `new_fq_call` exists (the call the dummy is reached by).
    Returns (ok, detail)."""
    try:
        lib = ast.parse(library_source)
    except SyntaxError as exc:
        return False, f"library: the file does not parse: {exc.msg}"
    if find_def(lib, old) is not None:
        return False, f"library: `{old}` is still defined"
    if find_def(lib, new) is None:
        return False, f"library: `{new}` is not defined"
    fn = find_function(lib, dummy)
    if fn is None or not is_dummy(fn):
        return False, f"library: `{dummy}` is not a dummy"
    from vexds.verify.spec import _all_location_calls
    import libcst as cst
    try:
        app = cst.parse_module(app_source)
    except cst.ParserSyntaxError as exc:
        return False, f"app: parse error: {exc}"
    left, calls = len(_all_location_calls(app, fq_call)), len(_all_location_calls(app, new_fq_call))
    if left:
        return False, f"app: {left} call(s) to `{fq_call}` left"
    if not calls:
        return False, f"app: no call to `{new_fq_call}`"
    return True, f"library: `{old}` renamed to `{new}`, `{dummy}` is a dummy; app: {calls} call(s) to `{new_fq_call}`"
