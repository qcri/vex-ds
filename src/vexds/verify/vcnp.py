"""VCNP's renamed dummy (wiki/concepts/mutation-vcnp.md; Jawed, 2026-10-21):
what a dummy looks like, the name rule, and the V_spec check, library first,
then the app.

The seed's fq_call is resolved to its def in the installed library; that def is
renamed (`renamed`) and its body becomes the feature-off raise shared with the
dead guard and CNP (verify/feature_off.py,
wiki/decisions/2026-10-21-feature-off-expected-error.md):

    def full_load_v2(stream):
        raise NotImplementedError("feature disabled")

When fq_call is a class (pyjwt's `PyJWKClient`), the class is renamed and its
`__init__` becomes the dummy. The app is rewritten to call the new name. The
transformer is `vexds.build.vcnp_dummy`; the runner finds the dummy through
`harness.json` (`vcnp`), because a body that only raises `NotImplementedError` is
common in real libraries (abstract methods) and is not ours by its shape alone.
"""

from __future__ import annotations

import ast
from pathlib import Path

from vexds.verify.feature_off import is_feature_off_raise

#: How a renamed def is spelled: a neutral name (option b, 2026-10-21), so the
#: app does not announce the label. The sample records the old -> new mapping.
RENAME_SUFFIX = "_v2"

#: The keys of a VCNP mutant's record (`MutationResult.vcnp`, `harness.json`
#: `vcnp`): the library file (path inside site-packages), the def's qualname
#: before and after, the function holding the raise, and the call the app made
#: before and makes now.
VCNP_KEYS = ("file", "old", "new", "dummy", "fq_call", "new_fq_call")


def renamed(name: str) -> str:
    """The new name of a renamed def (`full_load` -> `full_load_v2`)."""
    return name + RENAME_SUFFIX


def find_function(tree: ast.Module, qualname: str) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    """The def named by `qualname` (`func`, `Class.method`, `Outer.Inner.method`):
    each leading part must be a class at that level, the last a function."""
    node = find_def(tree, qualname)
    return node if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else None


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


def is_dummy(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """The body is exactly the feature-off raise."""
    return len(fn.body) == 1 and is_feature_off_raise(fn.body[0])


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
    if old == new:
        return _in_place_applied(lib, app_source, old=old, dummy=dummy, fq_call=fq_call)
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


def _in_place_applied(lib: ast.Module, app_source: str, *, old: str, dummy: str,
                      fq_call: str) -> tuple[bool, str]:
    """V_spec for an in-place dummy (no rename, Jawed 2026-10-22): `old` is still
    defined, `dummy` (`old`, or `old.__init__` for a class) is a dummy, and the app
    still calls `fq_call` (it is the parent's), so the dummy is what it reaches."""
    if find_def(lib, old) is None:
        return False, f"library: `{old}` is not defined"
    fn = find_function(lib, dummy)
    if fn is None or not is_dummy(fn):
        return False, f"library: `{dummy}` is not a dummy"
    from vexds.verify.spec import _all_location_calls
    import libcst as cst
    try:
        app = cst.parse_module(app_source)
    except cst.ParserSyntaxError as exc:
        return False, f"app: parse error: {exc}"
    calls = len(_all_location_calls(app, fq_call))
    if not calls:
        return False, f"app: no call to `{fq_call}`"
    return True, f"library: `{dummy}` is a dummy; app: {calls} call(s) to `{fq_call}`"


def check_installed(vcnp: dict, app_source: str, site_packages: Path) -> tuple[bool, str]:
    """`renamed_dummy_applied` on the library file installed under
    `site_packages`, for a VCNP mutant's record `vcnp` (`VCNP_KEYS`)."""
    missing = [k for k in VCNP_KEYS if not vcnp.get(k)]
    if missing:
        return False, f"library: the VCNP record lacks {', '.join(missing)}"
    path = Path(site_packages) / vcnp["file"]
    try:
        library_source = path.read_text()
    except OSError:
        return False, f"library: {vcnp['file']} is not installed under {site_packages}"
    return renamed_dummy_applied(
        library_source, app_source, old=vcnp["old"], new=vcnp["new"], dummy=vcnp["dummy"],
        fq_call=vcnp["fq_call"], new_fq_call=vcnp["new_fq_call"])
