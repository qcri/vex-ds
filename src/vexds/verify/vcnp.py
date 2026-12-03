"""VCNP's dummies (wiki/concepts/mutation-vcnp.md): what a dummy looks like and
the V_spec check, on the installed library first, then the app.

Each vulnerable function in the installed library (the seed's
`vulnerable_functions`, required; `vexds.build.vcnp_dummy`) keeps
its name and its body becomes the feature-off raise shared with the dead guard
and CNP (verify/feature_off.py,
wiki/decisions/2026-10-21-feature-off-expected-error.md):

    def construct_python_object_new(self, suffix, node):
        raise NotImplementedError("feature disabled")

When a target is a class (pyjwt's `PyJWKClient`), its `__init__` becomes the
dummy. The app is the parent's. The runner finds the dummies through
`harness.json` (`vcnp`), because a body that only raises `NotImplementedError` is
common in real libraries (abstract methods) and is not ours by its shape alone.
"""

from __future__ import annotations

import ast
from pathlib import Path

from vexds.verify.feature_off import is_feature_off_raise

#: The keys of a VCNP mutant's record (`MutationResult.vcnp`, `harness.json`
#: `vcnp`): the call the app makes, and the dummies, each {file (path inside
#: site-packages), function (the one holding the raise), door (it is fq_call's
#: own def)}. Optional: `originals`, the hash of each installed file a dummy
#: replaced (checked at replay).
VCNP_KEYS = ("fq_call", "dummies")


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


def check_installed(vcnp: dict, app_source: str | dict[str, str], site_packages: Path,
                    reach_via: tuple[str, ...] | list[str] = (), *,
                    manifest: str | None = None, library: str | None = None) -> tuple[bool, str]:
    """V_spec for a VCNP mutant with record `vcnp` (`VCNP_KEYS`), on the library
    installed under `site_packages`: every dummy's function is defined and is a
    dummy; the app (the parent's) still calls `fq_call`, the call by which
    the dummies are reached; and `manifest` still declares `library` (L), as for
    component_not_present (`spec.manifest_mentions`, #180). With `reach_via` (a
    transitive app whose M is a dependency, not in the workdir) a call to the
    wrapper counts: it reaches `fq_call` inside M. `app_source` may be a staged
    app's files (path -> source, #109): the calls are counted over all of them.
    Returns (ok, detail)."""
    missing = [k for k in VCNP_KEYS if not vcnp.get(k)]
    if missing:
        return False, f"library: the VCNP record lacks {', '.join(missing)}"
    done = []
    for d in vcnp["dummies"]:
        file, function = d.get("file", ""), d.get("function", "")
        try:
            lib = ast.parse((Path(site_packages) / file).read_text())
        except OSError:
            return False, f"library: {file} is not installed under {site_packages}"
        except SyntaxError as exc:
            return False, f"library: {file} does not parse: {exc.msg}"
        fn = find_function(lib, function)
        if fn is None:
            return False, f"library: `{function}` is not defined in {file}"
        if not is_dummy(fn):
            return False, f"library: `{function}` in {file} is not a dummy"
        done.append(f"`{function}`")
    from vexds.verify.spec import _all_location_calls, app_sink_sites, manifest_mentions
    import libcst as cst
    if isinstance(app_source, dict):
        calls = sum(app_sink_sites(app_source, vcnp["fq_call"], reach_via).values())
    else:
        try:
            app = cst.parse_module(app_source)
        except cst.ParserSyntaxError as exc:
            return False, f"app: parse error: {exc}"
        calls = len(_all_location_calls(app, vcnp["fq_call"], reach_via))
    via = f" or {', '.join(f'`{w}`' for w in reach_via)}" if reach_via else ""
    if not calls:
        return False, f"app: no call to `{vcnp['fq_call']}`{via}"
    # The dummies are in the installed L, so the manifest must still declare L: a
    # program whose manifest dropped it would be a CNP sample, not a VCNP one.
    if manifest is None:
        return False, "manifest: no manifest supplied to check"
    if library and not manifest_mentions(manifest, library):
        return False, f"manifest: no longer declares `{library}`"
    return True, (f"library: {', '.join(done)} {'is a dummy' if len(done) == 1 else 'are dummies'}; "
                  f"app: {calls} call(s) to `{vcnp['fq_call']}`{via}"
                  + (f"; manifest: declares `{library}`" if library else ""))
