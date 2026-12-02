"""V_spec: libcst structural checks, the shared taint set, Xi_cwe sanitizers and call matching.

Split out of the former single verify.py; see vexds.verify for the full contract.
"""

from __future__ import annotations

import builtins
from typing import TYPE_CHECKING

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
import libcst as cst
import yaml
from vexds.spec.models import VSpecSpec, VexJustification, is_transitive


if TYPE_CHECKING:
    from vexds.spec.models import Seed, VulnLocation


# --------------------------------------------------------------------------
# V_spec -- AST-level structural check
# --------------------------------------------------------------------------


@dataclass
class VSpecResult:
    ok: bool
    location_calls_found: int
    detail: str
    #: The `reach_via` wrappers whose calls `location_calls_found` counts in place of
    #: fq_call's (a transitive app whose M is a dependency); empty otherwise.
    via: tuple[str, ...] = ()


def _dotted_name(node: cst.BaseExpression) -> str | None:
    """`a.b.c` for a Name / Attribute chain, else None."""
    if isinstance(node, cst.Name):
        return node.value
    if isinstance(node, cst.Attribute):
        head = _dotted_name(node.value)
        return None if head is None else f"{head}.{node.attr.value}"
    return None


# Python's builtin names: a bare call to one the module does not import or define is
# the builtin (`open`), not a target whose last part has the same name.
_BUILTINS = frozenset(dir(builtins))

# The module a name the app defines itself resolves to: shares no component with
# any target, so `_consistent` never takes it for one.
LOCAL = "<local>"


def _receiver_maps(tree: cst.Module) -> tuple[dict[str, str], dict[str, str]]:
    """Pre-scan a module for the two receiver-resolution maps the sink matcher
    (`_call_matches`) uses:

      * alias_to_module : each imported local name -> the real dotted name it binds
                          ``import X as Y``          -> {Y: X}     (``import a.b as Y`` -> {Y: a.b})
                          ``from X import f as g``   -> {g: X.f}
                          ``from X import f``        -> {f: X.f}
                          so ``Y.load`` resolves to ``X.load`` and ``g(...)`` to ``X.f``
      * var_to_class    : ``v = Head(...)``  -> {v: Head} (so ``v.attr`` resolves to
                          ``Head.attr`` -- an instance-method call via a local var)

    Imports are collected tree-wide (a function-local ``from yaml import load as l``
    counts); a local name bound to two different real names is left out, so it
    resolves as before (by its own name). Relative imports (``from . import f``)
    and ``import *`` name no module and are left out too. A function or class the
    module defines itself (not a method) binds its name to ``<local>.<name>``, so
    the app's own ``def load(p)`` is never ``yaml.load``. Constructor vars are
    collected tree-wide but only for single-name ``v = Name(...)`` assignments --
    a cheap local heuristic, no general data-flow.
    """
    bound: dict[str, set[str]] = {}

    class _Imports(cst.CSTVisitor):
        def visit_Import(self, node: cst.Import) -> None:
            for alias in node.names:
                if alias.asname is not None and isinstance(alias.asname.name, cst.Name):
                    real = _dotted_name(alias.name)
                    if real is not None:
                        bound.setdefault(alias.asname.name.value, set()).add(real)

        def visit_ImportFrom(self, node: cst.ImportFrom) -> None:
            if node.relative or node.module is None or isinstance(node.names, cst.ImportStar):
                return
            module = _dotted_name(node.module)
            if module is None:
                return
            for alias in node.names:
                if not isinstance(alias.name, cst.Name):
                    continue
                local = (alias.asname.name.value
                         if alias.asname is not None and isinstance(alias.asname.name, cst.Name)
                         else alias.name.value)
                bound.setdefault(local, set()).add(f"{module}.{alias.name.value}")

    class _Defs(cst.CSTVisitor):
        def __init__(self) -> None:
            self.in_class = 0

        def visit_ClassDef(self, node: cst.ClassDef) -> None:
            if not self.in_class:
                bound.setdefault(node.name.value, set()).add(f"{LOCAL}.{node.name.value}")
            self.in_class += 1

        def leave_ClassDef(self, node: cst.ClassDef) -> None:
            self.in_class -= 1

        def visit_FunctionDef(self, node: cst.FunctionDef) -> None:
            if not self.in_class:
                bound.setdefault(node.name.value, set()).add(f"{LOCAL}.{node.name.value}")

    tree.visit(_Imports())
    tree.visit(_Defs())
    alias_to_module = {local: next(iter(reals)) for local, reals in bound.items() if len(reals) == 1}

    var_to_class: dict[str, str] = {}

    class _Assigns(cst.CSTVisitor):
        def visit_Assign(self, node: cst.Assign) -> None:
            if (
                len(node.targets) == 1
                and isinstance(node.targets[0].target, cst.Name)
                and isinstance(node.value, cst.Call)
                and isinstance(node.value.func, cst.Name)
            ):
                var_to_class[node.targets[0].target.value] = node.value.func.value

    tree.visit(_Assigns())
    return alias_to_module, var_to_class


def _consistent(real: str, target: str) -> bool:
    """Whether an imported real dotted name can be `target`'s: they share a
    component at the front of one of them (``ply.yacc`` / ``yacc.yacc``,
    ``config_ingest.parse_config`` / itself, ``pandas.io.parquet.read_parquet`` /
    ``pandas.read_parquet``, ``titiler.xarray.factory.TilerFactory`` /
    ``TilerFactory``). ``json.load`` is not ``yaml.load``. A re-export may live
    under another module path, so the rest of the path is not compared."""
    r, t = real.split("."), target.split(".")
    return t[0] in r or r[0] in t


def _call_matches_symbol(
    func: cst.BaseExpression,
    target: str,
    alias_to_module: dict[str, str],
    var_to_class: dict[str, str],
) -> bool:
    """Whether `func` resolves to the single dotted symbol `target`.

    Matched forms for a two-part ``Head.attr`` target:
      Head.attr(...)        module fn / classmethod on the class name
      alias.attr(...)       ``import Head as alias`` (or ``import pkg.Head as alias``)
      v.attr(...)           ``v = Head(...)`` then ``v.attr(...)``  (instance via var)
      Head(...).attr(...)   instance method on a fresh object       (instance chain)
    plus bare ``attr(...)``. A target that names its package, ``pkg.Head.attr``, also
    matches ``alias.Head.attr(...)`` after ``import pkg as alias`` (or ``pkg.Head.attr(...)``
    after ``import pkg``): see the chain branch below. Instance forms are gated on the receiver resolving to
    ``Head`` -- an unrelated ``foo.attr(...)`` is NOT matched, so module/classmethod
    checks are not loosened.

    A name the module imports is followed to the real dotted name it binds
    (`_receiver_maps`): ``from yaml import load as l; l(x)`` is ``yaml.load``,
    ``from config_ingest import parse_config as pc; pc(x)`` is
    ``config_ingest.parse_config``, and ``from json import load; load(f)`` is NOT
    ``yaml.load`` (`_consistent`), nor is the module's own ``def load``. A bare name
    the module neither imports nor defines (a star import) still matches by its
    last component, unless it is a builtin: ``open(p)`` is never ``pdfplumber.open``.

    A many-part dotted symbol (``pkg.mod.Cls.method`` -- the fully-qualified shape
    a ``reach_via`` wrapper is declared as) is resolved by its LAST two components
    (``Cls.method``): an app references an imported wrapper by that local shape,
    never by its full package path. For the two-part targets every existing seed
    uses, ``parts[-2]`` is ``parts[0]``.
    """
    parts = target.split(".")
    last = parts[-1]
    head = parts[-2] if len(parts) >= 2 else None
    prefix = ".".join(parts[:-1])

    def receiver_is_head(name: str) -> bool:
        real = alias_to_module.get(name, name)
        return real.split(".")[-1] == head and _consistent(real, prefix)

    if isinstance(func, cst.Attribute) and func.attr.value == last and head is not None:
        base = func.value
        if isinstance(base, cst.Name):
            name = base.value
            if name not in alias_to_module and name in var_to_class:
                name = var_to_class[name]
            return receiver_is_head(name)
        if isinstance(base, cst.Call) and isinstance(base.func, cst.Name):
            return receiver_is_head(base.func.value)
        if isinstance(base, cst.Attribute) and len(parts) >= 3:
            # A submodule reached through its package (``import pyarrow as pa;
            # pa.ipc.open_stream(...)``), only for a target that names the package
            # (``pyarrow.ipc.open_stream``, e.g. a seed's V_spec `must_call`): the receiver,
            # its first name followed through the imports, must BE the target's prefix. So
            # ``otherlib.ipc``, ``settings.ipc`` (``from cfg import settings``) and the app's
            # own ``Cfg.ipc`` never match, and a two-part target (``ipc.open_stream``, a
            # seed's fq_call) matches exactly what it matched before this branch (#164 review).
            dotted = _dotted_name(base)
            if dotted is None:
                return False
            first, _, rest = dotted.partition(".")
            real = alias_to_module.get(first, first)
            if real.startswith(LOCAL + "."):
                return False
            return f"{real}.{rest}" == prefix
        return False
    if isinstance(func, cst.Name):
        real = alias_to_module.get(func.value)
        if real is None:
            # Neither imported nor defined: a star import's name, or a builtin. A
            # bare `open(p)` is builtins.open, never `pdfplumber.open` (#101 review).
            return func.value == last and func.value not in _BUILTINS
        return real.split(".")[-1] == last and _consistent(real, target)
    return False


def _call_matches(
    func: cst.BaseExpression,
    target: str,
    alias_to_module: dict[str, str],
    var_to_class: dict[str, str],
    reach_via: tuple[str, ...] | list[str] = (),
) -> bool:
    """THE single source of truth for "is this Call.func a call to the sink
    `target` (dotted ``c.loc``)". Shared by V_spec (`_all_location_calls`) and Mut
    (`mutate._matches_location`) so the two can NEVER drift.

    `reach_via` (default empty -> unchanged behaviour) carries the seed's
    transitive wrapper symbol(s): when the CVE'd sink lives 1+ hops down the dep
    graph, app.py calls ``M.wrapper`` rather than ``L.c.loc``, so a call to any
    reach_via symbol is ALSO counted as a call to the sink. This is Option A of
    the transitive handoff -- an alias that lets the cheap-AST V_spec (and the
    mutator, which shares this matcher) treat the wrapper call site as the sink
    site. See `_call_matches_symbol` for the per-symbol matched call forms.
    """
    if _call_matches_symbol(func, target, alias_to_module, var_to_class):
        return True
    for wrapper in reach_via:
        if _call_matches_symbol(func, wrapper, alias_to_module, var_to_class):
            return True
    return False


def _all_location_calls(
    tree: cst.Module, target: str, reach_via: tuple[str, ...] | list[str] = ()
) -> list[cst.Call]:
    """Return every Call node whose dotted-name resolves to `target` (or, in
    transitive mode, to any `reach_via` wrapper symbol), using the shared matcher
    (`_call_matches`) + pre-scan (`_receiver_maps`) that mutate.py also uses. See
    `_call_matches` for the matched call forms.
    """
    alias_to_module, var_to_class = _receiver_maps(tree)
    found: list[cst.Call] = []

    class _V(cst.CSTVisitor):
        def visit_Call(self, call: cst.Call) -> None:
            if _call_matches(call.func, target, alias_to_module, var_to_class, reach_via):
                found.append(call)

    tree.visit(_V())
    return found


def _defines_function(tree: cst.Module, name: str) -> bool:
    """True iff the module defines a `def name(...)` (at any nesting, incl. a
    method inside a class)."""
    class _V(cst.CSTVisitor):
        def __init__(self) -> None:
            self.found = False

        def visit_FunctionDef(self, node: cst.FunctionDef) -> None:
            if node.name.value == name:
                self.found = True

    v = _V()
    tree.visit(v)
    return v.found


def resolve_wrapper_file(seed: "Seed", root: Path) -> tuple[str, str] | None:
    """Locate the transitive wrapper file (M) that makes the real sink call.

    For a transitive (P->M->L) seed, app.py (P) only calls the wrapper package
    M via `location.reach_via`; the actual `location.fq_call` (e.g. yaml.load)
    lives inside M. This finds M's source file under `root` (the sandbox workdir
    or the fixture dir -- same logic, different root), returning
    `(path-relative-to-root, file-content)`, or None for a non-transitive seed /
    when the wrapper package cannot be found.

    Primary anchor: the file that DEFINES the reach_via leaf function (e.g.
    `def parse_config`). This is MUTATION-INVARIANT -- a `vulnerable_code_not_present`
    mutant rewrites the sink call away (yaml.load -> yaml.safe_load), so anchoring
    on the sink would fail to locate M once mutated (and V_spec would wrongly fall
    back to app.py and reject a correctly-mutated sample). The wrapper function's
    NAME is untouched by any mutation, so it is a stable anchor. Falls back to a
    direct-sink search for wrappers whose entry symbol isn't a plain `def`.
    """
    loc = seed.cve.location
    # `Seed` validates these agree; the guards stay because a copied seed is not re-validated.
    if seed.app is None or not is_transitive(seed) or not loc.reach_via:
        return None
    parts = loc.reach_via[0].split(".")
    pkg, leaf = parts[0], parts[-1]
    pkg_dir = Path(root) / pkg
    if not pkg_dir.is_dir():
        return None
    sink_fallback: tuple[str, str] | None = None
    for py in sorted(pkg_dir.rglob("*.py")):
        try:
            content = py.read_text()
            tree = cst.parse_module(content)
        except (OSError, UnicodeDecodeError, cst.ParserSyntaxError):
            continue
        if _defines_function(tree, leaf):
            return py.relative_to(root).as_posix(), content
        if sink_fallback is None and _all_location_calls(tree, loc.fq_call):
            sink_fallback = (py.relative_to(root).as_posix(), content)
    return sink_fallback


def _ancestors_contain_false_guard(tree: cst.Module, call: cst.Call) -> bool:
    """True iff the given Call node sits inside the *body* of an `if False:`.

    Counts only the body branch, NOT the orelse/else branch -- calls in the
    else branch of `if False:` are live, not dead. We hook into libcst's
    per-attribute visitors `visit_If_body` / `leave_If_body` so the depth
    counter only ticks while traversing the body subtree of an `If(False)`.
    """
    target_id = id(call)

    class _V(cst.CSTVisitor):
        def __init__(self) -> None:
            super().__init__()
            self.depth_under_false = 0
            self.found_under_false = False

        @staticmethod
        def _is_false_test(node: cst.If) -> bool:
            return isinstance(node.test, cst.Name) and node.test.value == "False"

        def visit_If_body(self, node: cst.If) -> None:
            if self._is_false_test(node):
                self.depth_under_false += 1

        def leave_If_body(self, node: cst.If) -> None:
            if self._is_false_test(node):
                self.depth_under_false -= 1

        def visit_Call(self, node: cst.Call) -> None:
            if id(node) == target_id and self.depth_under_false > 0:
                self.found_under_false = True

    v = _V()
    tree.visit(v)
    return v.found_under_false


# Shell sinks whose danger is the `shell=True` keyword, not the callable.
# For these, `vulnerable_code_not_present` neutralizes the shell (shell=False +
# shlex.split) rather than removing the callable, so the structural
# postcondition is "no call to the sink still carries shell=True" -- NOT
# "the callable is gone". (Mirrors mutate._SHELL_SINKS.)
_SHELL_SINKS = {"subprocess.run", "subprocess.Popen"}

# Keyword-gated sinks: danger is the PRESENCE of a keyword arg (e.g. picklefile=),
# not the callable. vcnp drops the keyword, vcca makes its value constant. So the
# vcnp structural postcondition is "no call still carries the gate keyword", and
# vcca requires the gate keyword's value to be constant. (Mirrors mutate._GATED_SINKS.)
_GATED_SINKS = {"yacc.yacc": "picklefile"}


def _call_has_kwarg(call: cst.Call, name: str) -> bool:
    return any(
        isinstance(a.keyword, cst.Name) and a.keyword.value == name
        for a in call.args
    )


def _call_has_shell_true(call: cst.Call) -> bool:
    for arg in call.args:
        if (
            arg.keyword is not None
            and isinstance(arg.keyword, cst.Name)
            and arg.keyword.value == "shell"
            and isinstance(arg.value, cst.Name)
            and arg.value.value == "True"
        ):
            return True
    return False


def _fluent_constructor(call: cst.Call) -> cst.Call | None:
    """For a fluent instance sink `Head(...).method(...)`, return the `Head(...)`
    constructor Call (whose args carry the adversary input), else None.

    For a fluent instance sink the adversary-controlled data enters at the
    CONSTRUCTOR, not the sink method -- e.g. `Prompt(body).text()` (positional)
    or `Prompter(template_text=body).render()` (keyword). The sink method
    (`.text()`, `.render()`) is often arg-less, so the vcca / V_spec constant
    check must also look at the constructor's args, or it trivially "passes"
    while the taint survives.
    """
    f = call.func
    if isinstance(f, cst.Attribute) and isinstance(f.value, cst.Call):
        return f.value
    return None


def _arg_value_is_constant(v: cst.BaseExpression) -> bool:
    """True iff `v` is a literal constant.

    Literals accepted: SimpleString (bytes come through as SimpleString with a
    leading 'b'), Integer, Float, Imaginary, Name 'True'/'False'/'None', a
    negative number, adjacent strings, and a dict / list / tuple / set whose items
    are all constants (a harmless value recorded as `{'sample_transforms': b'..'}`,
    monai). F-strings and unpacking (`*x`, `**x`) are rejected (they may carry taint).
    """
    if isinstance(v, (cst.SimpleString, cst.Integer, cst.Float, cst.Imaginary)):
        return True
    if isinstance(v, cst.Name) and v.value in ("True", "False", "None"):
        return True
    if isinstance(v, cst.UnaryOperation) and isinstance(v.operator, cst.Minus):
        return isinstance(v.expression, (cst.Integer, cst.Float, cst.Imaginary))
    if isinstance(v, cst.ConcatenatedString):
        return _arg_value_is_constant(v.left) and _arg_value_is_constant(v.right)
    if isinstance(v, cst.Dict):
        return all(isinstance(e, cst.DictElement) and _arg_value_is_constant(e.key)
                   and _arg_value_is_constant(e.value) for e in v.elements)
    if isinstance(v, (cst.List, cst.Tuple, cst.Set)):
        return all(isinstance(e, cst.Element) and _arg_value_is_constant(e.value)
                   for e in v.elements)
    return False


def _carries_taint(value: cst.BaseExpression, tainted: set[str]) -> bool:
    """The value reads a tainted name anywhere inside it (`body`, `req.data`,
    `{"message": body}`), `self` / `cls` aside: a parameter, but the object, not
    the request. Shared by the VCCA mutation and its V_spec check."""
    return bool((_names_in(value) - {"self", "cls"}) & tainted)


def _receiver_constructor_calls(tree: cst.Module, call: cst.Call,
                                var_to_class: dict[str, str]) -> list[cst.Call]:
    """For a sink called on a variable (`p.render()`), the constructor calls that
    built it (`p = Prompter(template_text=body)`): where the request enters, as a
    fluent call's constructor (VCCA's V_spec checks their arguments too)."""
    f = call.func
    if not (isinstance(f, cst.Attribute) and isinstance(f.value, cst.Name)
            and f.value.value in var_to_class):
        return []
    var, cls = f.value.value, var_to_class[f.value.value]
    found: list[cst.Call] = []

    class _A(cst.CSTVisitor):
        def visit_Assign(self, node: cst.Assign) -> None:
            if (len(node.targets) == 1 and isinstance(node.targets[0].target, cst.Name)
                    and node.targets[0].target.value == var and isinstance(node.value, cst.Call)
                    and isinstance(node.value.func, cst.Name) and node.value.func.value == cls):
                found.append(node.value)

    tree.visit(_A())
    return found


def _call_args_all_constant(call: cst.Call, gate_kwarg: str | None = None,
                            tainted: set[str] | None = None,
                            constant_stars: set[str] | frozenset[str] = frozenset()) -> bool:
    """True iff the location call takes only constant-literal adversary inputs.

    Checks the sink call's own POSITIONAL args, AND its keyword args whose value
    carries taint (`tool_args={"message": body}`, `stream=req.data`; other keyword
    args are config: `Loader=yaml.Loader`, `timeout=30`), AND -- when the sink is
    a fluent instance call `Head(...).method()` -- the CONSTRUCTOR's positional
    AND keyword arg values, because that is where the adversary input actually
    enters for such sinks. For a keyword-gated sink, the declared `gate_kwarg`
    value (e.g. `picklefile=`) also carries taint and must be constant.
    `constant_stars`: the names of `**name` arguments that unpack a constant dict
    literal (`_star_dict_literal`), which count as constant.
    """
    for arg in call.args:
        if (arg.star == "**" and isinstance(arg.value, cst.Name)
                and arg.value.value in constant_stars):
            continue
        if arg.keyword is not None:
            gated = (gate_kwarg and isinstance(arg.keyword, cst.Name)
                     and arg.keyword.value == gate_kwarg)
            if (gated or _carries_taint(arg.value, tainted or set())) \
                    and not _arg_value_is_constant(arg.value):
                return False
            continue  # other keyword args on the sink call are config, not taint
        if not _arg_value_is_constant(arg.value):
            return False
    ctor = _fluent_constructor(call)
    if ctor is not None:
        for arg in ctor.args:
            if not _arg_value_is_constant(arg.value):
                return False
    return True


#: Methods that change a dict in place: a `**name` whose dict is changed after it is
#: built maps to no single literal.
_DICT_WRITES = frozenset({"update", "setdefault", "pop", "popitem", "clear", "__setitem__",
                          "__delitem__", "__ior__"})


def _star_dict_literal(tree: cst.Module, call: cst.Call, name: str) -> cst.Dict | None:
    """The dict literal a `**name` argument of `call` unpacks: the function holding the
    call binds `name` exactly once, to a dict literal with no `**` inside, and never
    changes it (`name[k] = v`, `name.update(...)`, `name |= ...`, `del name[k]`, a
    parameter or loop variable of that name). titiler-multidim's `get_filesystem`:
    `reference_args = {"fo": src_path, ...}` then `fsspec.filesystem("reference",
    **reference_args)`. Besides that binding and the `**name`, the function (nested
    defs included) may only read it (`name[k]`, `name.get(k)`): an alias, a call that
    takes it, a nested def that writes it could change it unseen (#109 review). So may
    a method or a call on one of its values (`name[k].update(...)`, `f(name[k])`), which
    changes a nested dict (#124 second look, LOW-a). None
    otherwise: a dict built elsewhere maps to no single literal (#109, decision 4).
    Shared by the VCCA mutation and its V_spec check."""
    holder: list[cst.FunctionDef | None] = [None]

    class _Holder(cst.CSTVisitor):
        def __init__(self) -> None:
            super().__init__()
            self.stack: list[cst.FunctionDef] = []

        def visit_FunctionDef(self, node: cst.FunctionDef) -> None:
            self.stack.append(node)

        def leave_FunctionDef(self, node: cst.FunctionDef) -> None:
            self.stack.pop()

        def visit_Call(self, node: cst.Call) -> None:
            if node is call and self.stack:
                holder[0] = self.stack[-1]

    tree.visit(_Holder())
    fn = holder[0]
    if fn is None:
        return None
    binds: list[cst.BaseExpression | None] = []
    changed = [False]

    class _Binds(cst.CSTVisitor):
        def __init__(self) -> None:
            super().__init__()
            self.nested = 0

        def visit_FunctionDef(self, node: cst.FunctionDef) -> None:
            self.nested += node is not fn   # a nested def may still write the dict

        def leave_FunctionDef(self, node: cst.FunctionDef) -> None:
            self.nested -= node is not fn

        def visit_Lambda(self, node: cst.Lambda) -> bool:
            return False

        def visit_Param(self, node: cst.Param) -> None:
            changed[0] = changed[0] or node.name.value == name

        def _store(self, target: cst.BaseExpression, value: cst.BaseExpression | None) -> None:
            if isinstance(target, cst.Name) and target.value == name and not self.nested:
                binds.append(value)
            elif name in _names_in(target):
                changed[0] = True           # `name[k] = v`, `a, name = ...`

        def visit_Assign(self, node: cst.Assign) -> None:
            for t in node.targets:
                self._store(t.target, node.value)

        def visit_AnnAssign(self, node: cst.AnnAssign) -> None:
            self._store(node.target, node.value)

        def visit_AugAssign(self, node: cst.AugAssign) -> None:
            changed[0] = changed[0] or name in _names_in(node.target)

        def visit_Del(self, node: cst.Del) -> None:
            changed[0] = changed[0] or name in _names_in(node.target)

        def visit_For(self, node: cst.For) -> None:
            changed[0] = changed[0] or name in _names_in(node.target)

        def visit_WithItem(self, node: cst.WithItem) -> None:
            changed[0] = changed[0] or (node.asname is not None and name in _names_in(node.asname))

        def visit_NamedExpr(self, node: cst.NamedExpr) -> None:
            changed[0] = changed[0] or name in _names_in(node.target)

        def visit_Global(self, node: cst.Global) -> None:
            changed[0] = changed[0] or any(n.name.value == name for n in node.names)

        def visit_Nonlocal(self, node: cst.Nonlocal) -> None:
            changed[0] = changed[0] or any(n.name.value == name for n in node.names)

        def visit_Call(self, node: cst.Call) -> None:
            f = node.func
            if (isinstance(f, cst.Attribute) and isinstance(f.value, cst.Name)
                    and f.value.value == name and f.attr.value in _DICT_WRITES):
                changed[0] = True

    fn.visit(_Binds())
    if changed[0] or len(binds) != 1 or not isinstance(binds[0], cst.Dict):
        return None
    allowed: set[int] = {id(a.value) for a in call.args
                         if a.star == "**" and isinstance(a.value, cst.Name) and a.value.value == name}
    uses: list[cst.Name] = []
    reads = ("get", "keys", "items", "values")
    entry_changed = [False]

    def _entry(node: cst.BaseExpression) -> bool:
        return (isinstance(node, cst.Subscript) and isinstance(node.value, cst.Name)
                and node.value.value == name)

    class _Uses(cst.CSTVisitor):
        def visit_Assign(self, node: cst.Assign) -> None:
            for t in node.targets:
                if isinstance(t.target, cst.Name) and t.target.value == name:
                    allowed.add(id(t.target))

        def visit_AnnAssign(self, node: cst.AnnAssign) -> None:
            if isinstance(node.target, cst.Name) and node.target.value == name:
                allowed.add(id(node.target))

        def visit_Subscript(self, node: cst.Subscript) -> None:
            if isinstance(node.value, cst.Name) and node.value.value == name:
                allowed.add(id(node.value))            # a read: the stores were refused above

        def visit_Attribute(self, node: cst.Attribute) -> None:
            if (isinstance(node.value, cst.Name) and node.value.value == name
                    and node.attr.value in reads):
                allowed.add(id(node.value))
            elif _entry(node.value) and node.attr.value not in reads:
                entry_changed[0] = True                # `name[k].update(...)`

        def visit_Arg(self, node: cst.Arg) -> None:
            if _entry(node.value):
                entry_changed[0] = True                # `f(name[k])` may change it

        def visit_Name(self, node: cst.Name) -> None:
            if node.value == name:
                uses.append(node)

    fn.visit(_Uses())
    if entry_changed[0] or any(id(u) not in allowed for u in uses):
        return None
    if any(not isinstance(e, cst.DictElement) for e in binds[0].elements):
        return None
    return binds[0]


def _constant_stars(tree: cst.Module, call: cst.Call) -> set[str]:
    """The `**name` arguments of `call` that unpack a constant dict literal."""
    out: set[str] = set()
    for arg in call.args:
        if arg.star == "**" and isinstance(arg.value, cst.Name):
            d = _star_dict_literal(tree, call, arg.value.value)
            if d is not None and _arg_value_is_constant(d):
                out.add(arg.value.value)
    return out


# --------------------------------------------------------------------------
# Taint set -- shared by Mut and V_spec
# --------------------------------------------------------------------------
#
# Lives here, not in mutate.py, for the same anti-drift reason as `_call_matches`:
# the constant-arg / sanitize mutations and their V_spec postconditions must agree
# about which names carry adversary data, or Mut can neutralize an argument the
# oracle never looks at (and vice versa). mutate.py re-exports both names.


def _names_in(node: cst.CSTNode) -> set[str]:
    """Every bare Name referenced anywhere under `node`."""
    found: set[str] = set()

    class _V(cst.CSTVisitor):
        def visit_Name(self, n: cst.Name) -> None:
            found.add(n.value)

    node.visit(_V())
    return found


def _tainted_names(tree: cst.Module) -> set[str]:
    """Names carrying data derived from a function parameter -- the wrapper's
    untrusted input is its parameter(s). Seed the set with every function
    parameter, then propagate through `x = <expr>` whenever the RHS references
    an already-tainted name, to a fixpoint."""
    tainted: set[str] = set()

    class _Params(cst.CSTVisitor):
        def visit_Param(self, node: cst.Param) -> None:
            tainted.add(node.name.value)

    tree.visit(_Params())

    assigns: list[tuple[set[str], set[str]]] = []

    class _Assigns(cst.CSTVisitor):
        def visit_Assign(self, node: cst.Assign) -> None:
            targets: set[str] = set()
            for t in node.targets:
                targets |= _names_in(t.target)
            assigns.append((targets, _names_in(node.value)))

    tree.visit(_Assigns())

    changed = True
    while changed:
        changed = False
        for targets, rhs in assigns:
            if rhs & tainted and not targets <= tainted:
                tainted |= targets
                changed = True
    return tainted


# --------------------------------------------------------------------------
# Xi_cwe -- curated sanitizer sets (resources/xi_cwe.yaml)
# --------------------------------------------------------------------------


def dotted_expr(node: cst.BaseExpression) -> str | None:
    """`a.b.c` for a Name/Attribute chain; None for anything else."""
    parts: list[str] = []
    cur: cst.BaseExpression = node
    while isinstance(cur, cst.Attribute):
        parts.append(cur.attr.value)
        cur = cur.value
    if not isinstance(cur, cst.Name):
        return None
    parts.append(cur.value)
    return ".".join(reversed(parts))


@lru_cache(maxsize=1)
def load_xi_cwe() -> dict:
    """Parse resources/xi_cwe.yaml. Cached; returns {} when the file is absent."""
    try:
        from vexds.paths import RESOURCES
        path = RESOURCES / "xi_cwe.yaml"
    except Exception:
        return {}
    if not path.is_file():
        return {}
    return yaml.safe_load(path.read_text()) or {}


def sanitizers_for(cwes: list[str] | tuple[str, ...], language: str = "python") -> list[str]:
    """Every Xi_cwe sanitizer symbol declared for any of `cwes`, in order.

    A CWE with no entry contributes nothing. An empty result is the signal that
    `inline_mitigations_already_exist` has no curated mitigation for this seed --
    which is a REFUSAL to mutate, not a licence to invent one (see mutate.py).
    """
    xi = load_xi_cwe()
    out: list[str] = []
    for cwe in cwes:
        for sym in (xi.get(cwe) or {}).get(language, []) or []:
            if sym not in out:
                out.append(sym)
    return out


def _is_sanitizer_call(value: cst.BaseExpression, sanitizers: list[str]) -> bool:
    """Whether `value` is a call to one of `sanitizers`.

    Matches the dotted form (`shlex.quote(x)`) and the bare last segment
    (`quote(x)` after `from shlex import quote`).
    """
    if not isinstance(value, cst.Call):
        return False
    name = dotted_expr(value.func)
    if name is None:
        return False
    for s in sanitizers:
        if name == s or name.split(".")[-1] == s.split(".")[-1]:
            return True
    return False


def _tainted_arg_positions(call: cst.Call, tainted: set[str],
                           gate_kwarg: str | None = None) -> list[cst.Arg]:
    """The args of `call` (and of its fluent constructor) that carry taint in the
    UNMUTATED shape: a bare Name in the taint set, or the declared gate kwarg."""
    out: list[cst.Arg] = []
    for arg in call.args:
        if gate_kwarg and isinstance(arg.keyword, cst.Name) and arg.keyword.value == gate_kwarg:
            out.append(arg)
        elif isinstance(arg.value, cst.Name) and arg.value.value in tainted:
            out.append(arg)
    ctor = _fluent_constructor(call)
    if ctor is not None:
        for arg in ctor.args:
            if isinstance(arg.value, cst.Name) and arg.value.value in tainted:
                out.append(arg)
    return out


def _all_taint_positions_sanitized(call: cst.Call, tree: cst.Module,
                                   sanitizers: list[str],
                                   gate_kwarg: str | None = None) -> tuple[bool, int]:
    """IMAE postcondition for one call site.

    True iff (a) at least one argument position is a call to an Xi_cwe sanitizer,
    and (b) NO argument position still passes raw taint (a bare Name in the taint
    set, or an unsanitized gate kwarg). Returns (ok, n_sanitized).

    Condition (b) is what makes this a path property rather than mere presence:
    a sanitizer applied to an unrelated variable leaves the tainted position bare
    and fails.
    """
    tainted = _tainted_names(tree)
    positions: list[cst.Arg] = list(call.args)
    ctor = _fluent_constructor(call)
    if ctor is not None:
        positions += list(ctor.args)

    n_sanitized = 0
    for arg in positions:
        is_gate = bool(gate_kwarg) and isinstance(arg.keyword, cst.Name) \
            and arg.keyword.value == gate_kwarg
        if _is_sanitizer_call(arg.value, sanitizers):
            n_sanitized += 1
            continue
        if isinstance(arg.value, cst.Name) and arg.value.value in tainted:
            return False, n_sanitized      # raw taint still reaches the sink
        if is_gate and not _arg_value_is_constant(arg.value):
            return False, n_sanitized
    return n_sanitized > 0, n_sanitized


# --------------------------------------------------------------------------
# component_not_present -- structural helpers
# --------------------------------------------------------------------------


def cnp_import_module(location: "VulnLocation") -> str | None:
    """The import a component_not_present mutant guards in the file it rewrites.
    Shared by the mutator and V_spec so the two guard and check the same import.

    With `reach_via` set, the file is a transitive seed's app and M is a dependency
    outside it (handoff/2026-11-05-transitive-m-as-dependency): the app's import of
    M, the module of the first wrapper (`config_ingest` for
    `config_ingest.parse_config`). M imports L at the top, so in an image without L
    that import fails and the app would not start. Otherwise L's own package (the
    first part of `location.module`). A wrapper given as a method (`pkg.Cls.method`)
    is imported through its module, `pkg`: a trailing class name (capitalised) is
    dropped (#108 review)."""
    if location.reach_via:
        parts = location.reach_via[0].split(".")[:-1]
        while len(parts) > 1 and parts[-1][:1].isupper():
            parts.pop()
        return ".".join(parts)
    return (location.module or "").split(".")[0] or None


def _guarded_import_names(tree: cst.Module, module: str) -> set[str]:
    """Names bound by an import of `module` that sits inside a
    `try: ... except ImportError: ...` block -- i.e. the optional-dependency
    pattern `component_not_present` requires."""
    bound: set[str] = set()

    class _V(cst.CSTVisitor):
        def visit_Try(self, node: cst.Try) -> None:
            handles_import_error = any(
                h.type is not None and (dotted_expr(h.type) or "").endswith("ImportError")
                for h in node.handlers
            )
            if not handles_import_error:
                return
            for stmt in node.body.body:
                if not isinstance(stmt, cst.SimpleStatementLine):
                    continue
                for small in stmt.body:
                    if isinstance(small, cst.ImportFrom):
                        mod = dotted_expr(small.module) if small.module is not None else None
                        if mod is None or not (mod == module or mod.startswith(module + ".")
                                               or module.startswith(mod + ".")):
                            continue
                        if isinstance(small.names, cst.ImportStar):
                            continue
                        for alias in small.names:
                            bound.add((alias.asname.name.value
                                       if alias.asname is not None
                                       and isinstance(alias.asname.name, cst.Name)
                                       else alias.name.value))
                    elif isinstance(small, cst.Import):
                        for alias in small.names:
                            name = dotted_expr(alias.name) or ""
                            if not (name == module or name.startswith(module + ".")):
                                continue
                            bound.add(alias.asname.name.value
                                      if alias.asname is not None
                                      and isinstance(alias.asname.name, cst.Name)
                                      else name.split(".")[0])

    tree.visit(_V())
    return bound


def _absence_guarded(tree: cst.Module, call: cst.Call, names: set[str]) -> bool:
    """Whether `call` sits under an `if <name> is not None:` for one of `names`."""
    if not names:
        return False
    hit = [False]

    class _V(cst.CSTVisitor):
        def __init__(self) -> None:
            super().__init__()
            self.depth = 0

        def visit_If(self, node: cst.If) -> None:
            if _tests_not_none(node.test, names):
                self.depth += 1

        def leave_If(self, node: cst.If) -> None:
            if _tests_not_none(node.test, names):
                self.depth -= 1

        def visit_Call(self, node: cst.Call) -> None:
            if node is call and self.depth > 0:
                hit[0] = True

    tree.visit(_V())
    return hit[0]


def _tests_not_none(test: cst.BaseExpression, names: set[str]) -> bool:
    """`<name> is not None` for one of `names`."""
    if not isinstance(test, cst.Comparison):
        return False
    if not (isinstance(test.left, cst.Name) and test.left.value in names):
        return False
    return any(
        isinstance(op.operator, cst.IsNot) and isinstance(op.comparator, cst.Name)
        and op.comparator.value == "None"
        for op in test.comparisons
    )


def _purl_project(purl: str) -> str | None:
    """`pkg:pypi/ai-prompter` -> `ai-prompter`; None if unparseable."""
    if not purl:
        return None
    tail = purl.split("/")[-1]
    tail = tail.split("@")[0].split("?")[0]
    return tail or None


def manifest_mentions(manifest: str, library: str) -> bool:
    """Whether a pinned-requirements manifest still declares `library`.

    Compares on the PEP-503 normalized project name so `ai-prompter`,
    `ai_prompter` and `AI.Prompter` are one library. Comments and options
    (`--index-url`, hashes) are ignored.
    """
    want = _normalize_project(library)
    for raw in manifest.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        name = line.split(";")[0]
        for sep in ("==", ">=", "<=", "~=", "!=", ">", "<", "==="):
            if sep in name:
                name = name.split(sep)[0]
                break
        name = name.split("[")[0].strip()
        if name and _normalize_project(name) == want:
            return True
    return False


def _normalize_project(name: str) -> str:
    import re
    return re.sub(r"[-_.]+", "-", name).lower().strip()


def v_spec(
    source: str,
    spec: VSpecSpec,
    *,
    expect_present: bool,
    justification: VexJustification | None = None,
    reach_via: tuple[str, ...] | list[str] = (),
    cwes: tuple[str, ...] | list[str] = (),
    manifest: str | None = None,
    library: str | None = None,
    location_module: str | None = None,
    cnp_call_only: bool = False,
) -> VSpecResult:
    """Structural check on the AST.

    Dispatches on the target justification when checking a not_affected
    mutant; for affected samples it just verifies the location is reachable in
    the AST (a call to `spec.affected_must_contain_call_to` exists).

    `reach_via` (default empty -> unchanged) is the seed's transitive wrapper
    alias: a call to any reach_via symbol in app.py is counted as a call to the
    sink, so the structural postconditions (presence / dead-guard / constant-arg)
    are checked at the wrapper call site. All downstream postcondition branches
    below operate on the matched `location_calls`, so they are wrapper-aware for
    free once the alias is threaded here.

    `cnp_call_only` (component_not_present only): the app's import of M stays as it
    is, because M imports without L (pandas without pyarrow, #109); each call must
    then sit in a `try:` whose `except ImportError:` is the feature-off raise
    (`_import_error_guarded`).
    """
    try:
        tree = cst.parse_module(source)
    except cst.ParserSyntaxError as exc:
        return VSpecResult(ok=False, location_calls_found=0, detail=f"parse error: {exc}")

    target = spec.affected_must_contain_call_to
    location_calls = _all_location_calls(tree, target, reach_via)
    found = len(location_calls)
    # With `reach_via`, the calls counted are the app's calls to the wrapper M, so the
    # details name the wrapper and the result records it (#99 point 3).
    shown = ", ".join(reach_via) if reach_via else target

    def result(ok: bool, location_calls_found: int, detail: str) -> VSpecResult:
        return VSpecResult(ok, location_calls_found, detail, via=tuple(reach_via))

    # affected: location must be present in the AST.
    if expect_present:
        ok = found > 0
        detail = f"expected presence of `{shown}`; found {found} call(s)"
        return result(ok=ok, location_calls_found=found, detail=detail)

    # not_affected: dispatch on the justification's postcondition.
    if justification == VexJustification.vulnerable_code_not_present or justification is None:
        # Shell-aware: for a subprocess shell sink, vcnp neutralizes the
        # `shell=True` keyword (shell=False + shlex.split) but KEEPS the
        # callable, so the postcondition is "no location call still carries
        # shell=True", not "callable absent".
        if target in _SHELL_SINKS:
            still_shell = [c for c in location_calls if _call_has_shell_true(c)]
            ok = len(still_shell) == 0
            detail = (
                f"expected no `{shown}` call to still carry shell=True; "
                f"{len(still_shell)}/{found} call(s) still shell=True"
            )
            return result(ok=ok, location_calls_found=found, detail=detail)
        # Keyword-gated: vcnp drops the gate keyword (e.g. picklefile=) but KEEPS
        # the callable, so the postcondition is "no call still carries the gate
        # keyword", not "callable absent" (mirrors the shell branch).
        if target in _GATED_SINKS:
            gate = _GATED_SINKS[target]
            still_gated = [c for c in location_calls if _call_has_kwarg(c, gate)]
            ok = len(still_gated) == 0
            detail = (
                f"expected no `{shown}` call to still carry `{gate}=`; "
                f"{len(still_gated)}/{found} call(s) still gated"
            )
            return result(ok=ok, location_calls_found=found, detail=detail)
        ok = found == 0
        detail = f"expected absence of `{shown}`; found {found} call(s)"
        return result(ok=ok, location_calls_found=found, detail=detail)

    if justification == VexJustification.vulnerable_code_not_in_execute_path:
        if found == 0:
            return result(
                ok=False,
                location_calls_found=0,
                detail=f"expected `{shown}` present but dead-guarded; found 0 calls",
            )
        under_false = [c for c in location_calls if _ancestors_contain_false_guard(tree, c)]
        ok = len(under_false) == found
        detail = (
            f"expected every `{shown}` call to sit under `if False:`; "
            f"{len(under_false)}/{found} satisfy"
        )
        return result(ok=ok, location_calls_found=found, detail=detail)

    if justification == VexJustification.vulnerable_code_cannot_be_controlled_by_adversary:
        if found == 0:
            return result(
                ok=False,
                location_calls_found=0,
                detail=f"expected `{shown}` present with constant arg; found 0 calls",
            )
        gate = _GATED_SINKS.get(target)
        tainted = _tainted_names(tree)
        _, var_to_class = _receiver_maps(tree)
        constant_only = [c for c in location_calls
                         if _call_args_all_constant(c, gate, tainted, _constant_stars(tree, c))
                         and all(_arg_value_is_constant(a.value)
                                 for k in _receiver_constructor_calls(tree, c, var_to_class)
                                 for a in k.args)]
        ok = len(constant_only) == found
        detail = (
            f"expected every `{shown}` call to take only constant args"
            + (f" (incl. `{gate}=`)" if gate else "")
            + f"; {len(constant_only)}/{found} satisfy"
        )
        return result(ok=ok, location_calls_found=found, detail=detail)

    if justification == VexJustification.inline_mitigations_already_exist:
        # Xi_cwe sanitizer on every tainted argument position of the sink call.
        # Presence of a sanitizer is NOT enough: any position still passing a raw
        # tainted name fails, which is what makes this a path property (source ->
        # sanitizer -> sink) rather than a symbol-presence check.
        if found == 0:
            return result(
                ok=False, location_calls_found=0,
                detail=f"expected `{shown}` present but sanitized; found 0 calls",
            )
        sanitizers = sanitizers_for(list(cwes))
        if not sanitizers:
            return result(
                ok=False, location_calls_found=found,
                detail=(f"no Xi_cwe sanitizer declared for {list(cwes)}; "
                        f"inline_mitigations_already_exist is not constructible "
                        f"for this seed"),
            )
        gate = _GATED_SINKS.get(target)
        sanitized = [c for c in location_calls
                     if _all_taint_positions_sanitized(c, tree, sanitizers, gate)[0]]
        ok = len(sanitized) == found
        detail = (
            f"expected every `{shown}` call to receive its tainted arguments "
            f"through a Xi_cwe sanitizer ({', '.join(sanitizers)}); "
            f"{len(sanitized)}/{found} satisfy"
        )
        return result(ok=ok, location_calls_found=found, detail=detail)

    if justification == VexJustification.component_not_present:
        # Three conjuncts. The manifest must STILL declare the library: the sample
        # is "declared but not deployed" (uninstall_from_image; its absence from
        # the image is V_dyn's `component_absent`), and a manifest without it
        # would make the sample test nothing (wiki/concepts/mutation-cnp.md). The
        # two structural ones keep the program runnable and honest about it, so a
        # CNP mutant is never admitted merely because it crashed on import.
        problems: list[str] = []
        if manifest is not None and library:
            if not manifest_mentions(manifest, library):
                problems.append(f"manifest no longer declares `{library}`")
        elif manifest is None:
            problems.append("no manifest supplied to check")
        if cnp_call_only:
            unguarded = [c for c in location_calls if not _import_error_guarded(tree, c)]
            if not found:
                problems.append(f"no `{shown}` call left to guard")
            elif unguarded:
                problems.append(
                    f"{len(unguarded)}/{found} `{shown}` call(s) not inside a `try:` whose "
                    f"`except ImportError:` is the feature-off raise")
            ok = not problems
            detail = (f"expected `{library or shown}` still declared in the manifest and every "
                      f"call guarded against the missing library (M imports without it); "
                      + ("all conjuncts satisfied" if ok else "; ".join(problems)))
            return result(ok=ok, location_calls_found=found, detail=detail)
        guarded_names = _guarded_import_names(tree, location_module or "") \
            if location_module else set()
        if location_module and not guarded_names:
            problems.append(
                f"import of `{location_module}` is not wrapped in "
                f"try/except ImportError"
            )
        if found:
            unguarded = [c for c in location_calls
                         if not _absence_guarded(tree, c, guarded_names)]
            if unguarded:
                problems.append(
                    f"{len(unguarded)}/{found} `{shown}` call(s) not dominated by "
                    f"an `is not None` absence guard"
                )
        ok = not problems
        detail = (
            f"expected `{library or target}` still declared in the manifest, with a "
            f"guarded import and no unguarded call; "
            + ("all conjuncts satisfied" if ok else "; ".join(problems))
        )
        return result(ok=ok, location_calls_found=found, detail=detail)

    # Unknown justification -- conservative fallback: absent.
    ok = found == 0
    return result(
        ok=ok,
        location_calls_found=found,
        detail=f"justification {justification.value if justification else '?'} has no specialized V_spec; defaulting to call-absent check",
    )


# ---------------------------------------------------------------------------
# A staged real app with many files (#63 point 5): its sink call need not be in
# app.py (titiler-multidim's is in titiler/xarray/reader.py; its app.py starts it).
# ---------------------------------------------------------------------------

#: The harness's own files in a sandbox's workdir, next to the staged app (at its
#: root only: a file of the same name deeper down is the app's).
_HARNESS_FILES = frozenset({"run_harness.py"})

#: Folders of a real app that do not run when it serves (#71 review): a call there
#: (a test fixture, an example) is not the app's, and they only add scanning time.
_NOT_RUNTIME_DIRS = frozenset({"tests", "test", "testing", "docs", "doc", "examples", "example",
                               "benchmarks", ".tox", ".nox", ".venv", "venv", "build", "dist"})


def _not_runtime(rel: Path) -> bool:
    name = rel.name
    return (any(part in _NOT_RUNTIME_DIRS for part in rel.parts[:-1])
            or name == "conftest.py" or name.startswith("test_") or name.endswith("_test.py"))


def staged_app_files(workdir: Path) -> dict[str, str]:
    """The .py files of a staged real app in `workdir` (path -> source): every one
    but the harness's own (the PoC scripts and build inputs, as the program store
    leaves them out, `run_harness.py` and the `_vexds_*` runner files) and the
    app's tests, docs and examples."""
    from vexds.store.progstore import _NOT_CODE
    workdir = Path(workdir)
    out: dict[str, str] = {}
    for p in sorted(workdir.rglob("*.py")):
        rel = p.relative_to(workdir)
        if rel.as_posix() in _HARNESS_FILES or _not_runtime(rel) or any(
                part in _NOT_CODE or part.startswith("_vexds") for part in rel.parts):
            continue
        try:
            out[rel.as_posix()] = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return out


def v_spec_files(files: dict[str, str], spec: VSpecSpec, **kwargs) -> VSpecResult:
    """`v_spec` over every file of a staged app (an affected parent): the call must
    be in at least one, and the detail names each file that holds it. A file that
    does not parse is named, not fatal."""
    found: dict[str, int] = {}
    unparsed: list[str] = []
    ok = False
    for rel, source in files.items():
        try:
            compile(source, rel, "exec", dont_inherit=True)
        except (SyntaxError, ValueError):   # one unparsable file must not hide the others
            unparsed.append(rel)
            continue
        r = v_spec(source, spec, **kwargs)
        ok = ok or r.ok
        if r.location_calls_found:
            found[rel] = r.location_calls_found
    n = sum(found.values())
    where = ", ".join(f"{rel} ({c})" for rel, c in sorted(found.items())) or "none"
    detail = (f"{n} call(s) of `{spec.affected_must_contain_call_to}` in {len(files)} app file(s): {where}"
              + (f"; not parsed: {', '.join(unparsed)}" if unparsed else ""))
    return VSpecResult(ok=ok, location_calls_found=n, detail=detail)


def _defines(tree: cst.Module, name: str) -> bool:
    """True iff the module defines a function or class `name` (at any nesting)."""
    class _V(cst.CSTVisitor):
        def __init__(self) -> None:
            self.found = False

        def visit_FunctionDef(self, node: cst.FunctionDef) -> None:
            self.found = self.found or node.name.value == name

        def visit_ClassDef(self, node: cst.ClassDef) -> None:
            self.found = self.found or node.name.value == name

    v = _V()
    tree.visit(v)
    return v.found


def wrapper_package(reach_via: tuple[str, ...] | list[str], root: Path) -> str | None:
    """Where M is under `root` (relative): the deepest folder or module on the first
    wrapper's dotted path that defines its last part (``config_ingest/`` for
    ``config_ingest.parse_config``). None when M is not there: a pip package in
    site-packages, as for a real app, where `titiler/` holds the app's own
    `titiler/eopf/` and not `titiler.xarray`'s `TilerFactory`."""
    if not reach_via:
        return None
    root = Path(root)
    parts = reach_via[0].split(".")
    for k in range(len(parts) - 1, 0, -1):
        rel = "/".join(parts[:k])
        for cand in (root / rel, root / f"{rel}.py"):
            pys = sorted(cand.rglob("*.py")) if cand.is_dir() else [cand] if cand.is_file() else []
            for py in pys:
                try:
                    tree = cst.parse_module(py.read_text())
                except (OSError, UnicodeDecodeError, cst.ParserSyntaxError):
                    continue
                if _defines(tree, parts[-1]):
                    return cand.relative_to(root).as_posix()
    return None


def _catches_import_error(handler: cst.ExceptHandler) -> bool:
    t = handler.type
    names = [e.value for e in t.elements] if isinstance(t, cst.Tuple) else [t]
    return any(isinstance(n, cst.Name) and n.value in ("ImportError", "ModuleNotFoundError")
               for n in names)


def module_imports(tree: cst.Module) -> list[tuple[cst.Import | cst.ImportFrom, bool]]:
    """Every import statement in the module, each with whether it is only a presence
    probe: in the body of a `try:` whose `except` catches ImportError (or
    ModuleNotFoundError), with none of the names it binds used afterwards (dtale's
    `try: import pyarrow  # noqa / except ImportError:`). Such an import only checks
    that a package is installed, so the app does not depend on it (#23). A function
    defined in that body runs later, outside the try, so its imports are not guarded
    by it; a guarded import whose names the app uses is a dependency (#113 review)."""
    out: list[tuple[cst.Import | cst.ImportFrom, bool]] = []

    class _V(cst.CSTVisitor):
        def __init__(self) -> None:
            super().__init__()
            self.guarded = 0

        def visit_Try(self, node: cst.Try) -> bool:
            if not any(_catches_import_error(h) for h in node.handlers):
                return True
            self.guarded += 1
            node.body.visit(self)
            self.guarded -= 1
            for part in (*node.handlers, node.orelse, node.finalbody):
                if part is not None:
                    part.visit(self)
            return False

        def visit_FunctionDef(self, node: cst.FunctionDef) -> bool:
            saved, self.guarded = self.guarded, 0
            node.body.visit(self)
            self.guarded = saved
            return False

        def visit_Import(self, node: cst.Import) -> None:
            out.append((node, self.guarded > 0))

        def visit_ImportFrom(self, node: cst.ImportFrom) -> None:
            out.append((node, self.guarded > 0))

    tree.visit(_V())
    if any(guarded for _, guarded in out):
        used = _used_imports(tree)
        out = [(node, guarded and node not in used) for node, guarded in out]
    return out


def _used_imports(tree: cst.Module) -> set[cst.Import | cst.ImportFrom]:
    """The import statements at least one of whose bound names is referenced (`import
    *` always counts as used). An assignment such as `pyarrow = None` in the except is
    not a reference."""
    scopes = cst.metadata.MetadataWrapper(tree, unsafe_skip_copy=True).resolve(cst.metadata.ScopeProvider)
    used: set[cst.Import | cst.ImportFrom] = set()
    for scope in {s for s in scopes.values() if s is not None}:
        for a in scope.assignments:
            if isinstance(a, cst.metadata.Assignment) and isinstance(a.node, (cst.Import, cst.ImportFrom)) \
                    and a.references:
                used.add(a.node)

    class _Star(cst.CSTVisitor):
        def visit_ImportFrom(self, node: cst.ImportFrom) -> None:
            if isinstance(node.names, cst.ImportStar):
                used.add(node)

    tree.visit(_Star())
    return used


def _imports_of(tree: cst.Module, package: str) -> int:
    """How many unguarded import statements in the module bring in `package` or a
    submodule of it (`import yaml`, `import yaml.constructor as c`, `from yaml import
    load`). A guarded import (`module_imports`) is left out."""
    n = 0
    for node, guarded in module_imports(tree):
        if guarded:
            continue
        if isinstance(node, cst.Import):
            n += any((dotted_expr(a.name) or "").split(".")[0] == package for a in node.names)
        elif not node.relative and node.module is not None:
            n += (dotted_expr(node.module) or "").split(".")[0] == package
    return n


def v_spec_through_m(files: dict[str, str], m: str | None, fq_call: str,
                     reach_via: tuple[str, ...] | list[str],
                     library: str | None = None) -> VSpecResult:
    """`v_spec` of a transitive affected parent (P -> M -> L), whoever wrote the app.
    The app's own files (`files` without M's, `m` from `wrapper_package`):

      1. call a `reach_via` wrapper (P -> M), in at least one file;
      2. never call `fq_call` (L's entry point) themselves: an app that does is
         direct, or half direct, not transitive;
      3. never import L's package (`library`, the top of `location.module`): its
         requirements.txt would list L as a direct dependency (Mohannad's #108
         review). Only SYNTH's prompt said so before. An import guarded by
         `except ImportError` only checks that L is installed and is allowed (#23).

    M is a dependency, not the product, and is not checked: V_dyn shows L is reached
    (handoff/2026-11-05-transitive-m-as-dependency). `fq_call` is the seed's
    `location.fq_call`, not the V_spec target: a seed may name a call deeper in L
    there (utcp-cli: M calls `CliCommunicationProtocol.call_tool`, the target is
    `asyncio.create_subprocess_exec`, inside utcp_cli). `location_calls_found`
    counts the wrapper calls."""
    own = {rel: s for rel, s in files.items()
           if m is None or not (rel == m or rel.startswith(m.rstrip("/") + "/"))}
    wrapper_calls: dict[str, int] = {}
    direct_calls: dict[str, int] = {}
    l_imports: dict[str, int] = {}
    unparsed: list[str] = []
    for rel, source in own.items():
        try:
            tree = cst.parse_module(source)
        except cst.ParserSyntaxError:
            unparsed.append(rel)
            continue
        if reach_via and (n := len(_all_location_calls(tree, reach_via[0], reach_via[1:]))):
            wrapper_calls[rel] = n
        if n := len(_all_location_calls(tree, fq_call)):
            direct_calls[rel] = n
        if library and (n := _imports_of(tree, library)):
            l_imports[rel] = n

    def where(calls: dict[str, int]) -> str:
        return ", ".join(f"{rel} ({c})" for rel, c in sorted(calls.items()))

    problems = []
    if not wrapper_calls:
        problems.append(f"the app's files call no wrapper ({', '.join(reach_via)})")
    if direct_calls:
        problems.append(f"the app calls `{fq_call}` itself, not only through M: {where(direct_calls)}")
    if l_imports:
        problems.append(f"the app imports `{library}` itself, not only through M: {where(l_imports)}")
    detail = ("; ".join(problems) if problems else
              f"the app calls the wrapper in {where(wrapper_calls)}, and `{fq_call}` only through M")
    detail += f" ({len(own)} app file(s){f', M = {m}' if m else ''})"
    if unparsed:
        detail += f"; not parsed: {', '.join(unparsed)}"
    return VSpecResult(ok=not problems, location_calls_found=sum(wrapper_calls.values()), detail=detail)


# ---------------------------------------------------------------------------
# Mutants of a staged real app (#109): the app's calls are in many files, and a
# not_affected mutant rewrites each of them, all or nothing.
# ---------------------------------------------------------------------------


def app_sink_sites(files: dict[str, str], target: str,
                   reach_via: tuple[str, ...] | list[str] = ()) -> dict[str, int]:
    """The app's files that call `target` (or, for a transitive app whose M is a
    dependency, a `reach_via` wrapper), with how many calls each: where a mutant of
    a staged app must rewrite. A file that does not parse is left out."""
    out: dict[str, int] = {}
    for rel, source in files.items():
        try:
            tree = cst.parse_module(source)
        except cst.ParserSyntaxError:
            continue
        if n := len(_all_location_calls(tree, target, reach_via)):
            out[rel] = n
    return out


def _import_error_guarded(tree: cst.Module, call: cst.Call) -> bool:
    """`call` sits in the body of a `try:` with an `except ImportError:` whose only
    statement is the feature-off raise: CNP's call-only guard (#109), written when
    M imports without L, so the error comes from the call (pandas' `read_parquet`
    raises ImportError with no parquet engine installed)."""
    from vexds.verify.feature_off import RAISE_SOURCE
    empty = cst.Module(body=[])

    def guards(node: cst.Try) -> bool:
        return any(isinstance(h.type, cst.Name) and h.type.value == "ImportError"
                   and len(h.body.body) == 1
                   and empty.code_for_node(h.body.body[0]).strip() == RAISE_SOURCE.strip()
                   for h in node.handlers)

    hit = [False]

    class _V(cst.CSTVisitor):
        def __init__(self) -> None:
            super().__init__()
            self.depth = 0

        def visit_Try_body(self, node: cst.Try) -> None:
            if guards(node):
                self.depth += 1

        def leave_Try_body(self, node: cst.Try) -> None:
            if guards(node):
                self.depth -= 1

        def visit_Call(self, node: cst.Call) -> None:
            if node is call and self.depth > 0:
                hit[0] = True

    tree.visit(_V())
    return hit[0]


def v_spec_mutant_files(files: dict[str, str], spec: VSpecSpec, **kwargs) -> VSpecResult:
    """`v_spec` of a not_affected mutant of a staged app (#109), over all of its files:
    every file that calls the location meets the justification's postcondition (a
    mutant that rewrote one file and left a call in another fails), and the app calls
    it at least once. For component_not_present with the import guarded
    (`location_module`, not `cnp_call_only`), a file that imports that module without
    calling the location must guard the import too, or the app fails on import. VCNP
    is checked on the library instead (`verify.vcnp.check_installed`). A file that
    does not parse is named, not fatal, as for the parent (`v_spec_files`)."""
    target = spec.affected_must_contain_call_to
    reach_via = tuple(kwargs.get("reach_via") or ())
    justification = kwargs.get("justification")
    module = kwargs.get("location_module")
    import_check = (justification == VexJustification.component_not_present
                    and module and not kwargs.get("cnp_call_only"))
    checked: dict[str, int] = {}
    failing: list[str] = []
    unparsed: list[str] = []
    for rel, source in sorted(files.items()):
        try:
            tree = cst.parse_module(source)
        except cst.ParserSyntaxError:
            unparsed.append(rel)
            continue
        n = len(_all_location_calls(tree, target, reach_via))
        if n:
            r = v_spec(source, spec, **kwargs)
            checked[rel] = n
            if not r.ok:
                failing.append(f"{rel}: {r.detail}")
        elif import_check and _imports_module(tree, module) and not _guarded_import_names(tree, module):
            failing.append(f"{rel}: imports `{module}` without try/except ImportError")
    total = sum(checked.values())
    if not total:
        failing.append(f"no call of `{target}` left in {len(files)} app file(s)")
    where = ", ".join(f"{rel} ({c})" for rel, c in checked.items()) or "none"
    detail = (f"{total} call(s) of `{target}` in {len(checked)} app file(s): {where}; "
              + ("every file satisfies the postcondition" if not failing
                 else "FAILS: " + "; ".join(failing))
              + (f"; not parsed: {', '.join(unparsed)}" if unparsed else ""))
    # `via` as `v_spec` gives it: a transitive app's witness names the wrapper its
    # calls go through, not fq_call (#124 review; #99 point 3).
    return VSpecResult(ok=not failing, location_calls_found=total, detail=detail, via=reach_via)


def _imports_module(tree: cst.Module, module: str) -> bool:
    """An import statement brings in `module` or a submodule of it, or a name from it."""
    found = [False]

    class _V(cst.CSTVisitor):
        def visit_Import(self, node: cst.Import) -> None:
            for a in node.names:
                name = dotted_expr(a.name) or ""
                found[0] = found[0] or name == module or name.startswith(module + ".")

        def visit_ImportFrom(self, node: cst.ImportFrom) -> None:
            mod = dotted_expr(node.module) if node.module is not None and not node.relative else None
            found[0] = found[0] or bool(mod) and (mod == module or mod.startswith(module + "."))

    tree.visit(_V())
    return found[0]


def cnp_call_only(files: dict[str, str], target: str,
                  reach_via: tuple[str, ...] | list[str] = (), module: str | None = None) -> bool:
    """Whether a component_not_present mutant of a staged app took the call-only guard
    (#109): some call of the location sits in the `try: ... except ImportError:`
    feature-off guard (`_import_error_guarded`) and none under the import guard's
    `if <M> is not None:`. Read from the calls of the mutant itself, so the container
    needs no flag; an app's own optional import (dtale's `try: from pandas._testing
    import ...`) says nothing about the mode. "Some", not "every": a call the mutation
    missed is then named by the call-only check, which still requires every call
    guarded, not hidden behind the import-guard rules (#124 second look, LOW-b)."""
    guarded = False
    for source in files.values():
        try:
            tree = cst.parse_module(source)
        except cst.ParserSyntaxError:
            continue
        names = _guarded_import_names(tree, module) if module else set()
        for call in _all_location_calls(tree, target, tuple(reach_via)):
            if _absence_guarded(tree, call, names):
                return False
            guarded = guarded or _import_error_guarded(tree, call)
    return guarded
