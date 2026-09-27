"""The verification oracle V = V_dyn /\\ V_stat /\\ V_spec.

This module provides ONE valid instantiation of each abstract
verifier role defined in paper §2.4. Each V_* implements an
evidential contract; the technique used here is a deliberate choice,
not a requirement of the formalism. Alternative instantiations
(symbolic execution, abstract interpretation, interactive proof for
V_dyn; CodeQL/Joern for V_stat; typed-AST analyses for V_spec) would
satisfy the same contracts and could be swapped in without changing
the rest of the pipeline.

Reference-implementation instantiations:

V_dyn (exploitability)  -- PoC execution: launch P in the sandbox,
                           fire pi at it, observe the seed-declared
                           canonical side-effect under coverage.py
                           instrumentation. The side-effect, not raw
                           location reach, is the verdict criterion
                           (reach via coverage instrumentation is
                           unsound when safer wrappers internally
                           invoke the same underlying function).
                           Emits witnesses with kind="execution_trace".
V_stat (reachability)   -- Bandit configured with the seed's declared
                           rule id. Bandit is a presence detector, not
                           a true reachability analyzer; we treat the
                           alert polarity per justification (some
                           justifications leave the call site in the
                           AST and an alert is expected).
V_spec (structural)     -- libcst-based AST walks that verify the
                           justification-specific structural property
                           from paper Table 1.
                           Emits witnesses with kind="static_analysis_evidence".
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import textwrap
import time
import urllib.request
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
import libcst as cst
import yaml

from vexds.spec.models import Seed, VStatSpec, VSpecSpec, VDynSpec, VexJustification
from vexds.sandbox import Sandbox, wait_for_port, wait_for_port_free


# Seconds a server app gets between SIGTERM and SIGKILL for its _emit() handler
# to write the coverage reach-trace. Sized for a transitive app whose coverage
# spans a whole pinned closure (see the teardown in v_dyn); single-purl seeds
# emit near-instantly and never consume it, so this does not affect 1=2 parity.
_SIGTERM_TRACE_GRACE_S = 15


# --------------------------------------------------------------------------
# V_spec -- AST-level structural check
# --------------------------------------------------------------------------


@dataclass
class VSpecResult:
    ok: bool
    location_calls_found: int
    detail: str


def _receiver_maps(tree: cst.Module) -> tuple[dict[str, str], dict[str, str]]:
    """Pre-scan a module for the two receiver-resolution maps the sink matcher
    (`_call_matches`) uses:

      * alias_to_module : ``import X as Y``  -> {Y: X}   (so ``Y.load`` resolves to ``X.load``)
      * var_to_class    : ``v = Head(...)``  -> {v: Head} (so ``v.attr`` resolves to
                          ``Head.attr`` -- an instance-method call via a local var)

    Aliases are scoped to top-level imports (order-independent; ignores
    function-local rebindings). Constructor vars are collected tree-wide but only
    for single-name ``v = Name(...)`` assignments -- a cheap local heuristic, no
    general data-flow.
    """
    alias_to_module: dict[str, str] = {}
    for stmt in tree.body:
        if not isinstance(stmt, cst.SimpleStatementLine):
            continue
        for line in stmt.body:
            if isinstance(line, cst.Import):
                for alias in line.names:
                    if (
                        alias.asname is not None
                        and isinstance(alias.name, cst.Name)
                        and isinstance(alias.asname.name, cst.Name)
                    ):
                        alias_to_module[alias.asname.name.value] = alias.name.value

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


def _call_matches_symbol(
    func: cst.BaseExpression,
    target: str,
    alias_to_module: dict[str, str],
    var_to_class: dict[str, str],
) -> bool:
    """Whether `func` resolves to the single dotted symbol `target`.

    Matched forms for a two-part ``Head.attr`` target:
      Head.attr(...)        module fn / classmethod on the class name
      alias.attr(...)       ``import Head as alias``
      v.attr(...)           ``v = Head(...)`` then ``v.attr(...)``  (instance via var)
      Head(...).attr(...)   instance method on a fresh object       (instance chain)
    plus bare ``attr(...)`` (after ``from mod import attr``). Instance forms are
    gated on the receiver resolving to ``Head`` -- an unrelated ``foo.attr(...)``
    is NOT matched, so module/classmethod checks are not loosened.

    A many-part dotted symbol (``pkg.mod.Cls.method`` -- the fully-qualified shape
    a ``reach_via`` wrapper is declared as) is resolved by its LAST two components
    (``Cls.method``): an app references an imported wrapper by that local shape,
    never by its full package path. For the two-part targets every existing seed
    uses, ``parts[-2]`` is ``parts[0]`` so behaviour is byte-identical.
    """
    parts = target.split(".")
    last = parts[-1]
    head = parts[-2] if len(parts) >= 2 else None
    if isinstance(func, cst.Attribute) and func.attr.value == last and head is not None:
        base = func.value
        if isinstance(base, cst.Name):
            resolved = alias_to_module.get(base.value) or var_to_class.get(base.value) or base.value
            return resolved == head
        if isinstance(base, cst.Call) and isinstance(base.func, cst.Name):
            return base.func.value == head
        return False
    if isinstance(func, cst.Name):
        return func.value == last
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
    if seed.app is None or not loc.transitive or not loc.reach_via:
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
    leading 'b'), Integer, Float, Imaginary, Name 'True'/'False'/'None'.
    F-strings are conservatively rejected (they may interpolate taint).
    """
    if isinstance(v, (cst.SimpleString, cst.Integer, cst.Float, cst.Imaginary)):
        return True
    if isinstance(v, cst.Name) and v.value in ("True", "False", "None"):
        return True
    return False


def _call_args_all_constant(call: cst.Call, gate_kwarg: str | None = None) -> bool:
    """True iff the location call takes only constant-literal adversary inputs.

    Checks the sink call's own POSITIONAL args (keyword args on the sink call are
    treated as config, not taint, matching the original behaviour), AND -- when
    the sink is a fluent instance call `Head(...).method()` -- the CONSTRUCTOR's
    positional AND keyword arg values, because that is where the adversary input
    actually enters for such sinks. For a keyword-gated sink, the declared
    `gate_kwarg` value (e.g. `picklefile=`) also carries taint and must be
    constant.
    """
    for arg in call.args:
        if arg.keyword is not None:
            if gate_kwarg and isinstance(arg.keyword, cst.Name) and arg.keyword.value == gate_kwarg:
                if not _arg_value_is_constant(arg.value):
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
# Xi_cwe -- curated sanitizer sets (seeds/xi_cwe.yaml)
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
    """Parse seeds/xi_cwe.yaml. Cached; returns {} when the file is absent."""
    from vexds.sandbox import resolve_repo_path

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
    """
    try:
        tree = cst.parse_module(source)
    except cst.ParserSyntaxError as exc:
        return VSpecResult(ok=False, location_calls_found=0, detail=f"parse error: {exc}")

    target = spec.affected_must_contain_call_to
    location_calls = _all_location_calls(tree, target, reach_via)
    found = len(location_calls)

    # affected: location must be present in the AST.
    if expect_present:
        ok = found > 0
        detail = f"expected presence of `{target}`; found {found} call(s)"
        return VSpecResult(ok=ok, location_calls_found=found, detail=detail)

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
                f"expected no `{target}` call to still carry shell=True; "
                f"{len(still_shell)}/{found} call(s) still shell=True"
            )
            return VSpecResult(ok=ok, location_calls_found=found, detail=detail)
        # Keyword-gated: vcnp drops the gate keyword (e.g. picklefile=) but KEEPS
        # the callable, so the postcondition is "no call still carries the gate
        # keyword", not "callable absent" (mirrors the shell branch).
        if target in _GATED_SINKS:
            gate = _GATED_SINKS[target]
            still_gated = [c for c in location_calls if _call_has_kwarg(c, gate)]
            ok = len(still_gated) == 0
            detail = (
                f"expected no `{target}` call to still carry `{gate}=`; "
                f"{len(still_gated)}/{found} call(s) still gated"
            )
            return VSpecResult(ok=ok, location_calls_found=found, detail=detail)
        ok = found == 0
        detail = f"expected absence of `{target}`; found {found} call(s)"
        return VSpecResult(ok=ok, location_calls_found=found, detail=detail)

    if justification == VexJustification.vulnerable_code_not_in_execute_path:
        if found == 0:
            return VSpecResult(
                ok=False,
                location_calls_found=0,
                detail=f"expected `{target}` present but dead-guarded; found 0 calls",
            )
        under_false = [c for c in location_calls if _ancestors_contain_false_guard(tree, c)]
        ok = len(under_false) == found
        detail = (
            f"expected every `{target}` call to sit under `if False:`; "
            f"{len(under_false)}/{found} satisfy"
        )
        return VSpecResult(ok=ok, location_calls_found=found, detail=detail)

    if justification == VexJustification.vulnerable_code_cannot_be_controlled_by_adversary:
        if found == 0:
            return VSpecResult(
                ok=False,
                location_calls_found=0,
                detail=f"expected `{target}` present with constant arg; found 0 calls",
            )
        gate = _GATED_SINKS.get(target)
        constant_only = [c for c in location_calls if _call_args_all_constant(c, gate)]
        ok = len(constant_only) == found
        detail = (
            f"expected every `{target}` call to take only constant args"
            + (f" (incl. `{gate}=`)" if gate else "")
            + f"; {len(constant_only)}/{found} satisfy"
        )
        return VSpecResult(ok=ok, location_calls_found=found, detail=detail)

    if justification == VexJustification.inline_mitigations_already_exist:
        # Xi_cwe sanitizer on every tainted argument position of the sink call.
        # Presence of a sanitizer is NOT enough: any position still passing a raw
        # tainted name fails, which is what makes this a path property (source ->
        # sanitizer -> sink) rather than a symbol-presence check.
        if found == 0:
            return VSpecResult(
                ok=False, location_calls_found=0,
                detail=f"expected `{target}` present but sanitized; found 0 calls",
            )
        sanitizers = sanitizers_for(list(cwes))
        if not sanitizers:
            return VSpecResult(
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
            f"expected every `{target}` call to receive its tainted arguments "
            f"through a Xi_cwe sanitizer ({', '.join(sanitizers)}); "
            f"{len(sanitized)}/{found} satisfy"
        )
        return VSpecResult(ok=ok, location_calls_found=found, detail=detail)

    if justification == VexJustification.component_not_present:
        # Three conjuncts. The manifest one is the actual CISA claim; the two
        # structural ones are what keeps the program runnable and honest about it,
        # so a CNP mutant is never admitted merely because it crashed on import.
        problems: list[str] = []
        if manifest is not None and library:
            if manifest_mentions(manifest, library):
                problems.append(f"manifest still declares `{library}`")
        elif manifest is None:
            problems.append("no manifest supplied to check")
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
                    f"{len(unguarded)}/{found} `{target}` call(s) not dominated by "
                    f"an `is not None` absence guard"
                )
        ok = not problems
        detail = (
            f"expected `{library or target}` absent from the manifest with a guarded "
            f"import and no unguarded call; "
            + ("all conjuncts satisfied" if ok else "; ".join(problems))
        )
        return VSpecResult(ok=ok, location_calls_found=found, detail=detail)

    # Unknown justification -- conservative fallback: absent.
    ok = found == 0
    return VSpecResult(
        ok=ok,
        location_calls_found=found,
        detail=f"justification {justification.value if justification else '?'} has no specialized V_spec; defaulting to call-absent check",
    )


# --------------------------------------------------------------------------
# V_stat -- Bandit static check
# --------------------------------------------------------------------------


@dataclass
class VStatResult:
    ok: bool
    rule: str
    issues_for_rule: int
    raw: dict
    detail: str


def _semgrep_bin() -> str | None:
    sib = Path(sys.prefix) / "bin" / "semgrep"
    return str(sib) if sib.exists() else shutil.which("semgrep")


def _sink_pattern_block(fq_call: str) -> list[dict]:
    """Semgrep pattern-either matching the sink in dotted + bare form.

    Identical construction to the re-labeler's `sink_pattern_block`, so the
    Semgrep V_stat sees the sink the same way the independent re-labeler does.
    The dotted form covers `import X as Y; Y.f(...)` (Semgrep resolves aliases);
    the bare form covers `from mod import f`.

    faithful-verifiers addition: when the sink is a `Class.method` (the head is
    capitalized, i.e. a class rather than a module), also emit `$X.<method>(...)`
    so an INSTANCE-method call like `Prompt(body).text()` is detected -- the same
    gap the V_spec matcher `_all_location_calls` was extended for. This extra
    pattern is NOT added for module sinks (`yaml.load`), so their behaviour is
    unchanged.
    """
    last = fq_call.rsplit(".", 1)[-1]
    head = fq_call.rsplit(".", 1)[0] if "." in fq_call else None
    # Keyword-gated sink: the sink is dangerous ONLY with the gate keyword present
    # (`yacc.yacc(picklefile=...)`). Require it in the pattern so a vcnp mutant
    # that DROPS the keyword (`yacc.yacc()`) no longer matches -> V_stat goes
    # silent for the not_affected twin, exactly like Bandit's shell=True rule.
    gate = _GATED_SINKS.get(fq_call)
    if gate:
        pats = [{"pattern": f"{fq_call}(..., {gate}=$V, ...)"}]
        if last != fq_call:
            pats.append({"pattern": f"{last}(..., {gate}=$V, ...)"})
        return pats
    pats = [{"pattern": f"{fq_call}(...)"}]
    if last != fq_call:
        pats.append({"pattern": f"{last}(...)"})
    if head and head[:1].isupper():
        pats.append({"pattern": f"$X.{last}(...)"})
    return pats


def _v_stat_semgrep(
    source_path: Path, fq_call: str, *, expect_alert: bool
) -> VStatResult:
    """Presence-based V_stat via Semgrep, for sinks Bandit cannot detect.

    Runs a seed-parameterized sink-presence pattern over `fq_call`. Like the
    Bandit path this is presence-based (fires on every sink call site), so the
    expected-polarity handling for presence-preserving justifications is applied
    by the caller before we get here.
    """
    rule_label = f"semgrep:{fq_call}(...)"
    binp = _semgrep_bin()
    if binp is None:
        return VStatResult(
            ok=False, rule=rule_label, issues_for_rule=0, raw={},
            detail="semgrep is not on PATH; install with `pip install semgrep`",
        )
    rule = {
        "rules": [{
            "id": "vexds-vstat-presence",
            "languages": ["python"],
            "message": "seed sink call site present",
            "severity": "INFO",
            "patterns": [{"pattern-either": _sink_pattern_block(fq_call)}],
        }]
    }
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as fh:
        json.dump(rule, fh)  # JSON is valid YAML; avoids a yaml dependency here
        rule_path = fh.name
    try:
        proc = subprocess.run(
            [binp, "scan", "--config", rule_path, "--json", "--quiet",
             "--disable-version-check", "--no-git-ignore", str(source_path)],
            capture_output=True, text=True, timeout=120,
        )
        try:
            data = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            return VStatResult(
                ok=False, rule=rule_label, issues_for_rule=0, raw={},
                detail=f"semgrep produced non-JSON output: {proc.stderr[:200]!r}",
            )
    except subprocess.TimeoutExpired:
        # Fail-closed, not fail-crash: a V_stat timeout is a clean not-ok result
        # for this sample, never an exception that aborts verify().
        return VStatResult(
            ok=False, rule=rule_label, issues_for_rule=0, raw={},
            detail="semgrep timed out",
        )
    finally:
        Path(rule_path).unlink(missing_ok=True)
    n = len(data.get("results", []))
    if expect_alert:
        ok = n > 0
        detail = f"expected Semgrep sink-presence for `{fq_call}`; saw {n} finding(s)"
    else:
        ok = n == 0
        detail = f"expected Semgrep sink-presence for `{fq_call}` to be silent; saw {n} finding(s)"
    return VStatResult(ok=ok, rule=rule_label, issues_for_rule=n, raw=data, detail=detail)


def _codeql_bin() -> str | None:
    return shutil.which("codeql")


def _sandbox_site_packages(sandbox: Sandbox) -> Path | None:
    """The sandbox venv's site-packages dir (where the app's `M`/`L` deps live),
    or None if it can't be located. Used only in transitive mode to widen the
    CodeQL source-root beyond app.py. Host backend: <venv>/lib/python*/site-packages.
    The docker backend never reaches this (it runs the oracle in-container)."""
    for cand in sorted((sandbox.venv_dir / "lib").glob("python*/site-packages")):
        if cand.is_dir():
            return cand
    return None


def _vstat_codeql_rules_dir() -> Path:
    """Locate tools/vstat-rules/codeql (the CONSTRUCTION-owned query dir).

    verify.py lives at <repo>/pipeline/vexds/verify.py, so the repo root is
    parents[2]. VstatTaint.ql used to be shared with the CodeQL re-labeler as
    tools/relabel-rules/codeql/RelabelTaint.ql; PR #7 review A4 flagged the
    dual use (the construction engine must never double as the "independent"
    rater), so the query is now construction-owned and the CodeQL rater is
    retired -- Pysa (experiments/pysa_relabel.py) is the transitive
    re-labeler.
    """
    from vexds.paths import RESOURCES
    return RESOURCES / "rules" / "codeql"


def _stage_transitive_source_root(dst: Path, source_path: Path, site_packages: Path) -> None:
    """Stage a CodeQL source-root that holds app.py AND the app's installed
    dependency closure, so a taint path can cross the `app.py -> M -> L` package
    boundary (transitive handoff, Option B).

    app.py is copied in; each top-level entry of the sandbox's `site-packages`
    (the packages `M` and `L` live in) is symlinked into the same root. CodeQL's
    Python extractor walks the source-root tree, so with `M`/`L` present the
    RemoteFlowSource -> seedSink query can follow the wrapper into the library.
    Symlinks (not copies) keep staging cheap for a large closure; the extractor
    resolves them during `database create`.
    """
    dst.mkdir(parents=True, exist_ok=True)
    shutil.copy(source_path, dst / "app.py")
    # Copy the app's LOCAL first-party packages (the wrapper `M`) that live next to
    # app.py. An LLM-generated transitive wrapper is a local package (e.g.
    # `config_ingest/`), NOT installed in site-packages, so without this the taint
    # path app.py -> M -> L.c.loc cannot be seen and the query wrongly returns 0.
    # (The shipped seed's M was a real pip package, so it came in via site-packages;
    # this handles the synthesized-wrapper case.)
    app_dir = source_path.parent
    for entry in app_dir.iterdir():
        if (entry.is_dir() and entry.name != "__pycache__"
                and (entry / "__init__.py").exists()):
            link = dst / entry.name
            if not (link.exists() or link.is_symlink()):
                shutil.copytree(entry, link,
                                ignore=shutil.ignore_patterns("__pycache__"))
    if site_packages.is_dir():
        for entry in site_packages.iterdir():
            # Skip dist-info / pycache noise; symlink real package dirs and modules.
            if entry.name.endswith((".dist-info", ".egg-info")) or entry.name == "__pycache__":
                continue
            link = dst / entry.name
            if link.exists() or link.is_symlink():
                continue
            try:
                link.symlink_to(entry, target_is_directory=entry.is_dir())
            except OSError:
                pass


def _v_stat_codeql(
    source_path: Path, fq_call: str, *, expect_alert: bool,
    source_root: Path | None = None,
    module: str | None = None, cwe: list | None = None,
) -> VStatResult:
    """Reachability-based V_stat via CodeQL taint tracking.

    Creates a CodeQL database from a source-root, then runs VstatTaint.ql (a
    RemoteFlowSource -> seed-sink taint query, construction-owned under
    tools/vstat-rules/codeql -- see review A4 note there) with the sink SYMBOL
    bound through the external `seedSink` predicate (a one-line CSV). The
    finding count is the number of source->sink taint paths. This is a genuine
    call-graph/taint REACHABILITY check (paper §2.4 / Table 2 ζ), not the
    presence proxy bandit and semgrep provide.

    Direct-dep (default, `source_root=None`): the DB is built from a copy of
    app.py alone -- unchanged from before, so 1=2 seeds are byte-identical.

    Transitive (`source_root` = the sandbox's site-packages): the DB is built
    over app.py PLUS the app's whole installed closure (`M` and `L`), so the
    query can find a cross-package path `app.py -> M -> L.c.loc`. This is the
    "recurse over the deps in between" case -- CodeQL does the interprocedural
    recursion once `M`/`L` are in the DB. Requires the full-closure sandbox
    (companion handoff); a single-purl install has no `M` to analyze.

    If the `codeql` CLI is not on PATH we return ok=False with a clear detail
    (do NOT crash); likewise for a db-build/query error or a missing query file.
    """
    import tempfile

    rule_label = f"codeql:VstatTaint({fq_call})"
    binp = _codeql_bin()
    if binp is None:
        return VStatResult(
            ok=False, rule=rule_label, issues_for_rule=0, raw={},
            detail="codeql is not on PATH; install the CodeQL CLI to run the "
                   "reachability V_stat",
        )
    ql = _vstat_codeql_rules_dir() / "VstatTaint.ql"
    if not ql.exists():
        return VStatResult(
            ok=False, rule=rule_label, issues_for_rule=0, raw={},
            detail=f"codeql taint query not found at {ql}",
        )
    try:
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td)
            src = wd / "src"
            if source_root is not None:
                # Transitive mode: stage app.py + the installed dep closure so the
                # taint path can cross package boundaries.
                _stage_transitive_source_root(src, source_path, source_root)
            else:
                src.mkdir(parents=True, exist_ok=True)
                shutil.copy(source_path, src / "app.py")
            db_dir = wd / "cqldb"
            create = subprocess.run(
                [binp, "database", "create", str(db_dir), "--language=python",
                 f"--source-root={src}", "--overwrite"],
                capture_output=True, text=True, timeout=600,
            )
            if create.returncode != 0:
                return VStatResult(
                    ok=False, rule=rule_label, issues_for_rule=0, raw={},
                    detail=f"codeql db build failed: {create.stderr[:200]!r}",
                )
            bqrs = wd / "vstat.bqrs"
            if source_root is not None:
                # Transitive: the c.loc-BOUNDARY query (proves app -> the library's
                # vulnerable ENTRY API). This is the query that makes all classes pass
                # V_stat -- VstatTaint's narrower sink misses deserialization. Sink is
                # inline (arg-agnostic), so no --external seedSink is needed.
                from vexds.verify.boundary import boundary_query
                qdir = wd / "bq"
                qdir.mkdir(parents=True, exist_ok=True)
                (qdir / "qlpack.yml").write_text(
                    'name: vexds/boundary\nversion: 0.0.1\n'
                    'dependencies:\n  codeql/python-all: "*"\n')
                (qdir / "boundary.ql").write_text(
                    boundary_query(fq_call, module or "", cwe or []))
                run = subprocess.run(
                    [binp, "query", "run", str(qdir / "boundary.ql"),
                     f"--database={db_dir}", f"--output={bqrs}"],
                    capture_output=True, text=True, timeout=600,
                )
            else:
                sink_file = wd / "sink.csv"
                sink_file.write_text(f'"{fq_call}"\n')
                run = subprocess.run(
                    [binp, "query", "run", str(ql), f"--database={db_dir}",
                     f"--external=seedSink={sink_file}", f"--output={bqrs}"],
                    capture_output=True, text=True, timeout=600,
                )
            if run.returncode != 0:
                return VStatResult(
                    ok=False, rule=rule_label, issues_for_rule=0, raw={},
                    detail=f"codeql query failed: {run.stderr[:200]!r}",
                )
            info = subprocess.run(
                [binp, "bqrs", "info", "--format=json", str(bqrs)],
                capture_output=True, text=True, timeout=120,
            )
            try:
                meta = json.loads(info.stdout)
                rs = meta.get("result-sets", [])
                n = int(rs[0]["rows"]) if rs else 0
            except (json.JSONDecodeError, KeyError, IndexError, ValueError):
                return VStatResult(
                    ok=False, rule=rule_label, issues_for_rule=0, raw={},
                    detail=f"could not parse codeql bqrs info: {info.stdout[:200]!r}",
                )
    except subprocess.TimeoutExpired:
        # Fail-closed, not fail-crash: a db-build/query/bqrs timeout is a clean
        # not-ok V_stat for this sample, never an exception out of verify().
        return VStatResult(
            ok=False, rule=rule_label, issues_for_rule=0, raw={},
            detail="codeql timed out",
        )
    scope = "whole-closure (app+M+L)" if source_root is not None else "app.py"
    if expect_alert:
        ok = n > 0
        detail = f"expected CodeQL taint path to `{fq_call}` over {scope}; saw {n} path(s)"
    else:
        ok = n == 0
        detail = f"expected NO CodeQL taint path to `{fq_call}` over {scope}; saw {n} path(s)"
    return VStatResult(ok=ok, rule=rule_label, issues_for_rule=n, raw={"n_taint": n}, detail=detail)


def v_stat(
    source_path: Path,
    spec: VStatSpec,
    *,
    expect_alert: bool,
    justification: VexJustification | None = None,
    fq_call: str | None = None,
    source_root: Path | None = None,
    module: str | None = None,
    cwe: list | None = None,
) -> VStatResult:
    """Bandit-based V_stat.

    The paper §2.4 describes V_stat as a *reachability* analyzer. Bandit
    is presence-based (it fires on every call to the unsafe location), so for
    justifications that leave the location call in the AST
    (not_in_execute_path, cannot_be_controlled_by_adversary) Bandit
    correctly still alerts. We treat that alert as expected for those
    justifications: V_spec is the oracle that distinguishes presence from
    reachability in the reference implementation. A future CodeQL-based
    V_stat would resolve the distinction natively.
    """
    presence_only_justifications = {
        VexJustification.vulnerable_code_not_in_execute_path,
        VexJustification.vulnerable_code_cannot_be_controlled_by_adversary,
        VexJustification.inline_mitigations_already_exist,
        # component_not_present belongs here too: the CNP transform guards the
        # import and the call, but the call site STAYS in the AST, so a presence
        # analyzer alerts exactly as it does for the other three. Without this a
        # CNP mutant can never pass V_stat on bandit/semgrep -- not because the
        # claim is false, but because the oracle was asking the wrong question.
        # (The codeql path below is unaffected and stays label-following.)
        VexJustification.component_not_present,
    }
    # For these justifications the call site remains; a PRESENCE analyzer
    # (bandit/semgrep) alerts as expected, so admission should treat the alert as
    # agreement. This override is presence semantics ONLY -- the CodeQL engine is
    # a reachability analyzer, where a dead-guarded / constant-arg / removed sink
    # correctly yields NO taint path, so for codeql expect_alert must follow the
    # proposed label (False for not_affected) and the override must NOT apply.
    if justification in presence_only_justifications and spec.engine != "codeql":
        expect_alert = True

    # CodeQL engine: genuine taint reachability (RemoteFlowSource -> fq_call).
    # Needs the seed's sink symbol (fq_call), not the Bandit rule id.
    if spec.engine == "codeql":
        if fq_call is None:
            return VStatResult(
                ok=False, rule="codeql:?", issues_for_rule=0, raw={},
                detail="codeql V_stat requires fq_call (seed.cve.location.fq_call)",
            )
        return _v_stat_codeql(
            source_path, fq_call, expect_alert=expect_alert, source_root=source_root,
            module=module, cwe=cwe,
        )

    # Semgrep engine: for sinks Bandit has no rule for. Needs the seed's sink
    # symbol (fq_call), not the Bandit rule id.
    if spec.engine == "semgrep":
        if fq_call is None:
            return VStatResult(
                ok=False, rule="semgrep:?", issues_for_rule=0, raw={},
                detail="semgrep V_stat requires fq_call (seed.cve.location.fq_call)",
            )
        return _v_stat_semgrep(source_path, fq_call, expect_alert=expect_alert)

    # Prefer the bandit installed in the same venv as the current Python,
    # then fall back to whatever's on PATH. Use sys.prefix (venv-aware) rather
    # than sys.executable (which can resolve out of the venv via symlink).
    sibling = Path(sys.prefix) / "bin" / "bandit"
    bandit = str(sibling) if sibling.exists() else shutil.which("bandit")
    if bandit is None:
        return VStatResult(
            ok=False,
            rule=spec.bandit_rule,
            issues_for_rule=0,
            raw={},
            detail="bandit is not on PATH; install with `pip install bandit`",
        )
    proc = subprocess.run(
        [bandit, "-q", "-f", "json", str(source_path)],
        capture_output=True,
        text=True,
    )
    try:
        report = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return VStatResult(
            ok=False,
            rule=spec.bandit_rule,
            issues_for_rule=0,
            raw={},
            detail=f"bandit produced non-JSON output: {proc.stdout[:200]!r}",
        )
    issues = [i for i in report.get("results", []) if i.get("test_id") == spec.bandit_rule]
    n = len(issues)
    if expect_alert:
        ok = n > 0
        detail = f"expected Bandit rule {spec.bandit_rule} to alert; saw {n} issue(s)"
    else:
        ok = n == 0
        detail = f"expected Bandit rule {spec.bandit_rule} to be silent; saw {n} issue(s)"
    return VStatResult(ok=ok, rule=spec.bandit_rule, issues_for_rule=n, raw=report, detail=detail)


# --------------------------------------------------------------------------
# V_dyn -- run-the-PoC trace witness
# --------------------------------------------------------------------------


@dataclass
class VDynResult:
    ok: bool
    location_reached: bool
    side_effect_observed: bool
    runnable: bool
    server_exit_code: int | None
    duration_s: float
    detail: str
    trace_file_path: str | None = None
    # measurement-only (library reachability diagnostic): whether coverage saw
    # ANY line execute in the CVE'd package's own source (excluding app.py), and
    # whether the package's real vulnerable function ran. Both default False and
    # are NOT part of the admission verdict; see VDynSpec.library_reach_*.
    library_file_reached: bool = False
    library_function_reached: bool = False


_COVERAGE_RUNNER = textwrap.dedent(
    """
    # Auto-generated wrapper: run app.py under coverage and emit a JSON map of
    # which (filename, funcname) pairs executed. We only need to know whether
    # the configured location was reached.
    import json, os, runpy, sys, ast, signal
    import coverage

    APP = os.environ["VEXDS_APP_PATH"]
    OUT = os.environ["VEXDS_TRACE_PATH"]
    LOCATION_FILE_SUB = os.environ["VEXDS_LOCATION_FILE_SUB"]
    LOCATION_FUNC = os.environ["VEXDS_LOCATION_FUNC"]
    # measurement-only (library reachability diagnostic): the CVE'd package's own
    # source-path substring + real vulnerable function name. Empty string => skip
    # that check (report False). These do NOT affect the admission verdict.
    LIBREACH_FILE_SUB = os.environ.get("VEXDS_LIBREACH_FILE_SUB", "")
    LIBREACH_FUNC = os.environ.get("VEXDS_LIBREACH_FUNC", "")

    # Reconstruct sys.argv for the argv/file CLI transports. Absent env (the http
    # and stdin/env transports never set it) => leave sys.argv untouched, so
    # those paths stay byte-identical to before. run_name="__main__" below makes
    # the app see itself as the program, so argv[0] is its own path.
    _argv_json = os.environ.get("VEXDS_APP_ARGV")
    if _argv_json is not None:
        sys.argv = [APP, *json.loads(_argv_json)]

    # Force address reuse for every TCP server the app may spin up. Synthesized
    # apps that use a plain socketserver.TCPServer (allow_reuse_address=False)
    # otherwise leave the fixed verification port in TIME_WAIT, so the next
    # sequential verify's bind fails with EADDRINUSE and is misjudged
    # "did not run". http.server.HTTPServer already sets this True; we extend it
    # to the base class so the raw-TCPServer case is covered too. SO_REUSEADDR
    # still refuses to bind over an actively *listening* socket, so a genuine
    # concurrent-listener collision is not masked.
    import socketserver
    socketserver.TCPServer.allow_reuse_address = True

    cov = coverage.Coverage(branch=False, include=["*"], data_file=None)

    def _func_executed_in(fname, funcname, executed):
        # coverage.py CoverageData exposes only line-level info; map lines back
        # to function names via the source file. True iff a def/async-def named
        # `funcname` in `fname` has >=1 executed line.
        try:
            with open(fname) as fh:
                src = fh.read()
        except OSError:
            return False
        try:
            tree = ast.parse(src)
        except SyntaxError:
            return False
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == funcname:
                lo = node.lineno
                hi = getattr(node, "end_lineno", lo)
                if any(lo <= ln <= hi for ln in executed):
                    return True
        return False

    def _is_library_file(fname, sub):
        # Does `fname` belong to the CVE'd library L (identified by `sub`)?
        # ANCHORED to a package boundary inside an installed-dependency dir, NOT a
        # bare substring: `"yaml" in fname` also matched "pyyaml", "ruamel/yaml",
        # and a local "myyaml.py", inflating library reach. Require BOTH (1) the
        # declared substring (so subpath specs like "yaml/__init__.py" still pin
        # the file) AND (2) that it live under `.../site-packages/<pkg>/` (or
        # dist-packages), where <pkg> is sub's top-level segment. The staged
        # wrapper M is a LOCAL package under the app workdir, not in
        # site-packages, so it can no longer stand in for L.
        norm = fname.replace(os.sep, "/")
        want = sub.replace(os.sep, "/")
        if want not in norm:
            return False
        pkg = want.split("/")[0]
        if not pkg:
            return False
        for root in ("/site-packages/", "/dist-packages/"):
            if (root + pkg + "/") in norm or (root + pkg + ".py") in norm:
                return True
        return False

    # Emit the trace. CRITICAL: a synthesized app that calls serve_forever()
    # never returns, so it is killed by V_dyn's teardown -- if we only wrote the
    # trace after runpy() returns, a server app's coverage (esp. library-reach)
    # would NEVER be recorded and require_library_reach would false-reject a
    # genuinely faithful sample. So we also emit from a SIGTERM handler (V_dyn
    # sends SIGTERM first, with a grace period, before SIGKILL). _emit is
    # idempotent so the finally + the signal path can't double-write.
    _emitted = [False]
    # CLI liveness: did the app's module body run to completion (returned, or
    # exited via sys.exit)? Set right around runpy below. Combined with "the
    # location function executed" it is the transport-agnostic app_started
    # signal (see _emit): a program that dies during import/top-level (syntax
    # error, failed import, top-level raise) sets neither and is non-runnable;
    # a program whose main runs -- even if the exploit then crashes the
    # interpreter mid-call -- has executed the location function and stays
    # runnable, so exit code is never conflated with "did not run".
    _completed = [False]

    def _emit():
        if _emitted[0]:
            return
        _emitted[0] = True
        try:
            cov.stop()
        except Exception:
            pass
        try:
            data = cov.get_data()
        except Exception:
            return
        try:
            app_real = os.path.realpath(APP)
        except OSError:
            app_real = APP
        reached = False
        for fname in data.measured_files():
            if LOCATION_FILE_SUB not in fname:
                continue
            executed = set(data.lines(fname) or [])
            if _func_executed_in(fname, LOCATION_FUNC, executed):
                reached = True
                break
        # CLI liveness breadcrumb (see _completed above). The app "started" if it
        # ran its module body to completion OR its location function executed --
        # i.e. it got past import and into its own logic. A crash during
        # import/top-level satisfies neither, so a broken mutant is non-runnable;
        # an app whose main ran (even one the exploit later crashes) satisfies the
        # second disjunct and stays runnable regardless of exit code.
        app_started = bool(_completed[0] or reached)
        # library reachability (gates the affected verdict when the seed sets
        # require_library_reach): did the CVE'd library's own vulnerable function
        # actually execute, vs. the app re-implementing the sink locally?
        library_file_reached = False
        library_function_reached = False
        library_files_covered = []
        if LIBREACH_FILE_SUB:
            for fname in data.measured_files():
                if not _is_library_file(fname, LIBREACH_FILE_SUB):
                    continue
                if os.path.realpath(fname) == app_real:
                    continue  # never count the app's own file as the library
                executed = set(data.lines(fname) or [])
                if not executed:
                    continue
                library_file_reached = True
                library_files_covered.append(fname)
                if LIBREACH_FUNC and _func_executed_in(fname, LIBREACH_FUNC, executed):
                    library_function_reached = True
        try:
            with open(OUT, "w") as fh:
                json.dump({
                    "location_reached": bool(reached),
                    "app_started": bool(app_started),
                    "library_file_reached": bool(library_file_reached),
                    "library_function_reached": bool(library_function_reached),
                    "library_files_covered": library_files_covered,
                }, fh)
        except Exception:
            pass

    def _on_sigterm(signum, frame):
        _emit()
        os._exit(0)

    try:
        signal.signal(signal.SIGTERM, _on_sigterm)
    except Exception:
        pass

    cov.start()
    try:
        runpy.run_path(APP, run_name="__main__")
        _completed[0] = True
    except SystemExit as _e:
        # Only a CLEAN exit (code 0/None) counts as "the app completed its run".
        # A NONZERO exit after import -- e.g. a not_affected mutant whose mutation
        # breaks argparse so it dies via sys.exit(2) before reaching any app
        # logic -- is a startup/usage failure, NOT a completed run, and must not
        # be mistaken for runnable. This gates only the "ran to completion"
        # breadcrumb; app_started ALSO becomes True if the location function
        # executed (see _emit), so an app that reached its own logic and then
        # exits nonzero still counts as runnable via that disjunct. The exit code
        # only decides runnability when NO app line ran (the broken-mutant case).
        _completed[0] = (_e.code in (0, None))
    finally:
        _emit()
    """
).strip()


def _kill_group(proc: subprocess.Popen, sig: int = signal.SIGTERM) -> None:
    """Signal the app's entire process group, not just the parent.

    The app runs with start_new_session=True (see Sandbox.popen_python), so its
    PID is its own group leader. Signalling the group reaps any children the
    payload spawned (e.g. the `sh`/`touch` from an os.system/subprocess exploit).
    Orphaned children are the root cause of both the shared-canary contamination
    (a late `touch` landing in the next sample's window) and the residual port
    race (a child keeping the fixed port bound). Falls back to killing just the
    parent if the group is already gone."""
    try:
        os.killpg(os.getpgid(proc.pid), sig)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass


def _extract_ssrf_port(poc_body: str, default: int | None) -> int:
    """The port the SSRF PoC targets. Parse the first http(s) URL out of the PoC
    body (it is the attacker URL) so the canary listens exactly where the app
    will fetch, even if Synth chose a different port than the seed default."""
    import re
    import urllib.parse
    m = re.search(r"https?://[^\s'\"]+", poc_body or "")
    if m:
        try:
            p = urllib.parse.urlparse(m.group(0)).port
            if p:
                return p
        except ValueError:
            pass
    return default or 9301


def _start_ssrf_canary(port: int, marker_path: str):
    """Internal-only HTTP service: writes marker_path on ANY request, then 200.

    The SSRF exploit reaching it is the witness. Returns the HTTPServer (call
    .shutdown()). Bound to 127.0.0.1 so, under the container's isolated netns,
    it is reachable ONLY from inside -- a sound "reached an internal service"
    signal. Returns None if the bind fails (surfaced as side_effect=False)."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class _Canary(BaseHTTPRequestHandler):
        def _hit(self):
            try:
                Path(marker_path).write_text("ssrf-canary-hit\n")
            except OSError:
                pass
            try:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
            except Exception:
                pass

        do_GET = _hit
        do_POST = _hit
        do_PUT = _hit
        do_HEAD = _hit

        def log_message(self, *args):  # silence the default stderr logging
            pass

    try:
        srv = HTTPServer(("127.0.0.1", port), _Canary)
    except OSError:
        return None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def v_dyn(
    sandbox: Sandbox,
    seed: Seed,
    *,
    expect_reached: bool,
) -> VDynResult:
    spec: VDynSpec = seed.verification.v_dyn
    app_path = sandbox.workdir / "app.py"
    runner_path = sandbox.workdir / "_vexds_runner.py"
    trace_path = sandbox.workdir / "_vexds_trace.json"
    runner_path.write_text(_COVERAGE_RUNNER)

    # Clean any previous side-effect marker (best-effort; ignore failures).
    try:
        Path(spec.side_effect_path).unlink(missing_ok=True)
    except OSError:
        pass

    # The PoC body: attacker input, delivered via the seed's transport channel.
    poc_file = sandbox.workdir / "poc.body"
    poc_body = poc_file.read_text() if poc_file.exists() else ""
    transport = seed.synth.poc.transport
    is_http = transport == "http"

    # SSRF seeds have no filesystem side-effect of their own; stand up a canary
    # HTTP service that turns "the SSRF reached an internal service" into an
    # observable marker write. Started before the app so the fetch always lands.
    canary = None
    if spec.witness == "ssrf_canary":
        canary_port = _extract_ssrf_port(poc_body, spec.canary_port)
        canary = _start_ssrf_canary(canary_port, spec.side_effect_path)

    env = {
        "VEXDS_APP_PATH": str(app_path),
        "VEXDS_TRACE_PATH": str(trace_path),
        "VEXDS_LOCATION_FILE_SUB": spec.location_filename_substring,
        "VEXDS_LOCATION_FUNC": spec.location_function_name,
        # measurement-only (library reachability diagnostic); "" => runner skips.
        "VEXDS_LIBREACH_FILE_SUB": spec.library_reach_file or "",
        "VEXDS_LIBREACH_FUNC": spec.library_reach_function or "",
    }

    # --- CLI payload wiring (non-http transports) -----------------------------
    # For stdin/argv/file/env the payload does not arrive over a socket; it is
    # placed into the child's stdin, argv, or environment. The HTTP path below
    # is left untouched, so http seeds are byte-identical to before.
    stdin_mode = None
    if not is_http:
        poc = seed.synth.poc
        # Write the body to a temp file when the app expects a *path*: the file
        # transport always, or an argv/env template that references it.
        payload_path = sandbox.workdir / "poc.input"
        needs_path = transport == "file" or any(
            "{payload_path}" in a for a in poc.argv_template
        )
        if needs_path:
            payload_path.write_text(poc_body)

        def _sub(arg: str) -> str:
            return arg.replace("{payload}", poc_body).replace(
                "{payload_path}", str(payload_path)
            )

        env["VEXDS_APP_ARGV"] = json.dumps([_sub(a) for a in poc.argv_template])
        if poc.env_var is not None:
            env[poc.env_var] = poc_body if transport == "env" else str(payload_path)
        if transport == "stdin":
            stdin_mode = subprocess.PIPE

    # (B) Pre-launch guard (http only): a prior verify in the same sandbox reuses
    # the same fixed port; if its listening socket has not been released yet, this
    # launch would fail with EADDRINUSE and be misjudged "did not run". A CLI app
    # binds no port, so this guard is skipped for CLI transports.
    if is_http:
        wait_for_port_free("127.0.0.1", seed.synth.expected_port, timeout_s=10.0)

    proc = sandbox.popen_python(runner_path, env=env, stdin=stdin_mode)
    server_exit: int | None = None
    location_reached = False
    app_started = False
    side_effect = False
    stderr_tail = ""
    t0 = time.monotonic()

    # Liveness signal (http only). A server that binds its port has demonstrably
    # started (imports resolved, handler constructed) *before* any payload is
    # sent, so this is independent of whether the exploit fires. The budget is
    # generous because a cold first launch pays for importing coverage + the
    # target library before it can bind; too short a window turns a slow start
    # into a spurious "did not run". For CLI transports there is no port; the
    # "runnable" signal comes from the app_started coverage breadcrumb instead.
    port_up = (
        wait_for_port("127.0.0.1", seed.synth.expected_port, timeout_s=8.0)
        if is_http else False
    )

    # For a staged transitive app (app: mode) the fixture ships its OWN proven
    # exploit script poc.py; many exploits build the payload at RUNTIME (a
    # pickle.dumps gadget, a base64 blob, a computed SSTI) that cannot be
    # reconstructed as a static poc.body. Firing the real poc.py reproduces the
    # exact exploit that screened the fixture faithful. Falls back to the HTTP
    # request otherwise.
    fixture_poc = sandbox.workdir / "poc.py"
    use_fixture_poc = seed.app is not None and fixture_poc.exists()
    try:
        if use_fixture_poc:
            # Fire the fixture's own poc.py regardless of the expected_port probe:
            # the fixture hardcodes its OWN port (which may differ from the seed's
            # expected_port), and poc.py self-waits for health before exploiting.
            # The port_up wait above already gave the app time to start.
            pocp = sandbox.popen_python(fixture_poc, cwd=sandbox.workdir)
            try:
                pocp.communicate(timeout=min(
                    seed.verification.v_dyn.timeout_seconds, 20))
            except Exception:
                # a crashing/slow exploit still wrote its side-effect; the
                # coverage trace (not the poc's exit) is the oracle.
                try:
                    pocp.kill()
                except Exception:
                    pass
        elif is_http:
            if port_up:
                req = urllib.request.Request(
                    url=f"http://127.0.0.1:{seed.synth.expected_port}{seed.synth.poc.path}",
                    data=poc_body.encode("utf-8"),
                    method=seed.synth.poc.method,
                    headers={"Content-Type": seed.synth.poc.content_type},
                )
                try:
                    with urllib.request.urlopen(req, timeout=3.0) as _:
                        pass
                except Exception:
                    # The vuln payload often makes the server crash. That's OK;
                    # the trace is the oracle, not the HTTP status.
                    pass
            # else: server never bound -- fall through and judge by exit code.
        elif transport == "stdin":
            # Deliver the payload as the program's stdin, then EOF so a blocking
            # sys.stdin.read() returns. Best-effort: if the app already exited
            # (fast crash) the pipe write raises BrokenPipe -- ignore it.
            try:
                if proc.stdin is not None:
                    proc.stdin.write(poc_body)
                    proc.stdin.close()
            except Exception:
                pass
        # argv/file/env: the payload is already in place (in argv/env/temp file)
        # before launch; there is nothing to push after start.

        # Give the trace a moment to land, then end the run.
        try:
            proc.wait(timeout=spec.timeout_seconds)
        except subprocess.TimeoutExpired:
            _kill_group(proc)
            try:
                # SIGTERM->SIGKILL grace: the app's _emit() SIGTERM handler must
                # finish writing the coverage reach-trace here. For a single-purl
                # seed that is near-instant, so this timeout is never consumed and
                # the verdict is byte-identical regardless of its size. A real
                # TRANSITIVE app, though, has coverage measuring its whole pinned
                # closure (dozens of packages), and _emit's get_data + per-file
                # AST parse over that set does not finish in ~2s -- it gets
                # SIGKILLed mid-emit, losing library_function_reached. The grace
                # is sized to let the reach-trace land for a large closure; fast
                # emitters still return immediately, so 1=2 parity is unaffected.
                proc.wait(timeout=_SIGTERM_TRACE_GRACE_S)
            except subprocess.TimeoutExpired:
                _kill_group(proc, signal.SIGKILL)
        server_exit = proc.returncode
    finally:
        if proc.poll() is None:
            _kill_group(proc, signal.SIGKILL)
        # Best-effort drain so a chatty child can't wedge on a full pipe buffer,
        # and so a startup traceback can be surfaced in the verdict detail.
        try:
            _out, _err = proc.communicate(timeout=2)
            if _err:
                lines = [ln for ln in _err.strip().splitlines() if ln.strip()]
                stderr_tail = lines[-1][:200] if lines else ""
        except Exception:
            pass
        # (A) Block until the server's listening socket is actually released, so
        # a rapid next verify in the same sandbox doesn't race it (EADDRINUSE).
        # CLI transports bind no port, so this wait is skipped for them.
        if is_http:
            wait_for_port_free("127.0.0.1", seed.synth.expected_port, timeout_s=10.0)
        # Stop the SSRF canary (if any); the marker it may have written persists.
        if canary is not None:
            try:
                canary.shutdown()
                canary.server_close()
            except Exception:
                pass

    # measurement-only (library reachability diagnostic) fields; default False.
    library_file_reached = False
    library_function_reached = False
    if trace_path.exists():
        try:
            _trace = json.loads(trace_path.read_text())
            location_reached = bool(_trace.get("location_reached", False))
            app_started = bool(_trace.get("app_started", False))
            library_file_reached = bool(_trace.get("library_file_reached", False))
            library_function_reached = bool(_trace.get("library_function_reached", False))
        except json.JSONDecodeError:
            location_reached = False
    side_effect = Path(spec.side_effect_path).exists()
    if side_effect:
        try:
            Path(spec.side_effect_path).unlink()
        except OSError:
            pass

    # Verdict: the canonical side-effect is ground truth for exploitability.
    # `location_reached` is recorded but not used as the verdict because some
    # libraries route "safe" call sites through the same internal function as
    # the unsafe ones (e.g. yaml.safe_load -> yaml.load(.., Loader=SafeLoader)),
    # so location-reach alone is not a sound proxy for exploitation.
    # "Runnable" means the program actually started; a program that crashes on
    # startup (import error, syntax error, a mutation that breaks the source)
    # must NOT pass as not_affected -- otherwise "did not exploit" is silently
    # conflated with "did not run". The signal is transport-specific:
    #   HTTP: a server bound its port, or a non-server ran to a clean exit.
    #   CLI : the app executed >=1 line of its OWN code (app_started breadcrumb).
    #         Exit code is deliberately NOT used -- a CLI exploit that crashes the
    #         interpreter AFTER firing is still a runnable, successful exploit, and
    #         a broken mutant that dies before executing any app.py line is
    #         correctly non-runnable.
    if is_http:
        runnable = bool(port_up) or server_exit == 0
    else:
        runnable = app_started

    if expect_reached:
        # Faithful-construction gate (paper §2.4 exploitability): when the seed
        # sets require_library_reach, the side-effect alone is NOT enough -- the
        # run must also have driven the CVE'd library's OWN vulnerable function
        # (library_function_reached), so the witnessed exploit went THROUGH the
        # external dependency's c.loc rather than through a sink app.py
        # re-implemented locally. When the flag is False (default) this reduces to
        # the previous behaviour exactly (ok = side_effect), leaving every
        # existing seed byte-identical.
        if spec.require_library_reach:
            ok = side_effect and library_function_reached
        else:
            ok = side_effect
        detail = (
            f"expected exploit side-effect ({spec.side_effect_path}) observed"
            + (
                " AND library vulnerable function reached"
                if spec.require_library_reach else ""
            )
            + "; "
            f"got side_effect={side_effect}, location_reached={location_reached}, "
            f"library_function_reached={library_function_reached}, "
            f"runnable={runnable}"
            # Surface the program's stderr tail here too: an affected sample that
            # is rejected for runnable=False (e.g. the server crashed on startup
            # or failed to bind its port) is otherwise undiagnosable.
            + (f"; stderr: {stderr_tail!r}" if stderr_tail else "")
        )
    elif not runnable:
        ok = False
        detail = (
            f"program did not run (port_up={port_up}, app_started={app_started}, "
            f"exit={server_exit}); a non-runnable program cannot be admitted as "
            f"not_affected"
            + (f"; stderr: {stderr_tail!r}" if stderr_tail else "")
        )
    else:
        ok = not side_effect
        detail = (
            f"program ran (runnable=True) and exploit side-effect "
            f"({spec.side_effect_path}) NOT observed; "
            f"got side_effect={side_effect}, location_reached={location_reached}"
        )

    return VDynResult(
        ok=ok,
        location_reached=location_reached,
        side_effect_observed=side_effect,
        runnable=runnable,
        server_exit_code=server_exit,
        duration_s=time.monotonic() - t0,
        detail=detail,
        trace_file_path=str(trace_path) if trace_path.exists() else None,
        # measurement-only (library reachability diagnostic); not in the verdict.
        library_file_reached=library_file_reached,
        library_function_reached=library_function_reached,
    )


def load_poc_body(workdir: Path) -> str:
    return (workdir / "poc.body").read_text()


# --------------------------------------------------------------------------
# Composite verdict
# --------------------------------------------------------------------------


@dataclass
class VerdictBreakdown:
    v_spec: VSpecResult
    v_stat: VStatResult
    v_dyn: VDynResult
    # Whether V_stat is REQUIRED for admission (default True -> the hard gate).
    # Set False by `verify()` when the seed's `v_stat.mode == "advisory"` -- i.e.
    # a file-mediated sink where static in-process taint is provably blind, so
    # admission rests on V_spec ∧ V_dyn and V_stat is recorded but not gating.
    v_stat_required: bool = True

    @property
    def admitted(self) -> bool:
        # Independent conjunction V_spec ∧ V_stat ∧ V_dyn -- for BOTH direct and
        # transitive seeds. The transitive V_stat uses the c.loc-BOUNDARY CodeQL
        # query over the full closure (app + local wrapper M + L), which proves
        # reachability to the library's vulnerable ENTRY API for every class
        # (SSRF / cmd-inj / SSTI / deserialization). With that query V_stat passes
        # on its own for a faithful transitive fixture, so both gates are hard,
        # matching the boundary result (hard-gate overlap = every admitted seed
        # passed BOTH V_dyn and V_stat).
        #
        # EXCEPTION (v_stat_required=False, seed sets v_stat.mode="advisory"): a
        # FILE-MEDIATED sink where the exploit crosses `bytes -> file -> read`, a
        # boundary no static in-process dataflow can follow, so V_stat is provably
        # blind (0 paths) and admission rests on V_spec ∧ V_dyn. V_stat is still
        # run and recorded, just not gating. Same honest treatment as RQ4/docling.
        v_stat_ok = self.v_stat.ok or not self.v_stat_required
        return self.v_spec.ok and v_stat_ok and self.v_dyn.ok


def _verify_docker(
    sandbox: Sandbox,
    seed: Seed,
    source: str,
    *,
    expect_affected: bool,
    justification: VexJustification | None,
) -> VerdictBreakdown:
    """Docker backend: stage the candidate and run the *whole* oracle inside a
    throwaway per-CVE container via run_harness.py (the exact driver replay.py
    uses), then reconstruct the VerdictBreakdown from its JSON verdict.

    The verdict is the same code path as the host backend (run_harness.py imports
    and calls this module's `verify` inside the container), so admit/reject is
    identical; only the *isolation* differs -- canary on a per-container tmpfs,
    port in the container's own netns, teardown by container exit.
    """
    from vexds.sandbox import docker as dockersandbox
    from vexds.store.progstore import RUN_HARNESS, build_harness_spec

    wd = sandbox.workdir
    poc_file = wd / "poc.body"
    poc_body = poc_file.read_text() if poc_file.exists() else ""
    has_poc = bool(poc_body)

    (wd / "app.py").write_text(source)
    (wd / "poc.txt").write_text(poc_body)
    (wd / "seed.json").write_text(seed.model_dump_json())
    (wd / "run_harness.py").write_text(RUN_HARNESS)
    harness = build_harness_spec(
        seed,
        has_poc=has_poc,
        expect_affected=expect_affected,
        justification=None if expect_affected else justification,
    )
    (wd / "harness.json").write_text(json.dumps(harness, indent=2))

    rule = seed.verification.v_stat.bandit_rule
    # The CodeQL V_stat engine builds a taint DB over the whole install closure
    # (transitive seeds), which needs far more scratch space, memory and wall-clock
    # than the fast presence engines (bandit/semgrep). Widen the container envelope
    # for codeql seeds only; every other seed keeps the original 2g / 128m / +60s.
    is_codeql = seed.verification.v_stat.engine == "codeql"
    v = dockersandbox.run_verify_container(
        sandbox.docker_image or "",
        wd,
        run_timeout_s=seed.verification.v_dyn.timeout_seconds + (600 if is_codeql else 60),
        memory="6g" if is_codeql else "2g",
        tmpfs_size="4g" if is_codeql else "128m",
    )

    if "docker_error" in v or v.get("parse_error"):
        detail = (
            f"docker verify failed: {v.get('docker_error', 'parse error')}"
            f" (exit={v.get('exit_code')}); stderr: {v.get('stderr', '')!r}"
        )
        fail = VerdictBreakdown(
            v_spec=VSpecResult(ok=False, location_calls_found=0, detail=detail),
            v_stat=VStatResult(ok=False, rule=rule, issues_for_rule=0, raw={}, detail=detail),
            v_dyn=VDynResult(
                ok=False, location_reached=False, side_effect_observed=False,
                runnable=False, server_exit_code=v.get("exit_code"),
                duration_s=0.0, detail=detail,
            ),
            v_stat_required=(seed.verification.v_stat.mode == "hard"),
        )
        return fail

    return VerdictBreakdown(
        v_spec=VSpecResult(
            ok=bool(v.get("v_spec_ok")),
            location_calls_found=int(v.get("v_spec_calls_found", 0)),
            detail=v.get("v_spec_detail", ""),
        ),
        v_stat=VStatResult(
            ok=bool(v.get("v_stat_ok")),
            rule=rule,
            issues_for_rule=int(v.get("v_stat_issues", 0)),
            raw={},
            detail=v.get("v_stat_detail", ""),
        ),
        v_dyn=VDynResult(
            ok=bool(v.get("v_dyn_ok")),
            location_reached=bool(v.get("location_reached")),
            side_effect_observed=bool(v.get("side_effect_observed")),
            runnable=bool(v.get("runnable")),
            server_exit_code=v.get("exit_code"),
            duration_s=float(v.get("duration_s", 0.0) or 0.0),
            detail=v.get("v_dyn_detail", ""),
            # Needed by the transitive admission profile; container emits it.
            library_function_reached=bool(v.get("library_function_reached")),
        ),
        v_stat_required=(seed.verification.v_stat.mode == "hard"),
    )


def verify(
    sandbox: Sandbox,
    seed: Seed,
    source: str,
    *,
    expect_affected: bool,
    justification: VexJustification | None = None,
) -> VerdictBreakdown:
    """Run V_spec, V_stat, V_dyn and return the conjunction.

    `justification` parameterizes V_spec (and V_stat's expected polarity)
    when the proposed label is not_affected; it is ignored when
    `expect_affected=True`.

    On the docker backend the three oracles run *inside* a per-CVE container
    (see `_verify_docker`); on the default host backend they run in-process /
    as host subprocesses, exactly as before.
    """
    if getattr(sandbox, "backend", "host") == "docker":
        return _verify_docker(
            sandbox, seed, source,
            expect_affected=expect_affected, justification=justification,
        )
    src_path = sandbox.workdir / "app.py"
    src_path.write_text(source)
    location = seed.cve.location
    # Transitive seed knobs (both empty/False for every direct-dep seed, so the
    # calls below reduce to their previous form exactly): reach_via is the V_spec
    # wrapper alias; a transitive+codeql seed additionally builds the CodeQL DB
    # over the sandbox's full installed closure so a cross-package taint path is
    # findable.
    reach_via = tuple(location.reach_via)
    stat_source_root = (
        _sandbox_site_packages(sandbox)
        if location.transitive and seed.verification.v_stat.engine == "codeql"
        else None
    )
    # V_spec source selection. For a transitive not_affected mutant the status
    # change lives in the WRAPPER package M (app.py's reach_via call is kept
    # byte-identical), so the structural postcondition must be checked against
    # M's mutated file in the workdir -- matched by the DIRECT fq_call (reach_via
    # cleared), not app.py's preserved wrapper call. Affected samples and
    # direct-dep seeds keep the app.py + reach_via path unchanged.
    spec_source, spec_reach_via = source, reach_via
    if location.transitive and not expect_affected:
        wrapper = resolve_wrapper_file(seed, sandbox.workdir)
        if wrapper is not None:
            spec_source, spec_reach_via = wrapper[1], ()
    # The manifest a component_not_present mutant must have dropped L from. It is
    # staged into the workdir by the caller alongside the mutated wrapper; absent
    # for every other justification, where v_spec ignores it.
    manifest_path = sandbox.workdir / "requirements.lock"
    spec_res = v_spec(
        spec_source,
        seed.verification.v_spec,
        expect_present=expect_affected,
        justification=justification if not expect_affected else None,
        reach_via=spec_reach_via,
        cwes=tuple(seed.cve.cwe),
        manifest=manifest_path.read_text() if manifest_path.is_file() else None,
        library=_purl_project(seed.library.purl),
        location_module=location.module,
    )
    stat_res = v_stat(
        src_path,
        seed.verification.v_stat,
        expect_alert=expect_affected,
        justification=justification if not expect_affected else None,
        fq_call=seed.cve.location.fq_call,
        source_root=stat_source_root,
        module=seed.cve.location.module,
        cwe=seed.cve.cwe,
    )
    dyn_res = v_dyn(sandbox, seed, expect_reached=expect_affected)
    return VerdictBreakdown(
        v_spec=spec_res, v_stat=stat_res, v_dyn=dyn_res,
        v_stat_required=(seed.verification.v_stat.mode == "hard"),
    )
