"""The mutation forms: one transformer per form, for the five VEX justifications.

Which forms a seed gets comes from its mutation profile
(`resources/mutation_profiles.yaml`, CWE -> profile -> forms per justification,
#16); `_TRANSFORMER_FNS` binds each built form's `fn` to the function here.
Transformers work on the location the seed declares (`cve.location`); they do
not assume a library or a CWE. Built (wiki/concepts/mutations.md, the rules in
wiki/suggestions/mutation-rules.md):

  - component_not_present          `uninstall_from_image`: the library leaves the
                                   mutant's image, stays in the manifest; the app
                                   guards every use of it
  - vulnerable_code_not_present    `dummy_function`: the functions the CVE's fix
                                   changes become dummies in the installed library
  - vulnerable_code_not_in_execute_path
                                   `dead_guard`: the sink's statement under
                                   `if False:`, the `else:` raising the
                                   feature-off error
  - vulnerable_code_cannot_be_controlled_by_adversary
                                   `constant_arg`: the attacker-controlled
                                   arguments take the parent's harmless values
  - inline_mitigations_already_exist
                                   `insert_sanitizer` (a sanitizer from
                                   resources/xi_cwe.yaml) is built, but IMAE is
                                   open on #68 and no paper seed declares it;
                                   `unsafe_parser` has none
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

import ast

import libcst as cst

from vexds.spec.models import MutationSpec, Seed, VulnLocation, VexJustification, VulnCategory
from vexds.spec.profiles import ProfileError
from vexds.spec.profiles import load as _profiles
# Shared sink matcher: Mut MUST recognize a call to c.loc exactly as V_spec does,
# or a sink V_spec admits can be un-mutatable (mutations "inapplicable") -> no
# not_affected samples. Import the single source of truth from verify so the two
# can never drift (this is what let snorkel's `LabelModel().load()` admit as
# affected yet skip all 3 mutations). No import cycle: verify imports models +
# sandbox, not mutate.
from vexds.verify.spec import (
    _call_matches,
    _call_matches_symbol,
    _fluent_constructor,
    _receiver_maps,
    _carries_taint,
    _names_in,
    _tainted_names,
    _purl_project,
    _all_location_calls,
    _import_error_guarded,
    _star_dict_literal,
    cnp_import_module,
)
from vexds.verify import dotted_expr, manifest_mentions, sanitizers_for
from vexds.verify.feature_off import RAISE_SOURCE as FEATURE_OFF_RAISE


@dataclass
class MutationResult:
    new_source: str
    description: str
    transformation_class: str   # "T_Delta" or "T_Equiv"
    target_justification: VexJustification
    # Transitive (P->M->L) mutants rewrite the WRAPPER package M's source file,
    # not app.py; app.py (`new_source`) is byte-identical to the affected sample.
    # These carry the mutated wrapper so the caller can stage it into the sandbox
    # workdir (V_dyn/V_stat/V_spec all read M from there) and archive it via
    # progstore. Both None for a direct-dep seed (the mutation lives in app.py).
    wrapper_rel_path: str | None = None
    wrapper_new_source: str | None = None
    # Every non-app.py file this mutation rewrote, as {program-relative path:
    # content}. Generalizes the wrapper pair above (which is kept for the existing
    # callers) because `component_not_present` also rewrites the MANIFEST, and a
    # CNP mutant staged without its manifest would be a no-op claim. A VCCA
    # mutant's shipped file (D6/P8) is bytes.
    file_overrides: dict[str, str | bytes] = field(default_factory=dict)
    # VCCA: the constants put in place of the attacker's input, each with the
    # argument it replaced and where the value came from (the parent's harmless
    # run, Args(P, x_h, c_P)), so the mutant can be rebuilt and audited.
    benign_values: list[dict] = field(default_factory=list)
    # CNP (`uninstall_from_image`): the distribution the mutant's image uninstalls,
    # and the import name V_dyn checks is absent there. None for every other form.
    uninstall: str | None = None
    component_import: str | None = None
    # VCNP (`dummy_function`): the library files the mutant's image replaces (path
    # inside site-packages -> source) and the record V_spec and V_dyn read
    # (`verify.vcnp.VCNP_KEYS`). Empty / None for every other form.
    library_files: dict[str, str] = field(default_factory=dict)
    vcnp: dict | None = None


# --------------------------------------------------------------------------
# AST helpers
# --------------------------------------------------------------------------


def _matches_location(
    func: cst.BaseExpression,
    location: VulnLocation,
    alias_to_module: dict[str, str] | None = None,
    var_to_class: dict[str, str] | None = None,
) -> bool:
    """Whether `func` is a Call.func node referring to the configured location.

    Delegates to the SHARED `verify._call_matches` so Mut and V_spec recognize a
    call to c.loc identically (module fn, classmethod-on-name, bare, alias,
    instance chain ``Head(...).attr()``, and instance-via-var ``v = Head(); v.attr()``).
    The alias/var maps come from `verify._receiver_maps(tree)`, computed once per
    mutation and threaded in by the transformer; when omitted (empty), the
    map-free forms -- module fn / classmethod / bare / instance chain -- still
    match, which covers the common synthesized shapes.

    `location.reach_via` (empty for every direct-dep seed) is forwarded so the
    mutator recognizes a TRANSITIVE seed's wrapper call site exactly as V_spec
    does: a not_affected mutant of a transitive seed must remove / dead-guard /
    constant-ify the ``M.wrapper`` call in app.py (the sink site), and it can only
    do that if the mutator's location match sees the wrapper too. Same matcher,
    same reach_via -> Mut and V_spec cannot disagree about what the sink site is.
    """
    return _call_matches(
        func, location.fq_call, alias_to_module or {}, var_to_class or {},
        location.reach_via,
    )


# --------------------------------------------------------------------------
# Shell-awareness
# --------------------------------------------------------------------------
#
# The bare-callable transforms above assume the danger is the *callable* plus
# its positional args (true for eval/exec/pickle.loads/yaml.load: swap the
# callable to a safe alternative, gate it, or feed it a constant). For OS
# command-injection sinks -- `subprocess.run(cmd, shell=True)` /
# `subprocess.Popen(cmd, shell=True)` -- the danger is instead the
# `shell=True` KEYWORD together with the command string: the callable itself
# is benign (it is safe with an argv list and shell=False). So the
# not-present / cannot-be-controlled transforms need shell-aware variants that
# neutralize `shell=True` rather than swap the callable.

_SHELL_SINKS = {"subprocess.run", "subprocess.Popen"}


def _is_shell_true_kwarg(arg: cst.Arg) -> bool:
    return (
        arg.keyword is not None
        and isinstance(arg.keyword, cst.Name)
        and arg.keyword.value == "shell"
        and isinstance(arg.value, cst.Name)
        and arg.value.value == "True"
    )


def _call_has_shell_true(call: cst.Call) -> bool:
    return any(_is_shell_true_kwarg(a) for a in call.args)


def _is_shell_location(location: VulnLocation) -> bool:
    """Whether the seed's sink is a shell-based subprocess call.

    The seed opts in structurally: the fq_call is one of the subprocess
    shell entrypoints (`subprocess.run`/`subprocess.Popen`). Whether a
    *specific* matched call is actually shell-based (has `shell=True`) is
    decided per call site by `_call_has_shell_true`; a subprocess call that
    already uses an argv list + shell=False is left to the bare-callable path
    (it has no `shell=True` keyword to neutralize).
    """
    return location.fq_call in _SHELL_SINKS


# Keyword-gated sinks: the danger is the PRESENCE of a specific KEYWORD argument,
# not the callable and not a positional taint. `yacc.yacc(picklefile=<attacker>)`
# unpickles the file; the SAME `yacc.yacc(...)` without `picklefile=` just builds
# parser tables from a grammar (benign). So `vulnerable_code_not_present` drops
# the gate keyword and `vulnerable_code_cannot_be_controlled_by_adversary` makes
# its value constant -- exactly mirroring the shell case (shell=True / command).
# Keyed on fq_call, like `_SHELL_SINKS`. (verify/spec.py keeps its own copy of this map.)
_GATED_SINKS = {"yacc.yacc": "picklefile"}


def _gate_kwarg_for(location: VulnLocation) -> str | None:
    """The dangerous gate keyword for a keyword-gated sink, or None."""
    return _GATED_SINKS.get(location.fq_call)


# --------------------------------------------------------------------------
# Transformer 2: vulnerable_code_not_in_execute_path
# --------------------------------------------------------------------------


def _reads_names(node: cst.CSTNode, names: set[str]) -> set[str]:
    """Which of `names` the node reads; `x.Prompt` is not a read of Prompt."""
    found: set[str] = set()

    class _V(cst.CSTVisitor):
        def visit_Attribute(self, n: cst.Attribute) -> bool:
            n.value.visit(self)
            return False

        def visit_Name(self, n: cst.Name) -> None:
            if n.value in names:
                found.add(n.value)

    node.visit(_V())
    return found


def _params_defaults(params: cst.Parameters) -> list[cst.BaseExpression]:
    return [p.default for p in (*params.posonly_params, *params.params, *params.kwonly_params)
            if p.default is not None]


def _header_parts(node: cst.CSTNode) -> list[cst.CSTNode]:
    """The parts of a compound statement that run when the statement is reached,
    outside its body: an `if`/`elif` or `while` test, a `for` iterable, the `with`
    items, the `except` types, a `match` subject, and a `def`/`class`'s
    decorators, default values and bases (evaluated when it is defined). A sink
    or a use there is guarded by wrapping the whole statement (#57 review, point 6);
    statements in a body are guarded one by one, as before. Empty for anything
    else."""
    if isinstance(node, cst.If):
        parts: list[cst.CSTNode] = []
        cur: object = node
        while isinstance(cur, cst.If):          # the elif chain is one statement
            parts.append(cur.test)
            cur = cur.orelse
        return parts
    if isinstance(node, cst.While):
        return [node.test]
    if isinstance(node, cst.For):
        return [node.iter]
    if isinstance(node, cst.With):
        return [i.item for i in node.items]
    if isinstance(node, (cst.Try, cst.TryStar)):
        return [h.type for h in node.handlers if h.type is not None]
    if isinstance(node, cst.Match):
        return [node.subject]
    if isinstance(node, cst.FunctionDef):
        return [d.decorator for d in node.decorators] + _params_defaults(node.params)
    if isinstance(node, cst.ClassDef):
        return ([d.decorator for d in node.decorators]
                + [a.value for a in (*node.bases, *node.keywords)])
    return []


class _EnclosingStatementGuard(cst.CSTTransformer):
    """The statement-level guard shared by the dead guard and CNP: a one-line
    statement holding a site is wrapped (`leave_SimpleStatementLine`, in each
    subclass), and so is a compound statement whose header holds one
    (`_header_parts`). Subclasses say what a site is (`_is_site`) and how to wrap
    (`_wrap`); `guards` counts the wrapped statements, `module_level` those outside
    any function, which run at startup."""

    def __init__(self) -> None:
        super().__init__()
        self.guards = 0
        self.module_level = 0
        self._depth = 0                 # enclosing functions
        self._elifs: set[int] = set()

    def _is_site(self, node: cst.CSTNode) -> bool:
        raise NotImplementedError

    def _wrap(self, stmt: cst.BaseStatement) -> cst.BaseStatement:
        raise NotImplementedError

    def _guard_compound(self, original: cst.CSTNode, updated: cst.BaseStatement) -> cst.BaseStatement:
        if not any(self._is_site(p) for p in _header_parts(original)):
            return updated
        self.guards += 1
        if self._depth == 0:
            self.module_level += 1
        return self._wrap(updated)

    def visit_If(self, node: cst.If) -> bool:
        if isinstance(node.orelse, cst.If):
            self._elifs.add(id(node.orelse))
        return True

    def leave_If(self, original_node, updated_node):
        if id(original_node) in self._elifs:     # an elif: guarded with its whole `if`
            return updated_node
        return self._guard_compound(original_node, updated_node)

    def leave_While(self, original_node, updated_node):
        return self._guard_compound(original_node, updated_node)

    def leave_For(self, original_node, updated_node):
        return self._guard_compound(original_node, updated_node)

    def leave_With(self, original_node, updated_node):
        return self._guard_compound(original_node, updated_node)

    def leave_Try(self, original_node, updated_node):
        return self._guard_compound(original_node, updated_node)

    def leave_TryStar(self, original_node, updated_node):
        return self._guard_compound(original_node, updated_node)

    def leave_Match(self, original_node, updated_node):
        return self._guard_compound(original_node, updated_node)

    def leave_ClassDef(self, original_node, updated_node):
        return self._guard_compound(original_node, updated_node)

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool:
        self._depth += 1
        return True

    def leave_FunctionDef(self, original_node, updated_node):
        self._depth -= 1                # its decorators and defaults run in the enclosing scope
        return self._guard_compound(original_node, updated_node)


class _Unguarded(cst.CSTVisitor):
    """Counts the sites (`is_site(node)`, a Call or a Name) that are not inside the
    body of a guard (`is_guard(if_node)`): the check that no site was left out,
    run on the mutant (#57 review, point 6). `skip(node)` prunes a subtree (CNP's
    own import guards); attribute names (`x.Prompt`) are not sites."""

    def __init__(self, is_site: Callable[[cst.CSTNode], bool], is_guard: Callable[[cst.If], bool],
                 skip: Callable[[cst.CSTNode], bool] = lambda n: False) -> None:
        super().__init__()
        self.is_site, self.is_guard, self.skip = is_site, is_guard, skip
        self.depth = 0
        self.sites = 0
        self.unguarded = 0
        self._in_test = 0

    def on_visit(self, node: cst.CSTNode) -> bool:
        if self.skip(node):
            return False
        if isinstance(node, (cst.Call, cst.Name)) and not self._in_test and self.is_site(node):
            self.sites += 1
            if self.depth == 0:
                self.unguarded += 1
        return super().on_visit(node)

    def visit_Attribute(self, node: cst.Attribute) -> bool:
        node.value.visit(self)
        return False

    def visit_If_test(self, node: cst.If) -> None:
        if self.is_guard(node):
            self._in_test += 1

    def leave_If_test(self, node: cst.If) -> None:
        if self.is_guard(node):
            self._in_test -= 1

    def visit_If_body(self, node: cst.If) -> None:
        if self.is_guard(node):
            self.depth += 1

    def leave_If_body(self, node: cst.If) -> None:
        if self.is_guard(node):
            self.depth -= 1


class _GuardLocationWithFalse(_EnclosingStatementGuard):
    """Wrap every statement containing a location call inside `if False:`.

    Postcondition for vulnerable_code_not_in_execute_path: every call to the
    location is dominated by a statically-false predicate, so constant
    propagation / dead-code analysis declares the call site unreachable.

    We operate at the statement level: a SimpleStatementLine that contains
    the location call gets wrapped in `if False: <stmt>`. This is sufficient
    for synthetic apps where the location is invoked at a top-level statement.

    The feature is turned off on purpose: the `else:` raises the feature-off
    error (`verify/feature_off.py`, `raise NotImplementedError("feature
    disabled")`), so nothing after the guard runs on the result that was never
    computed, and the verifier accepts the error only where it was raised
    (wiki/decisions/2026-10-21-feature-off-expected-error.md). It replaced the
    `_UNSET = object()` placeholder, whose misuse the app failed on by accident.
    A call outside any function runs at startup, where the raise would stop the
    app: those are counted in `module_level` and the mutation is refused.
    """

    def __init__(self, location: VulnLocation,
                 alias_to_module: dict[str, str] | None = None,
                 var_to_class: dict[str, str] | None = None) -> None:
        super().__init__()
        self.location = location
        self.alias_to_module = alias_to_module or {}
        self.var_to_class = var_to_class or {}

    @property
    def guards_inserted(self) -> int:
        return self.guards

    def _is_site(self, node: cst.CSTNode) -> bool:
        return self._contains_location(node)

    def _wrap(self, stmt: cst.BaseStatement) -> cst.BaseStatement:
        return cst.If(test=cst.Name("False"), body=cst.IndentedBlock(body=[stmt]),
                      orelse=_feature_off_else())

    def _contains_location(self, node: cst.CSTNode) -> bool:
        # Walk the subtree looking for a Call whose func matches the location.
        found = [False]

        class _Visitor(cst.CSTVisitor):
            def __init__(self, outer):
                super().__init__()
                self.outer = outer

            def visit_Call(self, call: cst.Call) -> None:
                if _matches_location(call.func, self.outer.location,
                                     self.outer.alias_to_module, self.outer.var_to_class):
                    found[0] = True

        node.visit(_Visitor(self))
        return found[0]

    def leave_SimpleStatementLine(
        self,
        original_node: cst.SimpleStatementLine,
        updated_node: cst.SimpleStatementLine,
    ) -> cst.BaseStatement:
        if not self._contains_location(updated_node):
            return updated_node
        self.guards += 1
        if self._depth == 0:
            self.module_level += 1
        return self._wrap(updated_node)


def _feature_off_else() -> cst.Else:
    """`else: raise NotImplementedError("feature disabled")` (verify/feature_off.py)."""
    return cst.Else(body=cst.IndentedBlock(body=[cst.parse_statement(FEATURE_OFF_RAISE)]))


def _apply_dead_guard(source: str, location: VulnLocation) -> tuple[str, int]:
    tree = cst.parse_module(source)
    alias_map, var_map = _receiver_maps(tree)
    t = _GuardLocationWithFalse(location, alias_map, var_map)
    new_tree = tree.visit(t)
    if t.module_level:
        raise ValueError(
            f"vulnerable_code_not_in_execute_path inapplicable: {t.module_level} "
            f"`{location.fq_call}` call(s) at module level run at startup, where the "
            f"feature-off raise would stop the app")
    alias_map, var_map = _receiver_maps(new_tree)
    left = _Unguarded(
        lambda n: isinstance(n, cst.Call) and _matches_location(n.func, location, alias_map, var_map),
        lambda n: isinstance(n.test, cst.Name) and n.test.value == "False")
    new_tree.visit(left)
    if left.unguarded:
        raise ValueError(
            f"vulnerable_code_not_in_execute_path inapplicable: {left.unguarded} of "
            f"{left.sites} `{location.fq_call}` call(s) could not be guarded")
    return new_tree.code, t.guards_inserted


# --------------------------------------------------------------------------
# Transformer 3: vulnerable_code_cannot_be_controlled_by_adversary
# --------------------------------------------------------------------------


# A short constant payload that yaml.load (and similar parsers) accept; we
# choose an empty YAML document so the location runs but does nothing dangerous.
_CONSTANT_BYTES = cst.SimpleString('b""')

# For a shell sink the command must stay a runnable, benign shell string --
# `b""` would produce a degenerate program (`subprocess.run(b"", shell=True)`
# is not a meaningful command). A constant `"echo ok"` keeps the call runnable
# while carrying zero attacker-controlled taint.
_CONSTANT_SHELL_COMMAND = cst.SimpleString('"echo ok"')


def _pos(args: list[cst.Arg], arg: cst.Arg) -> int:
    """The position of `arg` among `args`, by identity (libcst nodes compare by
    value, so `f(x, x)` would give both the same index)."""
    return next(i for i, a in enumerate(args) if a is arg)


#: The first directories of an absolute filesystem path. A harmless value under
#: one of them is a file the sink reads (D6); another value that starts with "/"
#: (`/status`, a URL path) is just a string (#57 review, nit).
_FS_ROOTS = frozenset({"tmp", "var", "home", "app", "root", "usr", "etc", "opt", "srv",
                       "mnt", "dev", "proc", "run", "data", "workspace", "src"})


def _looks_like_file_path(value: object) -> bool:
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not isinstance(value, str) or not value.startswith("/"):
        return False
    return value[1:].split("/", 1)[0] in _FS_ROOTS


def _is_loopback_url(value: object) -> bool:
    """An http(s) URL on the run's own machine (127.0.0.0/8, localhost, ::1): a
    file the PoC serves itself, the attack's bytes at the same URL (P8, #126
    item 7). The tracer's `_loopback_url` makes the same test."""
    import ipaddress
    from urllib.parse import urlsplit
    if not isinstance(value, str):
        return False
    try:
        u = urlsplit(value)
        host = (u.hostname or "").rstrip(".").lower()
        if u.scheme.lower() not in ("http", "https") or not host:
            return False
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _ReplaceLocationArgsWithConstant(cst.CSTTransformer):
    """Replace every positional argument of every location call with a constant.

    Postcondition for vulnerable_code_cannot_be_controlled_by_adversary:
    every call to the location takes only constant-literal arguments, so no
    taint path from an external source reaches the location.

    Shell-aware: for a subprocess shell sink the constant is a benign shell
    command string (`"echo ok"`) rather than `b""`, and `shell=True` is left
    in place -- the point of this justification is that the command is a
    fixed constant, not that the shell is removed (that is vcnp's job).
    """

    def __init__(self, location: VulnLocation,
                 alias_to_module: dict[str, str] | None = None,
                 var_to_class: dict[str, str] | None = None,
                 tainted_names: set[str] | None = None,
                 c_p_calls: list[dict] | None = None,
                 c_p_files: dict[str, bytes] | None = None) -> None:
        super().__init__()
        self.location = location
        self.alias_to_module = alias_to_module or {}
        self.var_to_class = var_to_class or {}
        self.tainted_names = tainted_names or set()
        self.replacements = 0
        self._shell = _is_shell_location(location)
        # The parent's harmless-run calls of c_P (`build.run.parent_c_p_calls`).
        # None = the caller gave none (the old fixed constant, kept for direct
        # callers); a list = take each value from it, or refuse.
        self.c_p_calls = c_p_calls
        self.benign_values: list[dict] = []
        # D6/P8: the saved copies' bytes by their name (`build.run.parent_c_p_files`),
        # and the files this mutant ships beside app.py (name -> bytes).
        self.c_p_files = c_p_files or {}
        self.shipped: dict[str, bytes] = {}
        # Variables a location call is made on, with their class (`p` -> `Prompter`
        # for `p.render()` after `p = Prompter(...)`): `leave_Assign` replaces that
        # constructor's arguments. Set by `_apply_constant_arg`.
        self.receiver_vars: dict[str, str] = {}
        # A `**name` dict literal a location call unpacks (#109): id of the Dict node
        # -> the names the call is recorded under, and the ids of those calls. Set by
        # `_apply_constant_arg`.
        self.star_dicts: dict[int, set[str]] = {}
        self.star_calls: dict[int, set[str]] = {}

    def _value(self, quals: set[str], position: int | None, keyword: str | None,
               default: cst.BaseExpression) -> cst.BaseExpression:
        """The constant for one argument: the value the parent's benign run gave
        that parameter (by position, or by keyword name), as a literal."""
        if self.c_p_calls is None:
            return default
        call = next((c for c in self.c_p_calls if c.get("qualname") in quals), None)
        args = (call or {}).get("args") or []
        rec = (next((a for a in args if a.get("name") == keyword), None) if keyword
               else (args[position] if position is not None and position < len(args) else None))
        which = f"keyword `{keyword}`" if keyword else f"argument {position}"
        return self._literal(rec, which, quals, call, keyword or position)

    def _star_value(self, quals: set[str], key: str, default: cst.BaseExpression) -> cst.BaseExpression:
        """The constant for one entry of a dict literal unpacked into the sink with
        `**` (#109): the parameter of that name, else the entry of that key in the
        `**kwargs` dict the parent's benign run recorded (fsspec's `filesystem(protocol,
        **storage_options)` takes `fo` there)."""
        if self.c_p_calls is None:
            return default
        call = next((c for c in self.c_p_calls if c.get("qualname") in quals), None)
        args = (call or {}).get("args") or []
        rec = next((a for a in args if a.get("name") == key), None)
        if rec is None:
            for a in args:
                try:
                    v = ast.literal_eval(a["repr"]) if a.get("literal") else None
                except (ValueError, SyntaxError):
                    continue
                if isinstance(v, dict) and key in v:
                    rec = {"name": key, "repr": repr(v[key]), "literal": True}
                    # The copy the tracer saved of that entry's file or loopback URL
                    # (D6, P8).
                    f = (a.get("entry_files") or {}).get(key)
                    if f:
                        rec["file"] = f
                    break
        return self._literal(rec, f"`**` entry `{key}`", quals, call, key)

    def _literal(self, rec: dict | None, which: str, quals: set[str], call: dict | None,
                 argument: str | int | None) -> cst.BaseExpression:
        """The recorded value `rec` as a literal, or the mutation refused with why."""
        if rec is None:
            raise NotImplementedError(
                f"vulnerable_code_cannot_be_controlled_by_adversary: the parent's benign run "
                f"recorded no value for {which} of {'/'.join(sorted(quals))}")
        try:
            value = ast.literal_eval(rec["repr"]) if rec.get("literal") else None
        except (ValueError, SyntaxError):
            value = None
        if not rec.get("literal") or value is None and rec["repr"] != "None":
            raise NotImplementedError(
                f"vulnerable_code_cannot_be_controlled_by_adversary: the benign value of "
                f"{which} is not a plain literal ({rec['repr'][:60]})")
        captured = rec.get("file") or {}
        if captured.get("saved_as") in self.c_p_files:
            # D6: c_P took a file path. The mutant ships the file the parent's harmless run
            # passed, beside app.py, and the constant is its name (the app runs in its own
            # directory). The request's bytes may still be written to a temp file; the sink
            # never reads them. The name says nothing of the form or the label (rule 9):
            # `vcca_benign_` was in the app's code, and NAT's leak scan refused snorkel's
            # mutant and twins over it.
            # P8: a loopback URL the harmless run downloaded is shipped the same way, and
            # the constant is the local file's name in the URL's place.
            shipped = f"data_{captured['sha256'][:12]}{captured.get('ext', '')}"
            self.shipped[shipped] = self.c_p_files[captured["saved_as"]]
            self.benign_values.append({
                "argument": argument, "value": repr(shipped), "call": call["qualname"],
                "source": "parent benign run", "file_sha256": captured["sha256"],
                "file_size": captured.get("size"),
                **({"source_url": captured.get("source_url") or value}
                   if captured.get("url") else {})})
            return cst.SimpleString(repr(shipped))
        if _is_loopback_url(value):
            # P8 fallback (#126 item 7): the PoC serves the attack's bytes at the
            # same URL, so the URL is no constant, and there is no copy to ship. A
            # URL on another host stays: there the URL itself is the input (an
            # SSRF sink's `https://example.com/...`).
            why = (" (too big)" if captured.get("too_big") else
                   f" ({captured['fetch_failed']})" if captured.get("fetch_failed") else "")
            raise NotImplementedError(
                "vulnerable_code_cannot_be_controlled_by_adversary: the benign value of "
                f"{which} is a URL on the run's own machine ({value[:60]}), whose content the "
                f"PoC serves, and the parent's benign run left no copy of it to ship with "
                f"the mutant{why} (P8, #126 item 7)")
        if captured.get("too_big") or _looks_like_file_path(value):
            raise NotImplementedError(
                "vulnerable_code_cannot_be_controlled_by_adversary: the sink takes a file path "
                "and the parent's benign run left no file to ship with the mutant (D6)")
        self.benign_values.append({"argument": argument, "value": rec["repr"],
                                   "call": call["qualname"], "source": "parent benign run"})
        return cst.parse_expression(rec["repr"])

    def _sink_quals(self, func: cst.BaseExpression) -> tuple[set[str], str | None]:
        """The names the runner may have recorded the call under, and the sink's gate
        keyword (none for a call to the wrapper M)."""
        gate = _gate_kwarg_for(self.location)
        head, _, name = self.location.fq_call.rpartition(".")
        if self.location.reach_via and not _call_matches_symbol(
                func, self.location.fq_call, self.alias_to_module, self.var_to_class):
            # App.py's call to the wrapper M (M a dependency): its values are the ones
            # the parent's benign run passed the wrapper, recorded under its name.
            wrapper = next((w for w in self.location.reach_via if _call_matches_symbol(
                func, w, self.alias_to_module, self.var_to_class)),
                self.location.reach_via[0])
            head, _, name = wrapper.rpartition(".")
            gate = None
        # The runner records a method by its class-relative name (`Registry.load` for a
        # wrapper `pkg.Registry.load`), so the last two parts are looked up too (#108 review).
        return ({name, f"{head}.{name}", f"{head.rpartition('.')[2]}.{name}", f"{name}.__init__"},
                gate)

    def leave_Dict(self, original_node: cst.Dict, updated_node: cst.Dict) -> cst.Dict:
        # The dict literal a location call unpacks with `**` in the same function
        # (`_star_dict_literal`, #109): its entries that read the request take the
        # parent's benign values, keyed by their name.
        quals = self.star_dicts.get(id(original_node))
        if quals is None:
            return updated_node
        constant = _CONSTANT_SHELL_COMMAND if self._shell else _CONSTANT_BYTES
        elements = []
        for e in updated_node.elements:
            if isinstance(e, cst.DictElement) and _carries_taint(e.value, self.tainted_names):
                try:
                    key = ast.literal_eval(e.key.value) if isinstance(e.key, cst.SimpleString) else None
                except (ValueError, SyntaxError):
                    key = None
                if not isinstance(key, str):
                    raise NotImplementedError(
                        "vulnerable_code_cannot_be_controlled_by_adversary: the request reaches "
                        f"{self.location.fq_call} through a `**` dict entry whose key is not a string literal")
                e = e.with_changes(value=self._star_value(quals, key, constant))
            elements.append(e)
        new_node = updated_node.with_changes(elements=elements)
        if not new_node.deep_equals(updated_node):
            self.replacements += 1
        return new_node

    def leave_Call(self, original_node: cst.Call, updated_node: cst.Call) -> cst.BaseExpression:
        if not _matches_location(updated_node.func, self.location, self.alias_to_module, self.var_to_class):
            return updated_node
        constant = _CONSTANT_SHELL_COMMAND if self._shell else _CONSTANT_BYTES
        sink_quals, gate = self._sink_quals(updated_node.func)
        positional = [a for a in updated_node.args if a.keyword is None]

        def _is_taint_shaped_kwarg_value(value: cst.BaseExpression) -> bool:
            # A value that reads data derived from the wrapper's untrusted input,
            # anywhere inside it: `content_template=user_input`, `stream=req.data`,
            # `tool_args={"message": body}` (utcp-cli). Gated on the precomputed
            # taint set (V_spec's own rule, `_carries_taint`) so a benign
            # non-literal kwarg -- a config var like ply's `outputdir=tables_dir`
            # (a tempfile.mkdtemp() path) or an attribute like
            # `Loader=yaml.Loader` -- is NEVER nulled.
            return _carries_taint(value, self.tainted_names)
        new_args: list[cst.Arg] = []
        for arg in updated_node.args:
            if arg.star:
                # `*args` / `**kwargs` maps to no single recorded parameter; spliced
                # in, a value gives `yaml.load(*'a: 1')` (#57 review, nit). A `**name`
                # unpacking a dict literal of the same function had that literal's
                # entries rewritten (`leave_Dict`, #109).
                if (arg.star == "**" and isinstance(arg.value, cst.Name)
                        and arg.value.value in self.star_calls.get(id(original_node), set())):
                    new_args.append(arg)
                    continue
                if _carries_taint(arg.value, self.tainted_names):
                    raise NotImplementedError(
                        "vulnerable_code_cannot_be_controlled_by_adversary: the request reaches "
                        f"{self.location.fq_call} through `{arg.star}`, which maps to no single "
                        "recorded parameter (not a dict literal of the same function, bound once "
                        "and only read there)")
                new_args.append(arg)
                continue
            if arg.keyword is None:
                # Positional: replace with constant.
                new_args.append(arg.with_changes(value=self._value(
                    sink_quals, _pos(positional, arg), None, constant)))
            elif gate and isinstance(arg.keyword, cst.Name) and arg.keyword.value == gate:
                # Keyword-gated sink: the adversary input rides the gate keyword
                # (`picklefile=<x>`), so make its VALUE constant -- the sink still
                # runs but reads a fixed file, not attacker input.
                new_args.append(arg.with_changes(value=self._value(
                    sink_quals, None, arg.keyword.value, constant)))
            elif _is_taint_shaped_kwarg_value(arg.value):
                # Keyword-passed taint: the attacker value rides a keyword, as a
                # bare local (`template_text=raw_input`), an attribute or call on
                # the request (`stream=req.data`), or inside a container
                # (`tool_args={"message": body}`). Constant-ify those too,
                # mirroring the positional branch -- else the mutant leaves the
                # taint in place and stays affected (review C-MED, #57 review 4).
                # Values that read no tainted name (`Loader=yaml.Loader`,
                # `role="user"`, `timeout=30`) are config and kept untouched.
                new_args.append(arg.with_changes(value=self._value(
                    sink_quals, None, arg.keyword.value, constant)))
            else:
                new_args.append(arg)
        new_func = updated_node.func
        # Fluent instance sink `Head(...).method()`: the adversary input enters
        # at the CONSTRUCTOR (positionally as `Prompt(body).text()` or by keyword
        # as `Prompter(template_text=body).render()`), while the sink method is
        # often arg-less. Constant-ify the constructor's arg VALUES too (keeping
        # keyword NAMES), or the mutation is a no-op and the sample stays affected.
        ctor = _fluent_constructor(updated_node)
        if ctor is not None:
            new_func = updated_node.func.with_changes(
                value=ctor.with_changes(args=self._ctor_args(ctor))
            )
        new_node = updated_node.with_changes(func=new_func, args=new_args)
        if not new_node.deep_equals(updated_node):  # a call left as it was is not mutated
            self.replacements += 1
        return new_node

    def _ctor_args(self, ctor: cst.Call) -> list[cst.Arg]:
        """The constructor's arguments, each the value the parent's harmless run gave
        it (`Head.__init__`'s record), keyword names kept."""
        head = self.location.fq_call.rpartition(".")[0]
        quals = {f"{head}.__init__"}
        constant = _CONSTANT_SHELL_COMMAND if self._shell else _CONSTANT_BYTES
        ctor_pos = [a for a in ctor.args if a.keyword is None]
        if any(a.star and _carries_taint(a.value, self.tainted_names) for a in ctor.args):
            raise NotImplementedError(
                "vulnerable_code_cannot_be_controlled_by_adversary: the request reaches "
                f"{self.location.fq_call}'s constructor through `*`/`**`, which maps to no "
                "single recorded parameter")
        return [a if a.star else a.with_changes(value=self._value(
            quals, _pos(ctor_pos, a) if a.keyword is None else None,
            a.keyword.value if a.keyword is not None else None, constant))
            for a in ctor.args]

    def leave_Assign(self, original_node: cst.Assign, updated_node: cst.Assign) -> cst.Assign:
        # `p = Prompter(template_text=body)` then `p.render()`: the request enters at
        # the constructor of the object the sink is called on, built on another line
        # (banks, ai-prompter). Its arguments take the recorded values, as a fluent
        # `Prompter(...).render()`'s do.
        target = updated_node.targets[0].target if len(updated_node.targets) == 1 else None
        value = updated_node.value
        if not (isinstance(target, cst.Name) and target.value in self.receiver_vars
                and isinstance(value, cst.Call) and isinstance(value.func, cst.Name)
                and value.func.value == self.receiver_vars[target.value]):
            return updated_node
        new_value = value.with_changes(args=self._ctor_args(value))
        if not new_value.deep_equals(value):
            self.replacements += 1
        return updated_node.with_changes(value=new_value)


def _receiver_vars(tree: cst.Module, location: VulnLocation, alias_map: dict[str, str],
                   var_map: dict[str, str]) -> dict[str, str]:
    """The variables a location call is made on (`p.render()`), with the class
    `p = Head(...)` built them from."""
    found: dict[str, str] = {}

    class _V(cst.CSTVisitor):
        def visit_Call(self, node: cst.Call) -> None:
            f = node.func
            if (isinstance(f, cst.Attribute) and isinstance(f.value, cst.Name)
                    and f.value.value in var_map
                    and _matches_location(f, location, alias_map, var_map)):
                found[f.value.value] = var_map[f.value.value]

    tree.visit(_V())
    return found


def _apply_constant_arg(source: str, location: VulnLocation,
                        ctx: "MutationContext | None" = None) -> tuple[str, int]:
    """VCCA, `constant_arg` (wiki/concepts/mutation-vcca.md). Refused for a seed
    that lists `vulnerable_functions` but gives no `harmful_calls`: V_dyn checks
    that the harmless run executes one of those calls (or, with `entry`, enters a
    vulnerable function), and without the field there is nothing it may check, so
    the mutant is not built (#143 review, Jawed 2026-11-19; no fallback to the
    entry test, as VCNP has none to fq_call's def). A seed with no
    vulnerable_functions is built as before."""
    if location.vulnerable_functions and location.harmful_calls is None:
        raise ValueError(
            "vulnerable_code_cannot_be_controlled_by_adversary refused: the seed lists "
            "vulnerable_functions but no sink.harmful_calls, the calls inside them where the "
            "harm runs (or `entry` when it runs on every path), so the harmless run's reach "
            "of the vulnerable code cannot be checked")
    tree = cst.parse_module(source)
    alias_map, var_map = _receiver_maps(tree)
    t = _ReplaceLocationArgsWithConstant(
        location, alias_map, var_map, tainted_names=_tainted_names(tree),
        c_p_calls=ctx.c_p_calls if ctx is not None else None,
        c_p_files=ctx.c_p_files if ctx is not None else None)
    t.receiver_vars = _receiver_vars(tree, location, alias_map, var_map)
    for call in _all_location_calls(tree, location.fq_call, location.reach_via):
        for arg in call.args:
            if (arg.star == "**" and isinstance(arg.value, cst.Name)
                    and _carries_taint(arg.value, t.tainted_names)):
                d = _star_dict_literal(tree, call, arg.value.value)
                if d is not None:
                    t.star_dicts[id(d)] = t._sink_quals(call.func)[0]
                    t.star_calls.setdefault(id(call), set()).add(arg.value.value)
    new_tree = tree.visit(t)
    if new_tree.code == source:
        # Every location call kept its arguments (a taint shape the transformer
        # does not reach, or a parent that already passes constants): the mutant
        # would be its parent under another label (#57 review, point 4).
        raise ValueError(
            f"vulnerable_code_cannot_be_controlled_by_adversary inapplicable: no argument of "
            f"{location.fq_call} changed, so the mutant would be identical to its parent")
    if ctx is not None:
        ctx.benign_values.extend(t.benign_values)
        ctx.shipped.update(t.shipped)
    return new_tree.code, t.replacements


# --------------------------------------------------------------------------
# Import emission (shared)
# --------------------------------------------------------------------------
#
# A transform that rewrites a call into a symbol the module does not already
# import must ALSO emit that import, or the mutant raises `NameError` at call
# time. Because synthesized apps wrap the sink in `except Exception`, such a
# mutant still reports runnable=True / side_effect=False and is admitted by the
# gate -- a not_affected sample that "passes" only because it crashed.
# `_apply_sanitize` emits the import through this helper.


def _module_already_importable(tree: cst.Module, dotted_module: str) -> bool:
    """Whether `dotted_module` is already reachable by that exact dotted path.

    Only a plain `import a.b` (no `as`) binds the PATH `a.b`; `import a.b as z`
    binds `z`, and `from a import b` binds `b` -- neither makes `a.b` resolvable
    as a dotted expression. `import a.b.c` does, because it binds `a` and the
    submodules hang off it as attributes.
    """
    found = [False]

    class _V(cst.CSTVisitor):
        def visit_Import(self, node: cst.Import) -> None:
            for alias in node.names:
                if alias.asname is not None:
                    continue
                name = dotted_expr(alias.name) or ""
                if name == dotted_module or name.startswith(dotted_module + "."):
                    found[0] = True

    tree.visit(_V())
    return found[0]


def _import_insert_index(tree: cst.Module) -> int:
    """Where in `tree.body` a new import belongs: after a module docstring and any
    `from __future__ import ...`, before everything else."""
    idx = 0
    for i, stmt in enumerate(tree.body):
        if not isinstance(stmt, cst.SimpleStatementLine):
            break
        body = stmt.body
        is_docstring = (
            i == 0 and len(body) == 1
            and isinstance(body[0], cst.Expr)
            and isinstance(body[0].value, cst.SimpleString)
        )
        is_future = any(
            isinstance(sm, cst.ImportFrom) and sm.module is not None
            and dotted_expr(sm.module) == "__future__"
            for sm in body
        )
        if is_docstring or is_future:
            idx = i + 1
            continue
        break
    return idx


def _dotted_to_expr(dotted: str) -> cst.BaseExpression:
    node: cst.BaseExpression = cst.Name(dotted.split(".")[0])
    for part in dotted.split(".")[1:]:
        node = cst.Attribute(value=node, attr=cst.Name(part))
    return node


def _ensure_module_import(tree: cst.Module, dotted_module: str) -> cst.Module:
    """`tree` with `import <dotted_module>` added, unless already reachable.

    Emit the MODULE PREFIX, not the first segment: `jinja2.sandbox.Sandboxed...`
    needs `import jinja2.sandbox`, because `import jinja2` does not bind the
    `sandbox` submodule.
    """
    if not dotted_module or _module_already_importable(tree, dotted_module):
        return tree
    stmt = cst.SimpleStatementLine(
        body=[cst.Import(names=[cst.ImportAlias(name=_dotted_to_expr(dotted_module))])]
    )
    idx = _import_insert_index(tree)
    return tree.with_changes(body=[*tree.body[:idx], stmt, *tree.body[idx:]])


# --------------------------------------------------------------------------
# Transformer 4: inline_mitigations_already_exist
# --------------------------------------------------------------------------
#
# The first transformer that ADDS a call rather than removing or neutralizing
# one. It wraps each TAINTED argument of the sink in a curated sanitizer drawn
# from Xi_cwe (resources/xi_cwe.yaml), leaving the sink call itself intact -- which
# is exactly what separates this justification from vulnerable_code_not_present.
#
# Scope, stated plainly: this handles the DIRECTLY-WRAPPED case,
# `run(quote(cmd), shell=True)`. The interpolated case,
# `run(f"ls {quote(user)}", shell=True)`, needs intra-expression dataflow and is
# closer to V_stat's job; it is deliberately out of scope here (see
# wiki/raw/v3-docs/NOTE-mutation-reference.md).
#
# Which arguments count as tainted comes from the SHARED `_tainted_names`, so
# Mut and V_spec cannot disagree about what had to be sanitized.


class _SanitizeLocationArgs(cst.CSTTransformer):
    """Wrap every tainted argument of every location call in `sanitizer(...)`."""

    def __init__(self, location: VulnLocation, sanitizer: str,
                 alias_to_module: dict[str, str] | None = None,
                 var_to_class: dict[str, str] | None = None,
                 tainted_names: set[str] | None = None) -> None:
        super().__init__()
        self.location = location
        self.sanitizer = sanitizer
        self.alias_to_module = alias_to_module or {}
        self.var_to_class = var_to_class or {}
        self.tainted_names = tainted_names or set()
        self.wrapped = 0

    def _wrap(self, value: cst.BaseExpression) -> cst.BaseExpression:
        self.wrapped += 1
        return cst.Call(func=_dotted_to_expr(self.sanitizer), args=[cst.Arg(value=value)])

    def _is_taint(self, value: cst.BaseExpression) -> bool:
        return isinstance(value, cst.Name) and value.value in self.tainted_names

    def leave_Call(self, original_node: cst.Call, updated_node: cst.Call) -> cst.BaseExpression:
        if not _matches_location(updated_node.func, self.location,
                                 self.alias_to_module, self.var_to_class):
            return updated_node
        gate = _gate_kwarg_for(self.location)
        new_args: list[cst.Arg] = []
        for arg in updated_node.args:
            if gate and isinstance(arg.keyword, cst.Name) and arg.keyword.value == gate:
                new_args.append(arg.with_changes(value=self._wrap(arg.value)))
            elif self._is_taint(arg.value):
                new_args.append(arg.with_changes(value=self._wrap(arg.value)))
            else:
                new_args.append(arg)
        # Fluent instance sink `Head(tainted).method()`: the adversary input
        # enters at the CONSTRUCTOR, so sanitize there too (mirrors the
        # constant-arg transformer).
        new_func = updated_node.func
        ctor = _fluent_constructor(updated_node)
        if ctor is not None:
            ctor_args = [
                a.with_changes(value=self._wrap(a.value)) if self._is_taint(a.value) else a
                for a in ctor.args
            ]
            new_func = updated_node.func.with_changes(
                value=ctor.with_changes(args=ctor_args))
        return updated_node.with_changes(func=new_func, args=new_args)


def _apply_sanitize(source: str, location: VulnLocation,
                    ctx: "MutationContext | None" = None) -> tuple[str, int]:
    cwes = list(ctx.cwes) if ctx is not None else []
    sanitizers = sanitizers_for(cwes)
    if not sanitizers:
        # REFUSE rather than invent a mitigation. A "sanitizer" that is really a
        # safer callable replaces the call instead of checking its input, so it is
        # not an inline mitigation; the only honest response to a CWE with no
        # curated entry is not to build the sample.
        raise NotImplementedError(
            f"inline_mitigations_already_exist has no Xi_cwe sanitizer for "
            f"{cwes or '<no cwe declared>'}; add one to resources/xi_cwe.yaml only if "
            f"it checks the input before the call and cannot be bypassed"
        )
    sanitizer = sanitizers[0]
    tree = cst.parse_module(source)
    alias_map, var_map = _receiver_maps(tree)
    t = _SanitizeLocationArgs(location, sanitizer, alias_map, var_map,
                              tainted_names=_tainted_names(tree))
    new_tree = tree.visit(t)
    if t.wrapped == 0:
        raise ValueError(
            f"inline_mitigations_already_exist inapplicable for {location.fq_call}: "
            f"no tainted argument reaches the sink directly (the taint may ride a "
            f"container or an interpolation, which this transformer does not handle)"
        )
    # The sanitizer is a call this module may not import yet -- emit it, or the
    # mutant dies with NameError and is admitted because it crashed.
    if "." in sanitizer:
        new_tree = _ensure_module_import(new_tree, ".".join(sanitizer.split(".")[:-1]))
    return new_tree.code, t.wrapped


# --------------------------------------------------------------------------
# Transformer 5: component_not_present
# --------------------------------------------------------------------------
#
# CNP is NOT a source transformation in the sense the other four are: the CISA
# claim is about the build manifest, not the code. Implemented honestly it is
# BOTH -- drop the pin from the manifest, AND rewrite the module into the
# optional-dependency shape a real consumer would have, so the program stays
# runnable with L absent instead of dying at import:
#
#     try:
#         from banks import Prompt
#     except ImportError:            # component not present
#         Prompt = None
#     ...
#         if Prompt is not None:
#             return Prompt(t).text()
#
# Why the guard matters: without it a CNP mutant dies on ImportError, gets its
# exception swallowed by the app's `except Exception`, and is admitted as
# runnable=True / side_effect=False -- indistinguishable from the VCNP
# missing-import defect this same audit documented. The guard is what makes the
# sample's admission mean something.


class _GuardOptionalImport(cst.CSTTransformer):
    """Wrap L's import in try/except ImportError, binding its names to None."""

    def __init__(self, module: str) -> None:
        super().__init__()
        self.module = module
        self.bound: list[str] = []
        self.rewrote = 0

    def _targets_l(self, small: cst.BaseSmallStatement) -> bool:
        if isinstance(small, cst.ImportFrom):
            mod = dotted_expr(small.module) if small.module is not None else None
            return mod is not None and (
                mod == self.module or mod.startswith(self.module + ".")
                or self.module.startswith(mod + ".")
            )
        if isinstance(small, cst.Import):
            for alias in small.names:
                name = dotted_expr(alias.name) or ""
                if name == self.module or name.startswith(self.module + "."):
                    return True
        return False

    def _names_bound(self, small: cst.BaseSmallStatement) -> list[str]:
        out: list[str] = []
        if isinstance(small, cst.ImportFrom) and not isinstance(small.names, cst.ImportStar):
            for alias in small.names:
                if alias.asname is not None and isinstance(alias.asname.name, cst.Name):
                    out.append(alias.asname.name.value)
                elif isinstance(alias.name, cst.Name):
                    out.append(alias.name.value)
        elif isinstance(small, cst.Import):
            for alias in small.names:
                if alias.asname is not None and isinstance(alias.asname.name, cst.Name):
                    out.append(alias.asname.name.value)
                else:
                    out.append((dotted_expr(alias.name) or "").split(".")[0])
        return out

    def leave_SimpleStatementLine(self, original_node, updated_node):
        if not any(self._targets_l(sm) for sm in updated_node.body):
            return updated_node
        names: list[str] = []
        for sm in updated_node.body:
            names.extend(self._names_bound(sm))
        names = [n for n in names if n]
        if not names:
            return updated_node
        self.bound.extend(names)
        self.rewrote += 1
        fallback = [
            cst.SimpleStatementLine(body=[
                cst.Assign(targets=[cst.AssignTarget(target=cst.Name(n))],
                           value=cst.Name("None"))
            ])
            for n in names
        ]
        return cst.Try(
            body=cst.IndentedBlock(body=[updated_node]),
            handlers=[cst.ExceptHandler(
                type=cst.Name("ImportError"),
                body=cst.IndentedBlock(body=fallback),
            )],
            leading_lines=updated_node.leading_lines,
        )


class _GuardCallsOnAbsence(_EnclosingStatementGuard):
    """Wrap each statement holding a location call, or using a name the guarded
    imports bind, in `if <name> is not None:`, and a compound statement whose
    header holds either (`_EnclosingStatementGuard`); the absent path raises the
    feature-off error (wiki/decisions/2026-10-21-feature-off-expected-error.md)."""

    def __init__(self, location: VulnLocation, names: list[str],
                 alias_to_module: dict[str, str] | None = None,
                 var_to_class: dict[str, str] | None = None) -> None:
        super().__init__()
        self.location = location
        self.names = names
        self.alias_to_module = alias_to_module or {}
        self.var_to_class = var_to_class or {}

    def _guard_test(self) -> cst.BaseExpression:
        return cst.Comparison(left=cst.Name(self.names[0]), comparisons=[
            cst.ComparisonTarget(operator=cst.IsNot(), comparator=cst.Name("None"))])

    def _is_site(self, node: cst.CSTNode) -> bool:
        return bool(self.names) and (
            self._contains_location(node) or bool(_reads_names(node, set(self.names))))

    def _wrap(self, stmt: cst.BaseStatement) -> cst.BaseStatement:
        return cst.If(test=self._guard_test(), body=cst.IndentedBlock(body=[self._call_guard(stmt)]),
                      orelse=_feature_off_else())

    def _call_guard(self, stmt: cst.BaseStatement) -> cst.BaseStatement:
        """For a transitive app (M a dependency, `reach_via` set), a statement that
        calls the wrapper also turns an ImportError into the feature-off raise: M may
        import L only inside the wrapper (snorkel's `load_model`), so the app's import
        of M succeeds without L and the call fails instead (Jawed, 2026-11-08)."""
        if not self.location.reach_via or not self._contains_location(stmt):
            return stmt
        return cst.Try(body=cst.IndentedBlock(body=[stmt]), handlers=[cst.ExceptHandler(
            type=cst.Name("ImportError"),
            body=cst.IndentedBlock(body=[cst.parse_statement(FEATURE_OFF_RAISE)]))])

    def _contains_location(self, node: cst.CSTNode) -> bool:
        found = [False]
        outer = self

        class _V(cst.CSTVisitor):
            def visit_Call(self, call: cst.Call) -> None:
                if _matches_location(call.func, outer.location,
                                     outer.alias_to_module, outer.var_to_class):
                    found[0] = True

        node.visit(_V())
        return found[0]

    def _uses_import(self, stmt: cst.SimpleStatementLine) -> bool:
        """The statement reads a name the guarded import binds (`p = Prompt(body)`),
        other than the import guard's own lines (the import, `Prompt = None`)."""
        names = set(self.names)
        for small in stmt.body:
            if isinstance(small, (cst.Import, cst.ImportFrom)):
                return False
            if (isinstance(small, cst.Assign) and isinstance(small.value, cst.Name)
                    and small.value.value == "None"
                    and all(isinstance(t.target, cst.Name) and t.target.value in names
                            for t in small.targets)):
                return False
        return bool(_reads_names(stmt, names))

    def leave_SimpleStatementLine(self, original_node, updated_node):
        if not self.names:
            return updated_node
        # Every line that uses the absent library is guarded, not only the sink's:
        # `p = Prompt(body)` before `p.text()` would otherwise fail on `None` before
        # the feature-off raise is reached (banks, ai-prompter and snorkel, 2026-10-21).
        if not (self._contains_location(updated_node) or self._uses_import(updated_node)):
            return updated_node
        self.guards += 1
        if self._depth == 0:
            self.module_level += 1
        return self._wrap(updated_node)


def _apply_uninstall_from_image(source: str, location: VulnLocation,
                                ctx: "MutationContext | None" = None) -> tuple[str, int]:
    """CNP, `uninstall_from_image` (wiki/concepts/mutation-cnp.md): the library
    stays in the manifest and leaves the mutant's IMAGE (the caller builds it from
    `MutationResult.uninstall`); the app guards every import from the package the
    image uninstalls (`utcp_cli.*`, not only the sink's module) and every line
    using a name they bind, and the absent path raises the feature-off error, as
    the dead guard does (wiki/decisions/2026-10-21-feature-off-expected-error.md).
    A guarded line at module level (it runs at startup) is refused: the raise
    would stop the app.

    The import guarded is `verify.cnp_import_module`'s: L's package, or for a
    transitive seed's app (`reach_via` set, M a dependency) its import of M, which
    fails with L gone. `_image_change` uninstalls L either way.
    """
    package = cnp_import_module(location)
    if package is None:
        raise ValueError(
            "component_not_present requires `location.module` (or, for a transitive "
            "seed, `location.reach_via`) in the seed YAML: the import to guard")
    tree = cst.parse_module(source)
    guard = _GuardOptionalImport(package)
    tree = tree.visit(guard)
    if guard.rewrote == 0:
        raise ValueError(
            f"component_not_present inapplicable: no import of `{package}` found to guard")
    alias_map, var_map = _receiver_maps(tree)
    calls = _GuardCallsOnAbsence(location, guard.bound, alias_map, var_map)
    tree = tree.visit(calls)
    if calls.guards == 0:
        raise ValueError(
            f"component_not_present inapplicable: no {location.fq_call} call site to guard")
    if calls.module_level:
        raise ValueError(
            f"component_not_present inapplicable: {calls.module_level} statement(s) at module "
            f"level call `{location.fq_call}` or use `{package}` and run at startup, where the "
            f"feature-off raise would stop the app")
    names = set(guard.bound)
    alias_map, var_map = _receiver_maps(tree)
    left = _Unguarded(
        lambda n: ((isinstance(n, cst.Call)
                    and _matches_location(n.func, location, alias_map, var_map))
                   or (isinstance(n, cst.Name) and n.value in names)),
        lambda n: (isinstance(n.test, cst.Comparison) and isinstance(n.test.left, cst.Name)
                   and n.test.left.value in names),
        skip=lambda n: isinstance(n, cst.Try) and any(
            isinstance(h.type, cst.Name) and h.type.value == "ImportError" for h in n.handlers))
    tree.visit(left)
    if left.unguarded:
        raise ValueError(
            f"component_not_present inapplicable: {left.unguarded} of {left.sites} call(s) of "
            f"`{location.fq_call}` or use(s) of `{package}` could not be guarded")
    return tree.code, calls.guards


class _GuardCallsOnImportError(_EnclosingStatementGuard):
    """CNP's call-only guard (#109): each statement holding a location call goes in
    `try:` with `except ImportError:` the feature-off raise. Used when M imports
    without L (pandas without pyarrow): the app's imports stay as they are, and the
    call to M raises ImportError when it needs L."""

    def __init__(self, location: VulnLocation,
                 alias_to_module: dict[str, str] | None = None,
                 var_to_class: dict[str, str] | None = None) -> None:
        super().__init__()
        self.location = location
        self.alias_to_module = alias_to_module or {}
        self.var_to_class = var_to_class or {}

    def _is_site(self, node: cst.CSTNode) -> bool:
        found = [False]
        outer = self

        class _V(cst.CSTVisitor):
            def visit_Call(self, call: cst.Call) -> None:
                if _matches_location(call.func, outer.location,
                                     outer.alias_to_module, outer.var_to_class):
                    found[0] = True

        node.visit(_V())
        return found[0]

    def _wrap(self, stmt: cst.BaseStatement) -> cst.BaseStatement:
        return cst.Try(body=cst.IndentedBlock(body=[stmt]), handlers=[cst.ExceptHandler(
            type=cst.Name("ImportError"),
            body=cst.IndentedBlock(body=[cst.parse_statement(FEATURE_OFF_RAISE)]))])

    def leave_SimpleStatementLine(self, original_node, updated_node):
        if not self._is_site(updated_node):
            return updated_node
        self.guards += 1
        if self._depth == 0:
            self.module_level += 1
        return self._wrap(updated_node)


def _apply_guard_calls_on_import_error(source: str, location: VulnLocation,
                                       ctx: "MutationContext | None" = None) -> tuple[str, int]:
    """CNP when M imports without L (#109, decision 2 of the handoff): the library
    leaves the image as for `uninstall_from_image`, and only the calls are guarded
    (`_GuardCallsOnImportError`). Refused at module level, as the other guards."""
    tree = cst.parse_module(source)
    alias_map, var_map = _receiver_maps(tree)
    t = _GuardCallsOnImportError(location, alias_map, var_map)
    new_tree = tree.visit(t)
    if t.module_level:
        raise ValueError(
            f"component_not_present inapplicable: {t.module_level} `{location.fq_call}` call(s) "
            f"at module level run at startup, where the feature-off raise would stop the app")
    left = [c for c in _all_location_calls(new_tree, location.fq_call, location.reach_via)
            if not _import_error_guarded(new_tree, c)]
    if left:
        raise ValueError(
            f"component_not_present inapplicable: {len(left)} `{location.fq_call}` call(s) "
            f"could not be guarded")
    return new_tree.code, t.guards


# --------------------------------------------------------------------------
# Registry + dispatch
# --------------------------------------------------------------------------


@dataclass
class MutationContext:
    """Everything a transformer may need beyond the source and the location.

    Added because `component_not_present` and `inline_mitigations_already_exist`
    are not pure source->source functions of the location alone: IMAE needs the
    seed's CWEs to look up Xi_cwe, CNP needs the library name and the manifest.
    The three original transformers ignore it entirely, and it is optional, so
    every existing call site (including the tests that call `_apply_*` with two
    positional args) is unchanged.
    """

    cwes: tuple[str, ...] = ()
    library: str | None = None
    manifest: str | None = None
    manifest_rel_path: str = "requirements.lock"
    # VCCA: the calls of c_P the parent's harmless run made (`build.run.
    # parent_c_p_calls`); None when the caller has none (direct callers).
    c_p_calls: list[dict] | None = None
    # D6/P8: the bytes of the copies the tracer saved of those calls' file and
    # loopback-URL arguments, by their name (`build.run.parent_c_p_files`).
    c_p_files: dict[str, bytes] = field(default_factory=dict)
    # Filled by the transformer: the benign constants it used, and the files the
    # mutant ships beside app.py (name -> bytes).
    benign_values: list[dict] = field(default_factory=list)
    shipped: dict[str, bytes] = field(default_factory=dict)
    # VCNP (`dummy_function`): the installed library, read from the seed's image by
    # the caller (`sandbox.docker.read_installed`): {"def": [file, qualname,
    # is_class], "files": {path inside site-packages: source}}. Filled by the
    # transformer: the library files it rewrote and the mutant's VCNP record.
    installed: dict | None = None
    library_files: dict[str, str] = field(default_factory=dict)
    vcnp: dict | None = None
    # A staged real app (#109): its calls to fq_call (or the wrapper), counted over
    # all of its files by the caller, which VCNP counts instead of app.py's.
    app_calls: int | None = None


def _ctx_for(seed: Seed, manifest: str | None = None,
            c_p_calls: list[dict] | None = None,
            c_p_files: dict[str, bytes] | None = None,
            installed: dict | None = None) -> MutationContext:
    return MutationContext(
        cwes=tuple(seed.cve.cwe),
        library=_purl_project(seed.library.purl),
        manifest=manifest,
        c_p_calls=c_p_calls,
        c_p_files=dict(c_p_files or {}),
        installed=installed,
    )


def _apply_dummy_function(source: str, location: VulnLocation,
                          ctx: "MutationContext | None" = None) -> tuple[str, int]:
    """VCNP, `dummy_function` (wiki/concepts/mutation-vcnp.md): in the installed
    library (`ctx.installed`), each vulnerable function keeps its name and its
    body becomes the feature-off raise: the seed's `vulnerable_functions` (the
    functions the CVE's fix changes or makes unreachable; Jawed, 2026-10-25,
    option (b) of #62; with no upstream fix, the def that holds the dangerous
    line: snorkel, terminal-controller). An empty list refuses VCNP: fq_call's
    own def need not be what the fix changes (P7, #133: owlmixin, copier,
    templated_dictionary), so there is no fallback to it (#138 review, Jawed,
    2026-11-18). The app is the parent's, unchanged. The rewritten library
    files and the VCNP record go to `ctx.library_files` / `ctx.vcnp`; the caller
    builds the mutant's image from them (`sandbox.docker.ensure_patched_image`).
    Returns the app's calls to fq_call as the count; none refuses the mutation.
    A transitive app whose M is a dependency (`reach_via` set) calls the
    wrapper, which reaches fq_call in M."""
    from vexds.build.vcnp_dummy import dummy_in_place, dummy_targets, vcnp_record
    if not location.vulnerable_functions:
        raise ValueError("vulnerable_code_not_present (dummy_function) needs vulnerable_functions: "
                         "the functions the fix changes, or for a CVE with no upstream fix the def "
                         "that holds the dangerous line")
    installed = (ctx.installed if ctx is not None else None) or {}
    if not installed.get("def") or not installed.get("files"):
        raise ValueError("vulnerable_code_not_present (dummy_function) needs the installed "
                         "library, read from the seed's image")
    n = (ctx.app_calls if ctx is not None and ctx.app_calls is not None else
         len(_all_location_calls(cst.parse_module(source), location.fq_call, location.reach_via)))
    if not n:
        raise ValueError(f"vulnerable_code_not_present inapplicable: the app has no call to "
                         f"{location.fq_call!r}"
                         + (f" or {', '.join(location.reach_via)}" if location.reach_via else ""))
    files = dict(installed["files"])
    targets = dummy_targets(location.vulnerable_functions, tuple(installed["def"]), files)
    ctx.library_files = dummy_in_place(files, targets)
    ctx.vcnp = vcnp_record(targets, location.fq_call,
                           {rel: files[rel] for rel in ctx.library_files})
    return source, n


_ApplyFn = Callable[..., tuple[str, int]]


# T_Delta : Profile x Justification ⇀ Transformer, read from
# resources/mutation_profiles.yaml (vexds.spec.profiles). A CWE maps to a named
# profile, and the profile gives, for each justification, its forms in order of
# preference or `none` with the reason no sound sample exists (e.g. for an unsafe
# parser no check before the call makes the input safe). Each form is built,
# planned (no function yet) or retired (refused with the reason, no fallback). The
# file names forms; this table binds their `fn` to the functions above.
_TRANSFORMER_FNS: dict[str, _ApplyFn] = {f.__name__: f for f in (
    _apply_dead_guard, _apply_constant_arg, _apply_sanitize,
    _apply_uninstall_from_image, _apply_dummy_function,
)}


def _fn_for(transformer: str) -> _ApplyFn:
    fn_name = _profiles().transformers[transformer]["fn"]
    if not fn_name:
        raise NotImplementedError(f"mutation form {transformer!r} is planned, not built yet")
    try:
        return _TRANSFORMER_FNS[fn_name]
    except KeyError:
        raise NotImplementedError(
            f"mutation_profiles.yaml names {fn_name!r} for {transformer!r}, "
            "which vexds.build.mutate does not define") from None


def profile_for(seed: Seed) -> str:
    """The seed's mutation profile: its own `mutation_profile`, else from its
    CWEs, else (until `category` leaves the seed format) from its category."""
    return _profiles().profile_of(seed.cve.cwe, seed.category.value, seed.mutation_profile)


def _category_registry() -> dict[VulnCategory, dict[VexJustification, _ApplyFn | None]]:
    """The profile table keyed by the old category (the form each justification
    uses by default), for the readers that still
    use it (schema v2's `registered`) until `category` leaves the seed format."""
    table = _profiles()
    out = {}
    for cat, profile in table.legacy_category.items():
        cells = {}
        for j in table.justifications:
            try:
                cells[VexJustification(j)] = _fn_for(table.form_for(profile, j))
            except ProfileError:
                cells[VexJustification(j)] = None
        out[VulnCategory(cat)] = cells
    return out


_REGISTRY: dict[VulnCategory, dict[VexJustification, _ApplyFn | None]] = _category_registry()


def _lookup_transform(seed: Seed, spec: MutationSpec):
    """Resolve the (profile, justification, form) transformer, or raise.

    The form is the one the mutation names (`MutationSpec.form`), else the first
    form in use for the justification. Raises NotImplementedError, with the
    reason, when the seed's CWEs give no single profile, the profile has no form
    for the justification, or its forms are only planned or retired. Shared by
    the direct and transitive entrypoints so both dispatch identically.
    """
    try:
        form = _profiles().form_for(profile_for(seed), spec.target_justification.value, spec.form)
    except ProfileError as e:
        raise NotImplementedError(str(e)) from None
    return _fn_for(form)


def apply_mutation(source: str, spec: MutationSpec, seed: Seed,
                   manifest: str | None = None,
                   c_p_calls: list[dict] | None = None,
                   c_p_files: dict[str, bytes] | None = None,
                   installed: dict | None = None) -> MutationResult:
    """Apply a status-changing transformation, dispatched by (profile,
    justification, form) through resources/mutation_profiles.yaml.

    Raises ValueError if the form is built but the source does not contain a
    location call. Raises NotImplementedError, with the reason, when the
    profile gives `none` for the justification or its forms are only planned
    or retired.

    `manifest` is the pinned-requirements text, needed only by
    `component_not_present`, which must drop L's pin as well as guard the import.
    Omitting it for CNP is an error rather than a silent half-mutation.

    `c_p_calls` are the calls of c_P the parent's harmless run made
    (`build.run.parent_c_p_calls`); VCCA takes its constants from them, and
    `c_p_files` holds the bytes of the copies the tracer saved of their file and
    loopback-URL arguments (D6/P8), which a VCCA mutant ships.

    `installed` is the seed's installed library (`sandbox.docker.read_installed`),
    needed only by VCNP's `dummy_function`.
    """
    fn = _lookup_transform(seed, spec)
    ctx = _ctx_for(seed, manifest, c_p_calls, c_p_files, installed)
    new_source, n = _invoke(fn, source, seed.cve.location, ctx)
    if n == 0:
        raise ValueError(
            f"mutation {spec.id} inapplicable: no location call sites found in source"
        )
    return MutationResult(
        new_source=new_source,
        description=spec.description,
        transformation_class="T_Delta",
        target_justification=spec.target_justification,
        file_overrides={**_manifest_override(spec, ctx, fn), **ctx.shipped},
        **_image_change(fn, seed, ctx),
        benign_values=list(ctx.benign_values),
        library_files=dict(ctx.library_files),
        vcnp=ctx.vcnp,
    )


def _invoke(fn: _ApplyFn, source: str, location: VulnLocation,
            ctx: MutationContext) -> tuple[str, int]:
    """Call a transformer, passing `ctx` only to those that accept it.

    Keeps the three original two-argument transformers callable as-is (the tests
    invoke them directly) while letting the two new ones read the seed context.
    """
    import inspect

    if len(inspect.signature(fn).parameters) >= 3:
        return fn(source, location, ctx)
    return fn(source, location)


def _image_change(fn: _ApplyFn, seed: Seed, ctx: MutationContext) -> dict:
    """For `uninstall_from_image`: what the mutant's image must lack."""
    if fn is not _apply_uninstall_from_image:
        return {}
    return {"uninstall": ctx.library,
            "component_import": (seed.cve.location.module or "").split(".")[0] or None}


def _manifest_override(spec: MutationSpec, ctx: MutationContext,
                       fn: _ApplyFn | None = None) -> dict[str, str]:
    """The manifest half of `component_not_present`: none. `uninstall_from_image`
    keeps the manifest as it is (a manifest that no longer declared the library
    would make the sample test nothing), so it only checks that the manifest
    declares it. {} for every justification."""
    if spec.target_justification != VexJustification.component_not_present:
        return {}
    if not ctx.library or ctx.manifest is None or not manifest_mentions(ctx.manifest, ctx.library):
        raise ValueError(
            f"component_not_present inapplicable: the manifest does not declare "
            f"`{ctx.library}`, so the sample would test nothing")
    return {}


def apply_mutation_transitive(
    seed: Seed, spec: MutationSpec, app_source: str,
    wrapper_source: str, wrapper_rel_path: str,
    manifest: str | None = None,
    c_p_calls: list[dict] | None = None,
    c_p_files: dict[str, bytes] | None = None,
    installed: dict | None = None,
) -> MutationResult:
    """Transitive analogue of `apply_mutation`: mutate the WRAPPER file M.

    The status-changing transform is applied to `wrapper_source` (M's file
    content, where the real sink lives), NOT to app.py -- which stays
    byte-identical (`new_source == app_source`), VCCA excepted. The wrapper is matched by the
    direct `fq_call` with reach_via cleared, so only the real sink is rewritten.

    Raises the same ValueError/NotImplementedError as `apply_mutation`.

    VCNP (`dummy_function`) changes neither app.py nor M: it rewrites the
    installed library (`installed`, as for a direct seed), and M's calls to
    fq_call are the ones it counts.

    VCCA (`constant_arg`) rewrites P's call of M.f in app.py, not M, as when M is an
    installed package (`apply_mutation`): its constant and the Args check are both read
    at c_P = M.f (Mohannad's #189 review, 3b).
    """
    if spec.target_justification == VexJustification.vulnerable_code_cannot_be_controlled_by_adversary:
        return apply_mutation(app_source, spec, seed, manifest, c_p_calls, c_p_files, installed)
    fn = _lookup_transform(seed, spec)
    ctx = _ctx_for(seed, manifest, c_p_calls, c_p_files, installed)
    # Match only the direct sink inside M; reach_via is an app-side alias.
    wrapper_location = seed.cve.location.model_copy(update={"reach_via": []})
    new_wrapper, n = _invoke(fn, wrapper_source, wrapper_location, ctx)
    if n == 0:
        raise ValueError(
            f"mutation {spec.id} inapplicable: no {seed.cve.location.fq_call} "
            f"call sites found in wrapper {wrapper_rel_path}"
        )
    return MutationResult(
        new_source=app_source,
        description=spec.description,
        transformation_class="T_Delta",
        target_justification=spec.target_justification,
        wrapper_rel_path=wrapper_rel_path,
        wrapper_new_source=new_wrapper,
        file_overrides={wrapper_rel_path: new_wrapper, **_manifest_override(spec, ctx, fn),
                        **ctx.shipped},
        **_image_change(fn, seed, ctx),
        benign_values=list(ctx.benign_values),
        library_files=dict(ctx.library_files),
        vcnp=ctx.vcnp,
    )


def _parses(source: str) -> bool:
    try:
        cst.parse_module(source)
        return True
    except cst.ParserSyntaxError:
        return False


def apply_mutation_files(
    seed: Seed, spec: MutationSpec, files: dict[str, str], sites: dict[str, int],
    manifest: str | None = None,
    c_p_calls: list[dict] | None = None,
    c_p_files: dict[str, bytes] | None = None,
    installed: dict | None = None,
    cnp_call_only: bool = False,
) -> MutationResult:
    """`apply_mutation` for a staged real app (#109), direct or transitive with M a
    dependency: the form is applied to every app file that calls the location
    (`sites`, from `verify.spec.app_sink_sites`), all or nothing: a file the form
    cannot rewrite refuses the whole mutant, with the file named. Every rewritten
    file is in `file_overrides`, app.py included when it holds a call;
    `new_source` is app.py as the mutant has it. M is never rewritten. VCNP leaves
    the app alone and counts the calls over all the files. `cnp_call_only`: CNP
    guards the calls only (`_apply_guard_calls_on_import_error`), the caller having
    checked that M imports without L.

    Raises the same ValueError/NotImplementedError as `apply_mutation`."""
    if not sites:
        raise ValueError(f"mutation {spec.id} inapplicable: no app file calls "
                         f"{seed.cve.location.fq_call}"
                         + (f" or {', '.join(seed.cve.location.reach_via)}"
                            if seed.cve.location.reach_via else ""))
    fn = _lookup_transform(seed, spec)
    ctx = _ctx_for(seed, manifest, c_p_calls, c_p_files, installed)
    location = seed.cve.location
    overrides: dict[str, str | bytes] = {}
    if fn is _apply_dummy_function:
        ctx.app_calls = sum(sites.values())
        _invoke(fn, files.get("app.py", ""), location, ctx)
    else:
        if fn is _apply_uninstall_from_image and not cnp_call_only:
            # The import is guarded where the calls are; a file that only imports the
            # module would stop the app in the image without L (#109 review).
            from vexds.verify.spec import _imports_module
            module = cnp_import_module(location) or ""
            only = sorted(rel for rel, src in files.items() if rel not in sites
                          and _parses(src) and _imports_module(cst.parse_module(src), module))
            if only:
                raise ValueError(
                    f"component_not_present inapplicable: {', '.join(only)} import `{module}` "
                    f"without calling {location.fq_call}; guarding such imports is not built")
        apply = (_apply_guard_calls_on_import_error
                 if cnp_call_only and fn is _apply_uninstall_from_image else fn)
        for rel in sorted(sites):
            try:
                new, n = _invoke(apply, files[rel], location, ctx)
            except (ValueError, NotImplementedError) as exc:
                raise type(exc)(f"{rel}: {exc}") from None
            if n == 0 or new == files[rel]:
                raise ValueError(f"mutation {spec.id} inapplicable: {rel} keeps its "
                                 f"{sites[rel]} call(s) unchanged")
            overrides[rel] = new
    return MutationResult(
        new_source=overrides.get("app.py", files.get("app.py", "")),
        description=spec.description,
        transformation_class="T_Delta",
        target_justification=spec.target_justification,
        file_overrides={**overrides, **_manifest_override(spec, ctx, fn), **ctx.shipped},
        **_image_change(fn, seed, ctx),
        benign_values=list(ctx.benign_values),
        library_files=dict(ctx.library_files),
        vcnp=ctx.vcnp,
    )
