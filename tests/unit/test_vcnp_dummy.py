"""VCNP's dummy function (wiki/concepts/mutation-vcnp.md, "Current: the dummy
function", a test decided 2026-10-18): the transformer, the V_spec check, the
runner's rule for finding dummies, the two VCNP probes and their roles."""

from __future__ import annotations

import ast
import textwrap
import types
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from vexds.build.vcnp_dummy import DummyTarget, apply_dummies
from vexds.spec.models import Seed
from vexds.verify.probes import (
    HANDLED_PROBE, ROLE_LIVENESS, ROLE_SUPPORTING, VCNP_HANDLED_PROBE, VCNP_REACH_PROBE,
    DummyReachedProbe, HandledButDummyProbe, ProbeContext, benign_probes_for, probes_for,
)
from vexds.verify.vcnp import ERROR_CLASS, MARKER, dummies_applied, dummies_in

REPO = Path(__file__).resolve().parents[2]
SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))
VCNP = "vulnerable_code_not_present"

LIB = textwrap.dedent('''\
    """A library file."""
    import functools

    def traced(fn):
        return functools.wraps(fn)(lambda *a, **k: fn(*a, **k))

    class LibError(Exception):
        pass

    def helper(x):
        return x * 2

    class Protocol:
        """The protocol."""

        @traced
        def substitute(self, command: str, args: dict) -> str:
            """Put the arguments into the command."""
            if not args:
                raise ValueError("no args")
            return command.format(**args)

        async def run(self, script, *, timeout=60.0):
            return script

        class Inner:
            def deep(self):
                return 1

    def outer():
        def nested():
            return 2
        return nested()
    ''')


def _target(function, raises="RuntimeError"):
    return DummyTarget(file="lib/proto.py", function=function, raises=raises)


def _load(source: str, name: str = "lib_under_test"):
    mod = types.ModuleType(name)
    exec(compile(source, f"{name}.py", "exec"), mod.__dict__)
    return mod


# ------------------------------------------------------------------ transformer

def test_a_method_becomes_a_dummy_and_nothing_else_changes():
    out = apply_dummies(LIB, [_target("Protocol.substitute", "ValueError")])
    before, after = LIB.splitlines(), out.splitlines()
    start = before.index("    def substitute(self, command: str, args: dict) -> str:")
    # Everything up to and including the signature (decorator kept) is byte-identical,
    # and so is everything after the replaced body (4 lines, now the 3-line dummy).
    assert after[:start + 1] == before[:start + 1]
    assert after[start + 1 + 3:] == before[start + 1 + 4:]
    assert dummies_in(out) == ["Protocol.substitute"]
    assert dummies_applied(out, ["Protocol.substitute"]) == (True, "dummy in place: Protocol.substitute")


def test_the_dummy_raises_a_subclass_the_apps_own_except_catches():
    mod = _load(apply_dummies(LIB, [_target("Protocol.substitute", "ValueError")]))
    with pytest.raises(ValueError) as caught:                 # what an app's `except ValueError:` sees
        mod.Protocol().substitute("echo {x}", {"x": "hi"})
    assert type(caught.value).__name__ == ERROR_CLASS          # what the runner's trace records
    assert str(caught.value) == MARKER                         # what an echoing app shows


def test_a_base_error_the_module_binds_is_accepted():
    mod = _load(apply_dummies(LIB, [_target("helper", "LibError")]))
    with pytest.raises(mod.LibError):
        mod.helper(1)


def test_async_methods_and_nested_classes_keep_their_kind():
    out = apply_dummies(LIB, [_target("Protocol.run"), _target("Protocol.Inner.deep")])
    tree = ast.parse(out)
    proto = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Protocol")
    run = next(n for n in proto.body if getattr(n, "name", "") == "run")
    assert isinstance(run, ast.AsyncFunctionDef)
    assert dummies_in(out) == ["Protocol.run", "Protocol.Inner.deep"]


@pytest.mark.parametrize("targets, msg", [
    ([_target("Protocol.missing")], "not a function or method"),
    ([_target("outer.nested")], "not a function or method"),          # nested in a function: refused
    ([_target("helper", "NoSuchError")], "neither a builtin error"),
    ([_target("helper"), DummyTarget("other.py", "x")], "one file at a time"),
    ([], "no dummy target"),
])
def test_bad_targets_are_refused_before_anything_is_written(targets, msg):
    with pytest.raises(ValueError, match=msg):
        apply_dummies(LIB, targets)


def test_the_real_pyyaml_constructors_become_dummies():
    """The paper seed's targets (the 5.4 fix's two constructors) on a real file."""
    import yaml.constructor as real
    src = Path(real.__file__).read_text()
    targets = [DummyTarget("yaml/constructor.py", f"FullConstructor.{f}", "ConstructorError")
               for f in ("construct_python_object_new", "construct_python_object_apply")]
    out = apply_dummies(src, targets)
    assert dummies_applied(out, [t.function for t in targets])[0]
    mod = types.ModuleType("yaml._vcnp_test")
    mod.__package__ = "yaml"
    exec(compile(out, "constructor.py", "exec"), mod.__dict__)
    with pytest.raises(mod.ConstructorError) as caught:
        mod.FullConstructor().construct_python_object_new("tag:x", None)
    assert type(caught.value).__name__ == ERROR_CLASS


# ------------------------------------------------------------------ V_spec

def test_vspec_names_what_is_missing_or_still_real():
    out = apply_dummies(LIB, [_target("helper")])
    ok, detail = dummies_applied(out, ["helper", "Protocol.substitute", "gone"])
    assert not ok
    assert "not found: gone" in detail and "still the real code: Protocol.substitute" in detail
    assert dummies_applied(LIB, []) == (False, "no dummy target given")
    assert dummies_applied("def (", ["x"])[0] is False


def test_a_dummy_with_another_message_is_not_ours():
    out = apply_dummies(LIB, [_target("helper")]).replace(MARKER, "something else")
    assert dummies_in(out) == []


# ------------------------------------------------------------------ the runner's rule

def _runner_fn():
    """`_vcnp_dummies` from the coverage runner, run here: the runner executes in
    the app's Python (no vexds), so it carries its own copy of the rule."""
    from vexds.verify.dyn import _COVERAGE_RUNNER
    tree = ast.parse(_COVERAGE_RUNNER)
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_vcnp_dummies")
    ns = {"os": __import__("os"), "ast": ast}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), "runner", "exec"), ns)
    return ns["_vcnp_dummies"]


def test_the_runner_finds_the_same_dummies_and_which_ran(tmp_path):
    lib = tmp_path / "site-packages" / "lib" / "proto.py"
    lib.parent.mkdir(parents=True)
    out = apply_dummies(LIB, [_target("helper"), _target("Protocol.substitute")])
    lib.write_text(out)
    app = tmp_path / "app.py"
    app.write_text("x = 1\n")
    helper = next(n for n in ast.parse(out).body if getattr(n, "name", "") == "helper")
    data = SimpleNamespace(measured_files=lambda: [str(app), str(lib)],
                           lines=lambda f: [helper.body[0].lineno] if f == str(lib) else [1])
    found, reached = _runner_fn()(data, str(app))
    assert [f.split("::")[1] for f in found] == dummies_in(out)
    assert [r.split("::")[1] for r in reached] == ["helper"]


def test_the_runner_finds_nothing_without_a_dummy(tmp_path):
    lib = tmp_path / "proto.py"
    lib.write_text(LIB)
    data = SimpleNamespace(measured_files=lambda: [str(lib)], lines=lambda f: [1, 2, 3])
    assert _runner_fn()(data, str(tmp_path / "app.py")) == ([], [])


# ------------------------------------------------------------------ the probes

def _ctx(tmp_path, *, trace, is_http=True, connections=1, app_started=True, exit_code=None):
    return ProbeContext(
        sandbox=SimpleNamespace(), seed=SEED, spec=SEED.verification.v_dyn, workdir=tmp_path,
        is_http=is_http, trace=trace, poc_connections=connections, app_started=app_started,
        server_exit_code=exit_code)


def _reached(ctx):
    return DummyReachedProbe(VCNP_REACH_PROBE, "attribution", ROLE_LIVENESS).check(ctx)


def _handled(ctx):
    return HandledButDummyProbe(VCNP_HANDLED_PROBE, "availability", ROLE_LIVENESS).check(ctx)


@pytest.mark.parametrize("trace, measured, triggered", [
    ({}, False, False),                                                         # the runner did not look
    ({"vcnp_dummies_found": [], "vcnp_dummies_reached": []}, False, False),    # no dummy: any other program
    ({"vcnp_dummies_found": ["f::a"], "vcnp_dummies_reached": []}, True, False),
    ({"vcnp_dummies_found": ["f::a"], "vcnp_dummies_reached": ["f::a"]}, True, True),
])
def test_dummy_reached(tmp_path, trace, measured, triggered):
    r = _reached(_ctx(tmp_path, trace=trace))
    assert (r.measured, r.triggered) == (measured, triggered)


@pytest.mark.parametrize("kw, measured, triggered", [
    (dict(trace={"unhandled_errors": []}), True, True),
    (dict(trace={"unhandled_errors": [ERROR_CLASS]}), True, True),            # an error answer is fine
    (dict(trace={"unhandled_errors": [ERROR_CLASS, "ValueError"]}), True, False),
    (dict(trace={"unhandled_errors": ["ValueError"]}), True, False),          # same base, not ours
    (dict(trace={"unhandled_errors": []}, connections=0), False, False),
    (dict(trace={}), False, False),
    # CLI: exit 0, or an exit caused by the dummy; a hang fails
    (dict(trace={"unhandled_errors": []}, is_http=False, exit_code=0), True, True),
    (dict(trace={"unhandled_errors": [ERROR_CLASS]}, is_http=False, exit_code=1), True, True),
    (dict(trace={"unhandled_errors": ["KeyError"]}, is_http=False, exit_code=1), True, False),
    (dict(trace={"unhandled_errors": []}, is_http=False, exit_code=1), True, False),
    (dict(trace={"unhandled_errors": [ERROR_CLASS]}, is_http=False, exit_code=None), True, False),
    (dict(trace={"unhandled_errors": []}, is_http=False, app_started=False), False, False),
])
def test_handled_but_dummy(tmp_path, kw, measured, triggered):
    r = _handled(_ctx(tmp_path, **kw))
    assert (r.measured, r.triggered) == (measured, triggered)


# ------------------------------------------------------------------ roles

def test_the_vcnp_probes_decide_for_vcnp_mutants_only():
    roles = lambda probes: {p.name: p.role for p in probes}
    assert roles(probes_for(SEED, VCNP))[VCNP_REACH_PROBE] == ROLE_LIVENESS
    for j in (None, "vulnerable_code_not_in_execute_path", "component_not_present"):
        assert roles(probes_for(SEED, j))[VCNP_REACH_PROBE] == ROLE_SUPPORTING
    vcnp = roles(benign_probes_for(expect_affected=False, justification=VCNP))
    assert vcnp[VCNP_HANDLED_PROBE] == ROLE_LIVENESS and vcnp[HANDLED_PROBE] == ROLE_SUPPORTING
    other = roles(benign_probes_for(expect_affected=False,       # a feature-on mutant
                                    justification="vulnerable_code_cannot_be_controlled_by_adversary"))
    assert other[VCNP_HANDLED_PROBE] == ROLE_SUPPORTING and other[HANDLED_PROBE] == ROLE_LIVENESS
    parent = roles(benign_probes_for(expect_affected=True))
    assert parent[VCNP_HANDLED_PROBE] == ROLE_SUPPORTING
