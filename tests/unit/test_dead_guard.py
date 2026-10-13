"""VCNIEP dead guard: the names the guarded statement binds get `None` in an `else`.

Before 2026-10-13 the guard had no `else`, so every line after it that read the
name raised NameError on every request (7 of 10 paper10-direct dead-guard
mutants). Option (a) of wiki/concepts/mutation-vcniep.md: bind the names to None.
A later line that uses the value can still fail; the benign run rejects that
mutant (option (b), guarding the dependent lines too, is for later).
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from vexds.build.mutate import _apply_dead_guard
from vexds.spec.models import Seed, VulnLocation

LOC = VulnLocation(module="yaml", symbol="load", fq_call="yaml.load")


def _guard(src: str) -> tuple[str, int]:
    return _apply_dead_guard(src, LOC)


@pytest.mark.parametrize("src,else_lines", [
    ("result = yaml.load(body)\n", ["result = None"]),
    ("a, (b, *c) = yaml.load(body)\n", ["a = None", "b = None", "c = None"]),
    ("self.x: dict = yaml.load(body)\n", ["self.x = None"]),
    ("x = y = yaml.load(body)\n", ["x = None", "y = None"]),
    ("x = yaml.load(body); x = yaml.load(other)\n", ["x = None"]),   # each name once
])
def test_the_bound_names_get_none_in_an_else(src, else_lines):
    out, n = _guard(src)
    assert n == 1
    tree = ast.parse(out)
    (guard,) = [s for s in tree.body if isinstance(s, ast.If)]
    assert ast.unparse(guard.test) == "False"
    assert [ast.unparse(s) for s in guard.orelse] == else_lines


@pytest.mark.parametrize("src", [
    "yaml.load(body)\n",              # binds nothing
    "d[k] = yaml.load(body)\n",       # a subscript binds no new name
    "x += yaml.load(body)\n",         # x already exists
])
def test_no_else_when_no_new_name_is_bound(src):
    out, n = _guard(src)
    assert n == 1 and "else" not in out


def test_a_lambdas_own_parameter_is_not_bound():
    out, _ = _guard("f = (lambda v: yaml.load(v))(body)\n")
    guard = ast.parse(out).body[0]
    assert [ast.unparse(s) for s in guard.orelse] == ["f = None"]


def test_the_code_after_the_guard_no_longer_raises_nameerror():
    out, _ = _guard("import yaml\nbody = 'a: 1'\nresult = yaml.load(body)\nprint(str(result))\n")
    exec(compile(out, "app.py", "exec"), {})          # no NameError: result is None


# --------------------------------------------------------------------------
# The 10 paper parent apps
# --------------------------------------------------------------------------

PAPER = Path(__file__).resolve().parents[2] / "datasets" / "paper10-direct"
SEEDS = sorted(p for p in PAPER.glob("*-cve-*") if (p / "seed.json").exists()) if PAPER.exists() else []


@pytest.mark.skipif(not SEEDS, reason="paper10-direct is not in this checkout")
@pytest.mark.parametrize("seed_dir", SEEDS, ids=[p.name for p in SEEDS])
def test_no_paper_mutant_leaves_a_guarded_name_unbound(seed_dir):
    """Every name assigned under `if False:` is also assigned in its `else`."""
    seed = Seed.model_validate_json((seed_dir / "seed.json").read_text())
    app = next(p for p in (seed_dir / "synth/code/app.py", seed_dir / "synth/app.py") if p.exists())
    out, n = _apply_dead_guard(app.read_text(), seed.cve.location)
    assert n >= 1
    for node in ast.walk(ast.parse(out)):
        if isinstance(node, ast.If) and ast.unparse(node.test) == "False":
            bound = {ast.unparse(t) for s in node.body for t in _targets(s)}
            unbound_after = bound - {ast.unparse(t) for s in node.orelse for t in _targets(s)}
            assert not unbound_after, (seed_dir.name, unbound_after)


def _targets(stmt: ast.stmt):
    if isinstance(stmt, ast.Assign):
        for t in stmt.targets:
            yield from _flat(t)
    elif isinstance(stmt, ast.AnnAssign):
        yield from _flat(stmt.target)


def _flat(t):
    if isinstance(t, (ast.Tuple, ast.List)):
        for e in t.elts:
            yield from _flat(e)
    elif isinstance(t, ast.Starred):
        yield from _flat(t.value)
    elif isinstance(t, (ast.Name, ast.Attribute)):
        yield t
