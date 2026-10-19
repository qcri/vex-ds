"""VCNIEP dead guard: the names the guarded statement binds get a sentinel in an `else`.

Before 2026-10-13 the guard had no `else`, so every line after it that read the
name raised NameError on every request (7 of 10 paper10-direct dead-guard
mutants). Option (a) of wiki/concepts/mutation-vcniep.md, with the marked value
of D4 (wiki/concepts/mutations.md, 2026-10-14): `else: name = _UNSET`, where
`_UNSET = object()` is defined once after the imports. A later line that uses
the value still fails, but with an error that names the sentinel
(`'object' object has no attribute ...`), so the benign run can tell it apart.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from vexds.build.mutate import SENTINEL_ERRORS, SENTINEL_NAME, _apply_dead_guard
from vexds.spec.models import VulnLocation, load_seed

LOC = VulnLocation(module="yaml", symbol="load", fq_call="yaml.load")


def _guard(src: str) -> tuple[str, int]:
    return _apply_dead_guard(src, LOC)


@pytest.mark.parametrize("src,else_lines", [
    ("result = yaml.load(body)\n", ["result = _UNSET"]),
    ("a, (b, *c) = yaml.load(body)\n", ["a = _UNSET", "b = _UNSET", "c = _UNSET"]),
    ("self.x: dict = yaml.load(body)\n", ["self.x = _UNSET"]),
    ("x = y = yaml.load(body)\n", ["x = _UNSET", "y = _UNSET"]),
    ("x = yaml.load(body); x = yaml.load(other)\n", ["x = _UNSET"]),   # each name once
])
def test_the_bound_names_get_the_sentinel_in_an_else(src, else_lines):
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
    assert n == 1 and "else" not in out and SENTINEL_NAME not in out


def test_a_lambdas_own_parameter_is_not_bound():
    out, _ = _guard("f = (lambda v: yaml.load(v))(body)\n")
    guard = next(n for n in ast.parse(out).body if isinstance(n, ast.If))
    assert [ast.unparse(s) for s in guard.orelse] == ["f = _UNSET"]


def test_the_sentinel_is_defined_once_after_the_docstring_and_imports():
    src = '"""doc"""\nimport yaml\nfrom x import y\na = yaml.load(b)\nc = yaml.load(d)\n'
    out, n = _guard(src)
    lines = out.splitlines()
    assert n == 2 and lines[:4] == ['"""doc"""', "import yaml", "from x import y", "_UNSET = object()"]
    assert out.count("_UNSET = object()") == 1


def test_the_sentinel_never_shadows_an_app_name():
    out, _ = _guard("import yaml\n_UNSET = 1\nresult = yaml.load(body)\nprint(_UNSET)\n")
    assert "_UNSET_ = object()" in out and "result = _UNSET_" in out
    assert "_UNSET = 1" in out


def test_printing_the_value_still_works():
    out, _ = _guard("import yaml\nbody = 'a: 1'\nresult = yaml.load(body)\nprint(str(result))\n")
    exec(compile(out, "app.py", "exec"), {})          # no NameError, str(object()) is fine


@pytest.mark.parametrize("use", [
    "result.encode()", "result()", "result[0]", "len(result)", "list(result)",
])
def test_using_the_value_fails_with_an_error_that_names_the_sentinel(use):
    out, _ = _guard(f"import yaml\nresult = yaml.load(b)\n{use}\n")
    with pytest.raises(Exception) as err:
        exec(compile(out, "app.py", "exec"), {"b": "x"})
    assert any(sig in str(err.value) for sig in SENTINEL_ERRORS), str(err.value)


# --------------------------------------------------------------------------
# The 10 paper parent apps
# --------------------------------------------------------------------------

PAPER = Path(__file__).resolve().parents[2] / "datasets" / "paper10-direct"
SEEDS = sorted(p for p in PAPER.glob("*-cve-*") if (p / "seed.json").exists()) if PAPER.exists() else []
# Seeds whose spec changed after their committed build, so the built app no longer
# calls the spec's sink. Remove an entry once the seed is rebuilt.
STALE_BUILDS = {
    "pyyaml-cve-2020-14343": "#34: the spec's sink is yaml.full_load since 2026-10-18; the "
                             "built app (yaml.Loader) predates it",
    "utcp-cli-cve-2026-45369": "#34: the spec's sink is CliCommunicationProtocol.call_tool since "
                               "2026-10-18; the built app (its own bash call) predates it",
    "monai-cve-2025-58757": "#34: the spec's sink is pickle_operations since 2026-10-19; the "
                            "built app (algo_from_pickle) predates it",
}


@pytest.mark.skipif(not SEEDS, reason="paper10-direct is not in this checkout")
@pytest.mark.parametrize("seed_dir", SEEDS, ids=[p.name for p in SEEDS])
def test_no_paper_mutant_leaves_a_guarded_name_unbound(seed_dir):
    """Every name assigned under `if False:` is also assigned in its `else`. The
    location comes from the current seed spec: the recorded seed.json of these
    builds predates the two-part `fq_call` (P8)."""
    if seed_dir.name in STALE_BUILDS:
        pytest.skip(STALE_BUILDS[seed_dir.name])
    seed = load_seed(PAPER / "spec" / "seeds" / f"{seed_dir.name.replace('-', '_')}.yaml")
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
