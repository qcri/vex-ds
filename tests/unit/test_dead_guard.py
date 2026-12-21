"""VCNIEP dead guard: the guarded statement's `else:` raises the feature-off error
(wiki/decisions/2026-10-21-feature-off-expected-error.md).

History: before 2026-10-13 the guard had no `else`, so the lines after it raised
NameError on every request; from 2026-10-14 the names it bound got an `_UNSET =
object()` placeholder, which the app then failed on by accident. Since
2026-10-21 the `else:` raises `NotImplementedError("feature disabled")`, the
feature is off on purpose, and the verifier accepts the error only where it was
raised (`verify/feature_off.py`, the `feature_off_*` probes).
"""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

import pytest

from vexds.build.mutate import _apply_dead_guard
from vexds.spec.models import VulnLocation, load_seed
from vexds.verify.feature_off import MESSAGE, RAISE_SOURCE, raise_lines

LOC = VulnLocation(module="yaml", symbol="load", fq_call="yaml.load")
RAISE = RAISE_SOURCE.strip()


def _guard(src: str) -> tuple[str, int]:
    return _apply_dead_guard(src, LOC)


def _in_fn(body: str) -> str:
    return "import yaml\n\ndef handle(body, other=None):\n" + textwrap.indent(body, "    ")


@pytest.mark.parametrize("stmt", [
    "result = yaml.load(body)\n",
    "a, (b, *c) = yaml.load(body)\n",
    "self.x: dict = yaml.load(body)\n",
    "yaml.load(body)\n",                       # binds nothing: the feature is still off
    "d[k] = yaml.load(body)\n",
    "x += yaml.load(body)\n",
])
def test_every_guarded_statement_gets_the_feature_off_raise(stmt):
    out, n = _guard(_in_fn(stmt))
    assert n == 1
    (guard,) = [s for s in ast.walk(ast.parse(out)) if isinstance(s, ast.If)]
    assert ast.unparse(guard.test) == "False"
    assert [ast.unparse(s) for s in guard.orelse] == [RAISE.replace('"', "'")]
    assert "_UNSET" not in out and "object()" not in out
    assert len(raise_lines(out)) == 1


def test_two_calls_get_two_guards_and_two_raises():
    out, n = _guard(_in_fn("a = yaml.load(body)\nc = yaml.load(other)\n"))
    assert n == 2 and len(raise_lines(out)) == 2


def test_methods_and_async_functions_are_guarded():
    src = textwrap.dedent("""\
        import yaml

        class H:
            def do_POST(self):
                r = yaml.load(self.body)
                return r

        async def worker(b):
            return yaml.load(b)
        """)
    out, n = _guard(src)
    assert n == 2 and len(raise_lines(out)) == 2


@pytest.mark.parametrize("src", [
    "import yaml\nresult = yaml.load(open('c.yml'))\n",               # module level
    "import yaml\nclass C:\n    conf = yaml.load(open('c.yml'))\n",   # class body: also at import
    "import yaml\n\ndef f(b):\n    return yaml.load(b)\n\nx = yaml.load('a')\n",
])
def test_a_call_that_runs_at_startup_is_refused(src):
    with pytest.raises(ValueError, match="module level run at startup"):
        _guard(src)


def test_the_raise_stops_the_handler_and_is_raised_at_its_own_line():
    """What the verifier relies on: the error's innermost traceback frame is the
    raise line `raise_lines` finds, and nothing after the guard runs."""
    out, _ = _guard(_in_fn("result = yaml.load(body)\nreturn result.encode()\n"))
    ns: dict = {}
    exec(compile(out, "app.py", "exec"), ns)
    with pytest.raises(NotImplementedError) as err:
        ns["handle"]("a: 1")
    assert str(err.value) == MESSAGE
    tb = err.value.__traceback__
    while tb.tb_next is not None:
        tb = tb.tb_next
    assert tb.tb_frame.f_code.co_filename == "app.py"
    assert [tb.tb_lineno] == raise_lines(out)


def test_an_app_that_catches_it_answers_its_own_error():
    out, _ = _guard(_in_fn(
        "try:\n    result = yaml.load(body)\nexcept Exception as e:\n    return 500, str(e)\nreturn 200, result\n"))
    ns: dict = {}
    exec(compile(out, "app.py", "exec"), ns)
    assert ns["handle"]("a: 1") == (500, MESSAGE)


# --------------------------------------------------------------------------
# The chain tracer's copy of the rule (it runs in the app's Python, with no vexds)
# --------------------------------------------------------------------------

def _tracer_sites(src: str) -> list[int]:
    """The site lines the chain tracer finds in a source (`tracer.off_raises`): every exact
    feature-off raise, wherever it is (a guard's else, an `except ImportError:`, a VCNP stub)."""
    from vexds.verify.chain import tracer
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    return sorted(st.lineno for st, _scope, _qual in tracer.off_raises(tree))


@pytest.mark.parametrize("src", [
    _in_fn("result = yaml.load(body)\n"),
    "import yaml\ntry:\n    import yaml\nexcept ImportError:\n    yaml = None\n"
    "def f(b):\n    if yaml is not None:\n        r = yaml.load(b)\n    else:\n"
    "        raise NotImplementedError('feature disabled')\n",
    # not ours: another message, a cause
    "def f():\n    if False:\n        pass\n    else:\n        raise NotImplementedError('todo')\n",
    "def f():\n    if False:\n        pass\n    else:\n        raise NotImplementedError('feature disabled') from None\n",
    "def (",
])
def test_the_tracer_finds_the_same_raise_lines(src):
    assert _tracer_sites(src) == raise_lines(src)


@pytest.mark.parametrize("src", [
    # the exact raise outside a guard's structure is a site for the tracer (any exact raise is),
    # never one for the mutation's own check
    "def f():\n    if False:\n        pass\n    else:\n        x = 1\n        raise NotImplementedError('feature disabled')\n",
    "def f(a):\n    if a:\n        pass\n    else:\n        raise NotImplementedError('feature disabled')\n",
])
def test_the_tracers_sites_are_every_exact_raise(src):
    assert raise_lines(src) == [] and len(_tracer_sites(src)) == 1


def test_only_the_exact_raise_counts():
    assert raise_lines("def f():\n    if False:\n        pass\n    else:\n"
                       "        raise NotImplementedError('todo')\n") == []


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
# Apps that call the sink at startup: the dead guard is refused for them.
AT_STARTUP = {"ply-cve-2025-56005"}     # `_initial_parser = yacc.yacc(...)` at module level


@pytest.mark.skipif(not SEEDS, reason="paper10-direct is not in this checkout")
@pytest.mark.parametrize("seed_dir", SEEDS, ids=[p.name for p in SEEDS])
def test_every_paper_guard_has_its_raise(seed_dir):
    """Every `if False:` the dead guard writes in a paper app has the feature-off
    raise as its `else:`. The location comes from the current seed spec."""
    if seed_dir.name in STALE_BUILDS:
        pytest.skip(STALE_BUILDS[seed_dir.name])
    seeds = PAPER / "spec" / "seeds"
    seed = load_seed(seeds / seed_dir.name if (seeds / seed_dir.name).is_dir()
                     else seeds / f"{seed_dir.name.replace('-', '_')}.yaml")
    app = next(p for p in (seed_dir / "synth/code/app.py", seed_dir / "synth/app.py") if p.exists())
    if seed_dir.name in AT_STARTUP:
        with pytest.raises(ValueError, match="module level"):
            _apply_dead_guard(app.read_text(), seed.cve.location)
        return
    out, n = _apply_dead_guard(app.read_text(), seed.cve.location)
    assert n >= 1 and len(raise_lines(out)) == n
    compile(out, "app.py", "exec")


# ---- a sink in a compound statement's header (#57 review, point 6) ----

@pytest.mark.parametrize("stmt", [
    "if yaml.load(body):\n    x = 1\n",
    "if other:\n    x = 1\nelif yaml.load(body):\n    x = 2\nelse:\n    x = 3\n",
    "while yaml.load(body):\n    break\n",
    "for item in yaml.load(body):\n    x = item\n",
    "with open(yaml.load(body)) as f:\n    x = f.read()\n",
    "def inner(v=yaml.load(body)):\n    return v\n",
])
def test_a_sink_in_a_header_guards_the_whole_statement(stmt):
    """`if False:` around the whole compound statement: its `else:` raises, so no
    name it binds is read afterwards; V_spec's rule (every call under `if False:`)
    holds."""
    out, n = _guard(_in_fn(stmt + "return 0\n"))
    assert n == 1 and len(raise_lines(out)) == 1
    tree = ast.parse(out)
    (fn,) = [s for s in tree.body if isinstance(s, ast.FunctionDef)]
    guard = fn.body[0]
    assert isinstance(guard, ast.If) and ast.unparse(guard.test) == "False"
    assert ast.unparse(guard.body[0]).startswith(stmt.split("(")[0].split(" ")[0])
    ns: dict = {}
    exec(compile(out, "app.py", "exec"), ns)
    with pytest.raises(NotImplementedError, match=MESSAGE):
        ns["handle"]("a: 1")


def test_a_header_and_a_body_line_are_both_guarded():
    """The partial guard of the review: `a = yaml.load(b)` and `if yaml.load(b):`."""
    out, n = _guard(_in_fn("a = yaml.load(body)\nif yaml.load(body):\n    a = 2\nreturn a\n"))
    assert n == 2 and len(raise_lines(out)) == 2


@pytest.mark.parametrize("src", [
    "import yaml\n\n@register(yaml.load('a: 1'))\ndef f(b):\n    return b\n",
    "import yaml\n\ndef f(b, conf=yaml.load('a: 1')):\n    return b\n",
])
def test_a_decorator_or_default_at_module_level_is_refused(src):
    with pytest.raises(ValueError, match="module level run at startup"):
        _guard(src)


def test_a_site_left_unguarded_is_refused():
    """A `case ... if <sink>` guard is in no statement the transformer wraps: the
    check on the mutant refuses it instead of passing a half-guarded mutant."""
    src = _in_fn("match body:\n    case str() if yaml.load(body):\n        return 1\nreturn 0\n")
    with pytest.raises(ValueError, match="1 of 1 `yaml.load` call\\(s\\) could not be guarded"):
        _guard(src)
