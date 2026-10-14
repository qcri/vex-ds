"""VCNP's callable-swap branch must emit the import for the callable it swaps in.

Without it the mutant raises `NameError` at call time, the synthesized app's
`except Exception` swallows it, and V_dyn records runnable=True /
side_effect=False -- so the sample is ADMITTED as not_affected because it
crashed. That defect accounted for 7 of 9 VCNP mutants (21 of 113 samples) in
`rq1_llm_synth_v3`, and 4 of 6 in the direct-dep `rq1_run5`, so it is not
transitive-specific.

The shell branch of the same function always did this correctly; these tests pin
the behaviour for both branches via the shared `_ensure_module_import` helper.
"""

from __future__ import annotations

import ast
import builtins

import pytest

from vexds.spec.models import VulnLocation
from vexds.build.mutate import _apply_remove


def _unbound(src: str) -> list[str]:
    """Names read at module/function level that nothing binds."""
    tree = ast.parse(src)
    bound = set(dir(builtins))
    used: list[str] = []

    class V(ast.NodeVisitor):
        def visit_Import(self, n):
            for a in n.names:
                bound.add((a.asname or a.name).split(".")[0])

        def visit_ImportFrom(self, n):
            for a in n.names:
                bound.add(a.asname or a.name)

        def visit_FunctionDef(self, n):
            bound.add(n.name)
            for a in n.args.args + n.args.kwonlyargs + n.args.posonlyargs:
                bound.add(a.arg)
            if n.args.vararg:
                bound.add(n.args.vararg.arg)
            if n.args.kwarg:
                bound.add(n.args.kwarg.arg)
            self.generic_visit(n)

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_ClassDef(self, n):
            bound.add(n.name)
            self.generic_visit(n)

        def visit_Name(self, n):
            if isinstance(n.ctx, ast.Store):
                bound.add(n.id)
            else:
                used.append(n.id)

    V().visit(tree)
    return sorted({n for n in used if n not in bound})


def _loc(fq_call, module, alts):
    return VulnLocation(module=module, symbol=fq_call.split(".")[-1],
                        fq_call=fq_call, safe_alternatives=alts)


MONAI = '''from monai.auto3dseg.utils import algo_from_pickle

def load_algo(pkl_path):
    return algo_from_pickle(pkl_path)
'''


def test_callable_swap_emits_the_missing_import():
    out, n = _apply_remove(MONAI, _loc("utils.algo_from_pickle",
                                       "monai.auto3dseg.utils", ["json.load"]))
    assert n == 1
    assert "import json" in out
    assert _unbound(out) == []


def test_emits_the_module_prefix_not_the_first_segment():
    """`import jinja2` does NOT bind `jinja2.sandbox`; emitting only the root
    would leave the mutant just as broken, in a way `_unbound` would not catch."""
    src = ("from ai_prompter import Prompter\n\n"
           "def render(t):\n    return Prompter(t).render()\n")
    out, _ = _apply_remove(src, _loc("ai_prompter.Prompter", "ai_prompter",
                                     ["jinja2.sandbox.SandboxedEnvironment"]))
    assert "import jinja2.sandbox" in out
    assert "import jinja2\n" not in out


def test_emits_a_two_level_stdlib_prefix():
    src = ("from jwt import PyJWKClient\n\n"
           "def verify(u):\n    return PyJWKClient(u)\n")
    out, _ = _apply_remove(src, _loc("jwt.PyJWKClient", "jwt",
                                     ["urllib.parse.urlparse"]))
    assert "import urllib.parse" in out


def test_no_duplicate_when_the_module_is_already_bound():
    """pyyaml's wrapper already imports `yaml`; adding a second line would be
    noise in a sample a generator has to read."""
    src = "import yaml\n\ndef parse(b):\n    return yaml.load(b)\n"
    out, _ = _apply_remove(src, _loc("yaml.load", "yaml", ["yaml.safe_load"]))
    assert out.count("import yaml") == 1
    assert "yaml.safe_load(" in out


def test_import_goes_after_a_module_docstring():
    src = ('"""Wrapper."""\nfrom monai.auto3dseg.utils import algo_from_pickle\n\n'
           "def load(p):\n    return algo_from_pickle(p)\n")
    out, _ = _apply_remove(src, _loc("utils.algo_from_pickle",
                                     "monai.auto3dseg.utils", ["json.load"]))
    tree = ast.parse(out)
    assert ast.get_docstring(tree) == "Wrapper."      # still the docstring
    assert _unbound(out) == []


def test_import_goes_after_a_future_import():
    src = ("from __future__ import annotations\n"
           "from monai.auto3dseg.utils import algo_from_pickle\n\n"
           "def load(p):\n    return algo_from_pickle(p)\n")
    out, _ = _apply_remove(src, _loc("utils.algo_from_pickle",
                                     "monai.auto3dseg.utils", ["json.load"]))
    compile(out, "<m>", "exec")       # SyntaxError if it landed before __future__


def test_method_sink_keeps_its_receiver_and_needs_no_import():
    """A bare-name alternative on a method sink swaps only `.attr`, so the
    receiver still supplies the binding -- there is nothing to import."""
    src = ("from snorkel.labeling.model.label_model import LabelModel\n\n"
           "def load(p):\n    return LabelModel(cardinality=2).load(p)\n")
    out, _ = _apply_remove(src, _loc("LabelModel.load",
                                     "snorkel.labeling.model.label_model",
                                     ["load_from_json"]))
    assert "LabelModel(cardinality=2).load_from_json(p)" in out
    assert _unbound(out) == []


def test_shell_branch_still_emits_shlex():
    src = ("import subprocess\n\n"
           "def run(c):\n    return subprocess.run(c, shell=True)\n")
    out, _ = _apply_remove(src, _loc("subprocess.run", "subprocess", ["shlex.split"]))
    assert "import shlex" in out
    assert "shlex.split(c)" in out
    assert "shell=False" in out
    assert _unbound(out) == []


def test_shell_branch_is_not_fooled_by_the_words_in_a_comment():
    """The old substring check (`"import shlex" not in code`) would see this
    comment and skip the real import."""
    src = ("import subprocess\n"
           "# we deliberately do not import shlex here\n\n"
           "def run(c):\n    return subprocess.run(c, shell=True)\n")
    out, _ = _apply_remove(src, _loc("subprocess.run", "subprocess", ["shlex.split"]))
    assert _unbound(out) == []


def test_no_op_guard_still_fires_with_import_emission_enabled():
    """The import must be added AFTER the byte-identical check, or emitting it
    would make a no-op rewrite look like a real one (the `ply` sink shape)."""
    src = "import ply.yacc as yacc\n\ndef g(p):\n    return yacc.yacc(picklefile=p)\n"
    loc = VulnLocation(module="ply.yacc", symbol="yacc.yacc",
                       fq_call="notgated.call", safe_alternatives=["notgated.call"])
    src2 = "import notgated\n\ndef g(p):\n    return notgated.call(p)\n"
    with pytest.raises(ValueError, match="no-op"):
        _apply_remove(src2, loc)


def test_keyword_gated_branch_adds_nothing():
    src = "import ply.yacc as yacc\n\ndef g(p):\n    return yacc.yacc(picklefile=p)\n"
    out, _ = _apply_remove(src, _loc("yacc.yacc", "ply.yacc", ["yacc.yacc"]))
    assert "picklefile" not in out
    assert out.count("import") == 1
