"""Regression test for review C-MED: the cannot_be_controlled (constant-arg)
mutation must neutralize KEYWORD-passed taint, not only positional args -- while
leaving benign keyword config (attribute values, literals, and non-tainted local
variables) untouched. Pure-Python (no Docker/LLM).
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "pipeline"))

from vexds.mutate import _apply_constant_arg, _tainted_names  # noqa: E402
from vexds.models import VulnLocation  # noqa: E402
import libcst as cst  # noqa: E402


def _loc(fq_call, reach_via=(), safe=()):
    return VulnLocation(module=fq_call.split(".")[0], symbol=fq_call,
                        fq_call=fq_call, reach_via=list(reach_via),
                        safe_alternatives=list(safe), transitive=bool(reach_via))


def test_keyword_taint_is_constant_ified():
    # content_template=user_input -- user_input derives from the param raw_body
    src = (
        "import json\n"
        "def handle(raw_body):\n"
        "    data = json.loads(raw_body)\n"
        "    user_input = data.get('message', '')\n"
        "    return MessageTemplate(role='user', content_template=user_input).render()\n"
    )
    out, n = _apply_constant_arg(src, _loc("MessageTemplate"))
    assert n == 1
    assert "content_template=b\"\"" in out       # taint neutralized
    assert "role='user'" in out or 'role="user"' in out  # benign literal kept


def test_direct_param_keyword_taint():
    src = (
        "def render(raw_input):\n"
        "    return Prompter(template_text=raw_input).render()\n"
    )
    out, n = _apply_constant_arg(src, _loc("Prompter"))
    assert n == 1
    assert 'template_text=b""' in out


def test_benign_keyword_config_is_preserved():
    # Loader=yaml.Loader (attribute) and outputdir=tables_dir (a non-tainted
    # local from mkdtemp) must NOT be nulled; only the tainted positional is.
    src = (
        "import tempfile\n"
        "def load(raw_body):\n"
        "    tables_dir = tempfile.mkdtemp()\n"
        "    return yaml.load(raw_body, Loader=yaml.Loader, outputdir=tables_dir)\n"
    )
    out, n = _apply_constant_arg(src, _loc("yaml.load"))
    assert n == 1
    assert "Loader=yaml.Loader" in out            # attribute config preserved
    assert "outputdir=tables_dir" in out          # non-tainted local preserved
    assert 'yaml.load(b""' in out                 # tainted positional neutralized


def test_tainted_names_propagation():
    tree = cst.parse_module(
        "def f(raw):\n"
        "    a = raw.decode()\n"
        "    b = g(a)\n"
        "    c = clean_constant()\n"
    )
    t = _tainted_names(tree)
    assert {"raw", "a", "b"} <= t     # raw -> a -> b all tainted
    assert "c" not in t               # c has no tainted RHS
