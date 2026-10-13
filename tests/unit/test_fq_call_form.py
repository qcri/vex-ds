"""P8 of the alignment review: `fq_call` is always two-part `Head.name`, and
CodeQL's module chain does not repeat the head.

Head is the class for a method (`Prompt.text`), else the module a consumer
imports the function or class from (`yaml.load`, `jwt.PyJWKClient`,
`utils.algo_from_pickle`).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from vexds.spec.models import VulnLocation
from vexds.verify.boundary import translate_sink

REPO = Path(__file__).resolve().parents[2]
SEED_FILES = sorted(
    list((REPO / "datasets").glob("paper10*/spec/seeds/*.yaml"))
    + list((REPO / "tests" / "fixtures" / "seeds").glob("*.yaml")))


def _chain(module: str, fq_call: str) -> str:
    pred = translate_sink(module, fq_call)
    chain = re.search(r"c = (API::moduleImport\S*)\.getACall", pred).group(1)
    return ".".join(re.findall(r'"([^"]+)"', chain))


@pytest.mark.parametrize("module,fq_call,expected", [
    ("yaml", "yaml.load", "yaml.load"),                                  # was yaml.yaml.load
    ("ply.yacc", "yacc.yacc", "ply.yacc.yacc"),                          # was ply.yacc.yacc.yacc
    ("asyncio", "asyncio.create_subprocess_exec", "asyncio.create_subprocess_exec"),
    ("terminal_controller", "terminal_controller.execute_command",
     "terminal_controller.execute_command"),
    ("jwt", "jwt.PyJWKClient", "jwt.PyJWKClient"),
    ("monai.auto3dseg.utils", "utils.algo_from_pickle", "monai.auto3dseg.utils.algo_from_pickle"),
    ("giskard.agents.templates", "templates.MessageTemplate",
     "giskard.agents.templates.MessageTemplate"),
    ("banks", "Prompt.text", "banks.Prompt.text"),                       # a method keeps its class
    ("snorkel.labeling.model.label_model", "LabelModel.load",
     "snorkel.labeling.model.label_model.LabelModel.load"),
])
def test_the_codeql_chain_does_not_repeat_the_head(module, fq_call, expected):
    assert _chain(module, fq_call) == expected


@pytest.mark.parametrize("path", SEED_FILES, ids=[p.name for p in SEED_FILES])
def test_every_seed_is_two_part_and_its_chain_is_module_then_name(path):
    """The chain is the module, then `fq_call` without the head when the head is
    the module itself (`ply.yacc` + `yacc.yacc` -> `ply.yacc.yacc`, a real path)."""
    loc = yaml.safe_load(path.read_text())["cve"]["location"]
    head, name = loc["fq_call"].rsplit(".", 1)
    rest = name if loc["module"].split(".")[-1] == head else loc["fq_call"]
    assert _chain(loc["module"], loc["fq_call"]) == f'{loc["module"]}.{rest}'


@pytest.mark.parametrize("bad", ["PyJWKClient", "", ".load", "yaml.", "a..b", "yaml.load()",
                                 "yaml.constructor.FullConstructor",      # three parts
                                 "jwt.api_jwt.PyJWT.decode"])             # four parts
def test_a_one_part_longer_or_malformed_fq_call_does_not_load(bad):
    with pytest.raises(ValidationError, match="Head.name"):
        VulnLocation(module="m", symbol=bad, fq_call=bad)


# ---- P5: library reach is required by default, and must then be measurable ----

def _vdyn(**kw):
    from vexds.spec.models import VDynSpec
    return VDynSpec(**kw)


def test_reach_is_required_by_default_and_needs_a_file_and_a_function():
    from pydantic import ValidationError as VE
    with pytest.raises(VE, match="require_library_reach"):
        _vdyn()                                            # required, nothing to measure
    with pytest.raises(VE, match="require_library_reach"):
        _vdyn(library_reach_file="yaml")                   # a file alone never reads "reached"
    v = _vdyn(library_reach_file="yaml", library_reach_function="load")
    assert v.require_library_reach is True
    assert (v.location_filename_substring, v.location_function_name) == ("app.py", "do_POST")
    assert _vdyn(require_library_reach=False).require_library_reach is False


@pytest.mark.parametrize("path", SEED_FILES, ids=[p.name for p in SEED_FILES])
def test_every_seed_states_its_reach_choice(path):
    """No seed relies on the default flip silently: either it opts out, or it
    names where to look (the 7 opt-outs were written explicitly)."""
    v = yaml.safe_load(path.read_text())["verification"]["v_dyn"]
    assert v.get("require_library_reach") is False or (
        v.get("library_reach_file") and v.get("library_reach_function")), path.name
