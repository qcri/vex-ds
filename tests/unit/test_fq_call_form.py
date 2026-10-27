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

from vexds.spec.models import VulnLocation, seed_paths
from vexds.verify.boundary import translate_sink

REPO = Path(__file__).resolve().parents[2]
SEED_FILES = sorted(
    p for d in [*(REPO / "datasets").glob("paper10*/spec/seeds"), REPO / "tests" / "fixtures" / "seeds"]
    for p in seed_paths(d))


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
    from vexds.spec.models import load_seed
    loc = load_seed(path).cve.location
    head, name = loc.fq_call.rsplit(".", 1)
    rest = name if loc.module.split(".")[-1] == head else loc.fq_call
    assert _chain(loc.module, loc.fq_call) == f"{loc.module}.{rest}"


@pytest.mark.parametrize("bad", ["PyJWKClient", "", ".load", "yaml.", "a..b", "yaml.load()",
                                 "yaml.constructor.FullConstructor",      # three parts
                                 "jwt.api_jwt.PyJWT.decode"])             # four parts
def test_a_one_part_longer_or_malformed_fq_call_does_not_load(bad):
    with pytest.raises(ValidationError, match="Head.name"):
        VulnLocation(module="m", symbol=bad, fq_call=bad)


# ---- library reach: decided by the probe menu, not by the seed (2026-10-14) ----

def _vdyn(**kw):
    from vexds.spec.models import VDynSpec
    return VDynSpec(**kw)


def test_a_seed_without_reach_fields_still_loads():
    """A harvester draft must load; it is `vexds build` that refuses it."""
    v = _vdyn()
    assert (v.library_reach_file, v.library_reach_function) == (None, None)
    assert (v.location_filename_substring, v.location_function_name) == ("app.py", "do_POST")


def test_the_old_reach_flag_is_ignored_with_a_warning():
    with pytest.warns(FutureWarning, match="require_library_reach is ignored"):
        v = _vdyn(require_library_reach=False, library_reach_file="yaml")
    assert not hasattr(v, "require_library_reach")
    assert v.library_reach_file == "yaml"


@pytest.mark.parametrize("path", SEED_FILES, ids=[p.name for p in SEED_FILES])
def test_every_seed_says_where_to_look_or_is_excepted(path):
    """No seed we own carries the old flag, and every one can be built: it names
    the reach file and function, or the catalogue excepts it (utcp-cli)."""
    from vexds.spec.models import load_seed
    from vexds.verify.probes import library_reach_missing
    raw = yaml.safe_load((path / "verification.yaml" if path.is_dir() else path).read_text())
    v = raw["v_dyn"] if path.is_dir() else raw["verification"]["v_dyn"]
    assert "require_library_reach" not in v, path.name
    assert library_reach_missing(load_seed(path)) == [], path.name


def _reachless_seed(tmp_path) -> Path:
    doc = yaml.safe_load((REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text())
    doc["seed_id"] = "reachless-cve-0000-0000"
    for k in ("library_reach_file", "library_reach_function"):
        doc["verification"]["v_dyn"].pop(k, None)
    path = tmp_path / "reachless.yaml"
    path.write_text(yaml.safe_dump(doc))
    return path


def test_build_refuses_a_seed_that_does_not_say_where_to_look(tmp_path, capsys):
    from vexds.build import run
    path = _reachless_seed(tmp_path)
    with pytest.raises(SystemExit) as e:
        run.main(["--seeds", str(path), "--out", str(tmp_path / "out"), "--no-db"])
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert "reachless-cve-0000-0000" in err
    assert "verification.v_dyn.library_reach_file" in err
    assert "verification.v_dyn.library_reach_function" in err


def test_a_seed_the_catalogue_excepts_needs_no_reach_fields(tmp_path, monkeypatch):
    from vexds.spec.models import load_seed
    from vexds.verify.probes import ROLE_SUPPORTING, library_reach_missing, probes_for, registry
    seed = load_seed(_reachless_seed(tmp_path))
    assert library_reach_missing(seed) == ["verification.v_dyn.library_reach_file",
                                           "verification.v_dyn.library_reach_function"]
    cat = dict(registry.load_catalogue())
    cat["exceptions"] = {"library_reach": {seed.seed_id: "coverage cannot see it (test)"}}
    monkeypatch.setattr(registry, "load_catalogue", lambda: cat)
    assert library_reach_missing(seed) == []
    lr = next(p for p in probes_for(seed) if p.name == "library_reach")
    assert lr.role == ROLE_SUPPORTING


# ---- frozen seed.json copies (#42 review point 4) ----

STORED = sorted((REPO / "datasets").glob("paper10*/*/seed.json"))


@pytest.mark.skipif(not STORED, reason="the paper datasets are not in this checkout")
def test_every_frozen_seed_json_still_loads():
    """A build's seed.json is a record of what it used: 8 of 18 carry the one-part
    fq_call written before P8 and are read as written (replay, relabel, nat inputs)."""
    from vexds.spec.models import load_stored_seed
    one_part = 0
    for path in STORED:
        seed = load_stored_seed(path.read_text())
        one_part += "." not in seed.cve.location.fq_call
    assert len(STORED) == 18 and one_part == 8


def test_a_seed_yaml_with_a_one_part_fq_call_is_still_refused(tmp_path):
    from vexds.spec.models import load_seed, load_stored_seed
    doc = yaml.safe_load((REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text())
    doc["cve"]["location"]["fq_call"] = "load"
    (tmp_path / "s.yaml").write_text(yaml.safe_dump(doc))
    with pytest.raises(ValidationError, match="Head.name"):
        load_seed(tmp_path / "s.yaml")
    assert load_stored_seed(doc).cve.location.fq_call == "load"
    doc["cve"]["location"]["fq_call"] = "a.b.c"
    with pytest.raises(ValidationError, match="Head.name"):     # a malformed one is not stored-ok
        load_stored_seed(doc)


def test_vexds_run_refuses_a_seed_that_does_not_say_where_to_look(tmp_path, monkeypatch):
    """#42 review point 8: `vexds run` refuses up front, like `vexds build`,
    before any sandbox is opened."""
    from click.testing import CliRunner
    import vexds.cli as cli
    monkeypatch.setattr(cli, "open_sandbox", lambda *a, **k: pytest.fail("sandbox opened"))
    res = CliRunner().invoke(cli.main, ["run", "--seed", str(_reachless_seed(tmp_path)),
                                        "--out", str(tmp_path / "out"), "--no-db"])
    assert res.exit_code == 2
    assert "verification.v_dyn.library_reach_file" in res.output
