"""A sink below the root cause in the harvester (decision page 2026-12-28-sink-functions): the
chain step writes `sink.sink_functions` and the harmful call made there when sink-find's effect
came from a function the root cause called; `vexds seed sink-functions` writes the same from a
sink found without a run (#190's static check), as drafts; chain-check reads them."""
import json

import pytest
import yaml

from vexds.harvest import chaincheck as CC
from vexds.harvest import chainstep as C
from vexds.harvest import emit_v2
from vexds.spec.adapt import to_seed
from vexds.spec.v2 import SeedBundle
from vexds.verify.chain.seedchain import ChainFunction, seed_chain

from test_harvest_chainstep import FILES, LOAD_LINE, PLY, _found, _seed

# ply's root cause calls a helper that unpickles the table file (the sink below it).
BELOW = '''\
import pickle


def _load_table(filename):
    with open(filename, "rb") as in_f:
        return pickle.load(in_f)


class LRTable:
    def read_pickle(self, filename):
        return _load_table(filename)


def yacc(picklefile=None):
    t = LRTable()
    return t.read_pickle(picklefile)
'''
BELOW_FILES = {"ply/__init__.py": "", "ply/yacc.py": BELOW}
B_LOAD = BELOW.splitlines().index("        return pickle.load(in_f)") + 1
B_CALL = BELOW.splitlines().index("        return _load_table(filename)") + 1
HELPER = "ply/yacc.py: _load_table"


def _below(**kw):
    return _found(**{"sink": ["ply/yacc.py", "_load_table", B_LOAD, "return pickle.load(in_f)"],
                     "rc_at": [B_CALL, "_load_table"], **kw})


@pytest.fixture
def below_find(monkeypatch):
    box = {"found": _below()}

    def find(seed_dir, out_dir, rounds=3, report=True):
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "found.json").write_text("{}")
        return box["found"]
    monkeypatch.setattr("vexds.harvest.sinkdriver.find", find)
    monkeypatch.setattr("vexds.harvest.vulnfuncs.release_files", lambda name, version: dict(BELOW_FILES))
    return box


# ---- the chain step -----------------------------------------------------------------------------

def test_a_sink_below_the_root_cause_is_its_own_function_and_its_call_is_the_harmful_one():
    c = C.judge(yaml.safe_load((PLY / "seed.yaml").read_text()) | {"sink": {
        "fq_call": "yacc.yacc", "vulnerable_functions": [{"ply/yacc.py": "LRTable.read_pickle"}]}},
        _below(), BELOW_FILES)
    assert c.verified, c.why
    assert (c.sink_function, c.harmful_call, c.reached) == (HELPER, "pickle.load", "call")


@pytest.mark.parametrize("via, reached", [("stack", "call"), ("returned", "later"), ("output", "later")])
def test_how_the_root_cause_was_involved_says_how_the_sink_is_reached(via, reached):
    seed = {"sink": {"fq_call": "yacc.yacc", "vulnerable_functions": [{"ply/yacc.py": "LRTable.read_pickle"}]}}
    assert C.judge(seed, _below(rc_via=via), BELOW_FILES).reached == reached


def test_a_sink_inside_the_root_cause_writes_no_sink_functions():
    seed = {"sink": {"fq_call": "yacc.yacc", "vulnerable_functions": [{"ply/yacc.py": "LRTable.read_pickle"}]}}
    c = C.judge(seed, _found(), FILES)
    assert (c.harmful_call, c.sink_function, c.reached) == ("pickle.load", None, None)


@pytest.mark.parametrize("sink", [["ply/yacc.py", "f.<locals>.g", 3, ""], ["ply/yacc.py", "_load_table"]])
def test_a_nested_or_lineless_sink_frame_is_not_written(sink):
    assert C.sink_outside(sink, [{"ply/yacc.py": "LRTable.read_pickle"}]) is None


def test_the_chain_step_writes_the_sink_functions_verified_and_the_seed_builds_its_chain(tmp_path, below_find):
    d = _seed(tmp_path)
    c = C.run(d, tmp_path / "chain")
    assert c.verified and "sink.sink_functions" in c.written, c.why
    s = yaml.safe_load((d / "seed.yaml").read_text())
    assert s["sink"]["harmful_calls"] == ["pickle.load"]
    assert s["sink"]["sink_functions"] == [{"ply/yacc.py": "_load_table"}] and "reached" not in s["sink"]
    p = s["provenance"]["sink.sink_functions"]
    assert p["by"] == "auto" and p["verified"] is True and "reached: call" in p["source"]
    assert "_load_table" in s["provenance"]["sink.harmful_calls"]["source"]
    assert "sink.sink_functions" not in s["unverified"] and emit_v2.check(d)["valid"]
    s["unverified"] = []                                   # as if a person checked the rest
    for p in s["provenance"].values():
        p["verified"] = True
    (d / "seed.yaml").write_text(yaml.safe_dump(s, sort_keys=False))
    chain = seed_chain(to_seed(SeedBundle.load(d)))
    assert chain.sink_functions == (ChainFunction("ply/yacc.py", "_load_table"),) and not chain.sink_later


def test_a_sink_reached_later_is_written_so(tmp_path, below_find):
    below_find["found"] = _below(rc_via="returned")
    d = _seed(tmp_path)
    assert C.run(d, tmp_path / "chain").reached == "later"
    assert yaml.safe_load((d / "seed.yaml").read_text())["sink"]["reached"] == "later"


# ---- vexds seed sink-functions (a sink found without a run) -------------------------------------

STATIC = {"seed": PLY.name, "found": True, "sink": ["ply/yacc.py", "_load_table", B_LOAD,
                                                    "return pickle.load(in_f)"],
          "entry": ["ply/yacc.py", "yacc"], "effect": None,
          "note": "strict static chain check (static analysis + LLM; not run)"}


def test_a_static_sink_is_written_as_a_draft_and_keeps_the_seed_from_building(tmp_path):
    d = _seed(tmp_path)
    written, why = C.sink_functions_from(d, STATIC, BELOW_FILES, "sinks/x/found.json")
    assert written == ["sink.harmful_calls", "sink.sink_functions"], why
    s = yaml.safe_load((d / "seed.yaml").read_text())
    assert s["sink"]["sink_functions"] == [{"ply/yacc.py": "_load_table"}]
    assert s["sink"]["harmful_calls"] == ["pickle.load"]
    assert "sink.sink_functions" in s["unverified"]
    assert s["provenance"]["sink.sink_functions"]["by"] == "auto"
    assert "verified" not in s["provenance"]["sink.sink_functions"]
    assert "not run" in s["provenance"]["sink.harmful_calls"]["source"]
    assert (d / "seed.yaml").read_text().startswith("# header kept\n")
    b = SeedBundle.load(d)
    assert "seed.sink.sink_functions" in b.unverified and not b.buildable


@pytest.mark.parametrize("change, why", [
    ({"found": False}, "no sink"),
    ({"sink": ["ply/yacc.py", "LRTable.read_pickle", LOAD_LINE, ""]}, "is a root-cause function"),
    ({"sink": ["ply/yacc.py", "_load_table", 1, ""]}, "cannot tell the harmful call"),
])
def test_a_static_sink_that_cannot_be_written_leaves_the_seed_as_it_was(tmp_path, change, why):
    d = _seed(tmp_path)
    before = (d / "seed.yaml").read_text()
    written, got = C.sink_functions_from(d, {**STATIC, **change}, BELOW_FILES, "x")
    assert written == [] and why in got and (d / "seed.yaml").read_text() == before


def test_a_seed_that_names_its_harmful_calls_is_left_as_it_is(tmp_path):
    d = _seed(tmp_path, harmful_calls=["open"])
    written, why = C.sink_functions_from(d, STATIC, BELOW_FILES, "x")
    assert written == [] and "already names" in why


def test_the_command_reads_found_json_beside_each_seed(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("vexds.harvest.vulnfuncs.release_files", lambda name, version: dict(BELOW_FILES))
    d = _seed(tmp_path)
    sinks = tmp_path / "sinks" / d.name
    sinks.mkdir(parents=True)
    (sinks / "found.json").write_text(json.dumps(STATIC))
    assert C.sink_functions_main([str(d), str(tmp_path / "nope"), "--sink-from", str(tmp_path / "sinks")]) == 0
    out = capsys.readouterr().out
    assert f"{d.name}: wrote sink.harmful_calls, sink.sink_functions" in out and "nope: skipped" in out


def test_sink_functions_is_a_seed_subcommand():
    from vexds.cli.commands import COMMANDS
    assert any(n == "sink-functions" and t == "vexds.harvest.chainstep:sink_functions_main"
               for n, t, _ in COMMANDS["seed"])


# ---- chain-check reads the seed's own sink ------------------------------------------------------

def test_chain_check_looks_for_the_sink_in_the_seeds_sink_functions(tmp_path, monkeypatch):
    monkeypatch.setattr("vexds.harvest.vulnfuncs.release_files", lambda name, version: dict(BELOW_FILES))
    d = _seed(tmp_path)
    C.sink_functions_from(d, STATIC, BELOW_FILES, "x")
    r = CC.run_seed(d, engines=("ast",))
    assert r["sink_source"] == ["sink_functions"]
    h2 = r["root_cause_to_sink"]
    assert h2["found"] and h2["path"] == ["LRTable.read_pickle", "_load_table"], h2
