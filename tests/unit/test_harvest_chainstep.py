"""The harvester's chain step (harvest/chainstep.py): a seed is kept only when its chain entry ->
root cause -> sink holds, by the strict static check (the default) or by a sink-find run (rule
dynamic); a verified chain marks the sink fields verified."""
import json
import shutil
from pathlib import Path

import pytest
import yaml

from vexds.harvest import chainstep as C
from vexds.harvest import cli as H
from vexds.harvest import emit_v2
from vexds.harvest.sinkdriver import Found

PLY = Path(__file__).resolve().parents[1] / "fixtures" / "seeds_v2" / "ply-cve-2025-56005"

# A small stand-in for ply 3.11: the public entry `yacc.yacc` reaches the root cause, which
# unpickles the table file.
YACC = '''\
import pickle


def _join(a, b):
    return a + "/" + b


class LRTable:
    def read_pickle(self, filename):
        with open(filename, "rb") as in_f:
            return pickle.load(in_f)


def yacc(picklefile=None):
    t = LRTable()
    return t.read_pickle(picklefile)
'''
FILES = {"ply/__init__.py": "", "ply/yacc.py": YACC}
LOAD_LINE = YACC.splitlines().index("            return pickle.load(in_f)") + 1
ROOT = "ply/yacc.py: LRTable.read_pickle"


def _seed(tmp_path, **sink):
    """The ply fixture as harvested: an [llm] sink, the root-cause judge's draft list."""
    d = tmp_path / "v2" / PLY.name
    shutil.copytree(PLY, d)
    p = d / "seed.yaml"
    s = yaml.safe_load(p.read_text())
    s["sink"].update({"vulnerable_functions": [{"ply/yacc.py": "LRTable.read_pickle"}], **sink})
    s["library"]["upstream_fix"] = "none"
    for f in ("sink.module", "sink.fq_call"):
        s["provenance"][f] = {"by": "llm", "model": "m", "source": "harvest"}
    s["provenance"]["sink.vulnerable_functions"] = {"by": "llm", "model": "m", "source": "root-cause judge"}
    s["provenance"]["library.upstream_fix"] = {"by": "auto", "source": "vulnfuncs"}
    s["unverified"] = ["sink.module", "sink.fq_call", "sink.vulnerable_functions", "library.upstream_fix"]
    p.write_text("# header kept\n" + yaml.safe_dump(s, sort_keys=False))
    assert emit_v2.check(d)["valid"], emit_v2.check(d)
    return d


def _found(**kw):
    f = Found(seed=PLY.name, found=True, sink=["ply/yacc.py", "LRTable.read_pickle", LOAD_LINE, ""],
              entry=["ply/yacc.py", "yacc"], effect={"event": "pickle.find_class", "args": ["VEXMARK"]},
              root_cause=ROOT, rc_via="stack", rc_at=[LOAD_LINE, None], model="m")
    for k, v in kw.items():
        setattr(f, k, v)
    return f


@pytest.fixture
def fake_find(monkeypatch):
    """sinkdriver.find and the release's files without a model or a sandbox."""
    box = {"found": _found()}

    def find(seed_dir, out_dir, rounds=3, report=True):
        Path(out_dir).mkdir(parents=True, exist_ok=True)
        (Path(out_dir) / "found.json").write_text("{}")
        return box["found"]
    monkeypatch.setattr("vexds.harvest.sinkdriver.find", find)
    monkeypatch.setattr("vexds.harvest.vulnfuncs.release_files", lambda name, version: dict(FILES))
    return box


def test_the_harmful_call_is_the_call_the_root_cause_made_on_the_effects_stack():
    # a C call (pickle.load runs no Python frame): the call on the line named like the event
    assert C.harmful_call(FILES, ROOT, [LOAD_LINE, None], "pickle.find_class") == "pickle.load"
    # a Python callee: the call on the line named by it
    open_line = LOAD_LINE - 1
    assert C.harmful_call(FILES, ROOT, [open_line, "open"], "open") == "open"
    # a line with no call, an unknown function, no rc_at: cannot be told
    assert C.harmful_call(FILES, ROOT, [1, None], "x") is None
    assert C.harmful_call(FILES, "ply/yacc.py: Nope.f", [LOAD_LINE, None], "x") is None
    assert C.harmful_call(FILES, ROOT, None, "x") is None


@pytest.mark.parametrize("change, why", [
    ({"found": False, "error": "no effect"}, "found no marked effect"),
    ({"rc_via": "passed"}, "#190"),
    ({"root_cause": "ply/yacc.py: yacc"}, "not in sink.vulnerable_functions"),
    ({"entry": ["ply/yacc.py", "_join"]}, "not the seed's sink.fq_call"),
])
def test_a_chain_is_not_verified_unless_all_three_hold(tmp_path, change, why):
    seed = yaml.safe_load((_seed(tmp_path) / "seed.yaml").read_text())
    c = C.judge(seed, _found(**change), FILES)
    assert not c.verified and why in c.why


def test_a_verified_chain_marks_the_sink_fields_verified_and_writes_the_harmful_call(tmp_path, fake_find):
    d = _seed(tmp_path)
    c = C.run(d, tmp_path / "chain", rule="dynamic")
    assert c.verified, c.why
    assert c.harmful_call == "pickle.load"
    s = yaml.safe_load((d / "seed.yaml").read_text())
    assert s["sink"]["harmful_calls"] == ["pickle.load"]
    for f in ("sink.fq_call", "sink.module", "sink.vulnerable_functions", "sink.harmful_calls"):
        assert s["provenance"][f]["verified"] is True
        assert "sink-find" in s["provenance"][f]["source"]
    assert s["provenance"]["sink.fq_call"]["by"] == "llm"           # who wrote it stays
    assert s["unverified"] == ["library.upstream_fix"]               # only what the chain shows leaves
    assert (d / "seed.yaml").read_text().startswith("# header kept\n")
    assert emit_v2.check(d)["valid"]
    assert json.loads((tmp_path / "chain" / f"{d.name}.json").read_text())["verified"] is True


def test_a_harmful_call_already_set_is_left_as_it_is(tmp_path, fake_find):
    d = _seed(tmp_path, harmful_calls=["open"])
    s0 = yaml.safe_load((d / "seed.yaml").read_text())
    s0["provenance"]["sink.harmful_calls"] = {"by": "human", "source": "read the code"}
    (d / "seed.yaml").write_text(yaml.safe_dump(s0, sort_keys=False))
    assert C.run(d, tmp_path / "chain", rule="dynamic").verified
    s = yaml.safe_load((d / "seed.yaml").read_text())
    assert s["sink"]["harmful_calls"] == ["open"]
    assert s["provenance"]["sink.harmful_calls"] == {"by": "human", "source": "read the code"}


def test_a_chain_that_does_not_run_leaves_the_seed_as_it_was(tmp_path, fake_find):
    d = _seed(tmp_path)
    before = (d / "seed.yaml").read_text()
    fake_find["found"] = _found(rc_via="passed")
    c = C.run(d, tmp_path / "chain", rule="dynamic")
    assert not c.verified and (d / "seed.yaml").read_text() == before


def test_the_harvest_moves_a_seed_whose_chain_is_not_verified(tmp_path, fake_find):
    d = _seed(tmp_path)
    fake_find["found"] = _found(found=False, error="no effect")
    path, res, c = H._chain(d, tmp_path, None, {"valid": True}, {"applied": True})
    assert path == tmp_path / "v2-unverified" / PLY.name and not d.exists()
    assert json.loads((path / "chain.json").read_text())["verified"] is False
    assert res["valid"]


def test_the_harvest_keeps_a_seed_whose_chain_is_verified(tmp_path, fake_find):
    d = _seed(tmp_path)
    path, res, c = H._chain(d, tmp_path, None, {"valid": True}, {"applied": True})
    assert path == d and c["verified"] and res["valid"]
    assert "sink.fq_call" not in res["unverified"]


def test_the_harvest_does_not_run_sink_find_without_a_root_cause(tmp_path, monkeypatch):
    d = _seed(tmp_path)
    monkeypatch.setattr("vexds.harvest.sinkdriver.find", lambda *a, **k: pytest.fail("ran"))
    path, _, c = H._chain(d, tmp_path, None, {"valid": True}, {"applied": False, "why": "judge abstained"})
    assert not c["verified"] and "judge abstained" in c["why"]
    assert path.parent.name == "v2-unverified"


def test_chain_needs_root_cause():
    with pytest.raises(SystemExit):
        H.harvest_main(["CVE-1", "--chain", "--out", "x"])


def test_verify_chain_is_a_seed_subcommand():
    from vexds.cli.commands import COMMANDS
    assert any(n == "verify-chain" and t == "vexds.harvest.chainstep:main" for n, t, _ in COMMANDS["seed"])


WRAPPED = {"pkg/__init__.py": "from .repo import Repo, squash\n", "pkg/repo.py": '''\
import functools


def guard(fn):
    @functools.wraps(fn)
    def wrapper(*a, **k):
        return fn(*a, **k)
    return wrapper


class Repo:
    @guard
    def move(self, path):
        return open(path, "w")


def squash(paths):
    return list(map(lambda p: open(p, "w"), paths))
'''}


@pytest.mark.parametrize("frames, fq, hit", [
    # a decorator's wrapper is the outermost frame; the decorated method is under it
    ([["pkg/repo.py", "guard.<locals>.wrapper"], ["pkg/repo.py", "Repo.move"]], "Repo.move", "Repo.move"),
    # a lambda inside the seed's call: the def it sits in
    ([["pkg/repo.py", "squash.<locals>.<lambda>"]], "pkg.squash", "squash"),
    # not past a plain function: a wrapper's caller is checked, another API's callee is not
    ([["pkg/repo.py", "squash"], ["pkg/repo.py", "Repo.move"]], "Repo.move", None),
    # the old runs' single frame of a wrapper: not enough to say
    ([["pkg/repo.py", "guard.<locals>.wrapper"]], "Repo.move", None),
], ids=["decorator", "lambda", "plain-entry", "wrapper-alone"])
def test_the_entry_is_found_past_wrappers_and_closures(frames, fq, hit):
    got = C._entry_matches(WRAPPED, frames, fq)
    assert (got[1] if got else None) == hit


def test_a_verified_chain_names_the_entry_the_seed_calls(tmp_path):
    seed = yaml.safe_load((_seed(tmp_path) / "seed.yaml").read_text())
    files = {**FILES, "ply/yacc.py": "import functools\n\n\ndef g(fn):\n    @functools.wraps(fn)\n"
             "    def wrapper(*a, **k):\n        return fn(*a, **k)\n    return wrapper\n\n\n"
             + YACC.replace("def yacc(", "@g\ndef yacc(")}
    f = _found(entry=["ply/yacc.py", "g.<locals>.wrapper"],
               outer=[["ply/yacc.py", "g.<locals>.wrapper"], ["ply/yacc.py", "yacc"]])
    c = C.judge(seed, f, files)
    assert c.verified and c.entry == "ply/yacc.py: yacc"


def test_verify_chain_judges_saved_runs_without_a_model(tmp_path, monkeypatch):
    from dataclasses import asdict
    monkeypatch.setattr("vexds.harvest.sinkdriver.find", lambda *a, **k: pytest.fail("model called"))
    monkeypatch.setattr("vexds.harvest.vulnfuncs.release_files", lambda name, version: dict(FILES))
    d = _seed(tmp_path)
    runs = tmp_path / "runs"
    (runs / d.name).mkdir(parents=True)
    (runs / d.name / "found.json").write_text(json.dumps({**asdict(_found()), "old_key": 1}))
    assert C.main([str(d), "--out", str(tmp_path / "v"), "--from-found", str(runs), "--rule", "dynamic"]) == 0
    v = json.loads((tmp_path / "v" / f"{d.name}.json").read_text())
    assert v["verified"] and v["run"] == str(runs / d.name) and v["harmful_call"] == "pickle.load"
    other = _seed(tmp_path / "b")
    c = C.run(other, tmp_path / "v", from_found=tmp_path / "none", rule="dynamic")
    assert not c.verified and "no sink-find result" in c.why


# ------------------------------------------------------------------ rule static (#190)

# `yacc.yacc` calls the root cause through a variable (`t.read_pickle`), a guessed edge; the
# public `Loader.table` reaches it by sure calls alone.
SURE = {"ply/__init__.py": "", "ply/yacc.py": YACC + '''

class Loader(LRTable):
    def table(self, name):
        return self._find(name)

    def _find(self, name):
        return self.read_pickle(name)
'''}


@pytest.fixture
def sure_files(monkeypatch, fake_find):
    monkeypatch.setattr("vexds.harvest.vulnfuncs.release_files", lambda name, version: dict(SURE))
    return fake_find


def _yaml(d):
    return yaml.safe_load((d / "seed.yaml").read_text())


def test_static_verifies_the_seeds_own_entry_and_takes_the_harmful_call_from_sink_find(tmp_path, sure_files):
    d = _seed(tmp_path, fq_call="Loader.table")
    # the run went in elsewhere: evidence, not the verdict
    c = C.run(d, tmp_path / "chain")
    assert c.verified and c.rule == "static", c.why
    assert c.harmful_call == "pickle.load" and not c.static["entry"]["fallback"]
    assert c.entry == "ply/yacc.py: yacc" and c.rc_via == "stack" and c.run
    s = _yaml(d)
    assert s["sink"]["fq_call"] == "Loader.table" and s["sink"]["harmful_calls"] == ["pickle.load"]
    for f in C.CHAIN_FIELDS:
        p = s["provenance"][f]
        assert p["verified"] is True and p["by"] == "llm"
        assert ("static chain (chain-check strict, call edges only): Loader.table (through Loader._find) -> "
                "ply.yacc:LRTable.read_pickle -> pickle.load") in p["source"]
        assert "evidence, sink-find" in p["source"]
    assert s["provenance"]["sink.harmful_calls"]["by"] == "auto"
    assert "sink-find" in s["provenance"]["sink.harmful_calls"]["source"]
    assert s["unverified"] == ["library.upstream_fix"]
    assert json.loads((tmp_path / "chain" / f"{d.name}.json").read_text())["static"]["passed"] is True


def test_static_fallback_writes_the_new_entry_and_keeps_the_first_choice(tmp_path, sure_files):
    d = _seed(tmp_path)
    c = C.run(d, tmp_path / "chain")
    assert c.verified and c.static["entry"]["fallback"], c.why
    s = _yaml(d)
    assert (s["sink"]["fq_call"], s["sink"]["module"]) == ("Loader.table", "ply.yacc")
    p = s["provenance"]["sink.fq_call"]
    assert p["by"] == "auto" and "model" not in p and p["candidates"] == ["yacc.yacc"] and p["verified"]
    assert "first choice yacc.yacc has no call-only path" in p["source"]
    assert emit_v2.check(d)["valid"]


def test_static_does_not_need_sink_find_when_the_seed_names_its_harmful_call(tmp_path, sure_files):
    d = _seed(tmp_path, fq_call="Loader.table", harmful_calls=["pickle.load"])
    sure_files["found"] = _found(found=False, error="no effect")
    c = C.run(d, tmp_path / "chain")
    assert c.verified and c.harmful_call is None and "no effect" in c.sink_find
    assert "sink-find" not in _yaml(d)["provenance"]["sink.fq_call"]["source"]


def test_static_survives_a_sink_find_that_crashes(tmp_path, sure_files, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("no model")
    monkeypatch.setattr("vexds.harvest.sinkdriver.find", boom)
    d = _seed(tmp_path, fq_call="Loader.table", harmful_calls=["pickle.load"])
    c = C.run(d, tmp_path / "chain")
    assert c.verified and "no model" in c.sink_find


@pytest.mark.parametrize("found", [{"found": False, "error": "no effect"}, {"rc_via": "passed"}])
def test_static_without_a_harmful_call_leaves_the_seed_as_it_was(tmp_path, sure_files, found):
    d = _seed(tmp_path, fq_call="Loader.table")
    before = (d / "seed.yaml").read_text()
    sure_files["found"] = _found(**found)
    c = C.run(d, tmp_path / "chain")
    assert c.rule == "static" and not c.verified and "names no harmful call" in c.why
    assert (d / "seed.yaml").read_text() == before


def test_static_puts_the_seed_back_when_it_does_not_validate(tmp_path, sure_files, monkeypatch):
    d = _seed(tmp_path, fq_call="Loader.table")
    before = (d / "seed.yaml").read_text()
    monkeypatch.setattr("vexds.harvest.emit_v2.check", lambda p: {"valid": False, "errors": ["bad"]})
    c = C.run(d, tmp_path / "chain")
    assert c.rule == "static" and not c.verified and "bad" in c.why
    assert (d / "seed.yaml").read_text() == before


def test_verify_chain_static_judges_saved_runs(tmp_path, sure_files, monkeypatch, capsys):
    from dataclasses import asdict
    monkeypatch.setattr("vexds.harvest.sinkdriver.find", lambda *a, **k: pytest.fail("model called"))
    d = _seed(tmp_path)
    runs = tmp_path / "runs"
    (runs / d.name).mkdir(parents=True)
    (runs / d.name / "found.json").write_text(json.dumps(asdict(_found())))
    assert C.main([str(d), "--out", str(tmp_path / "v"), "--from-found", str(runs)]) == 0     # the default rule
    v = json.loads((tmp_path / "v" / f"{d.name}.json").read_text())
    assert v["verified"] and v["rule"] == "static" and v["harmful_call"] == "pickle.load"
    assert "VERIFIED (fallback; first choice yacc.yacc): Loader.table" in capsys.readouterr().out
    # no saved run: the static check still decides
    other = _seed(tmp_path / "b", harmful_calls=["pickle.load"])
    c = C.run(other, tmp_path / "v", from_found=tmp_path / "none")
    assert c.verified and "no sink-find result" in c.sink_find


def test_the_harvest_uses_the_static_rule(tmp_path, sure_files):
    d = _seed(tmp_path)
    path, res, c = H._chain(d, tmp_path, None, {"valid": True}, {"applied": True})
    assert path == d and c["rule"] == "static" and c["static"]["entry"]["fq_call"] == "Loader.table"
