"""V_stat for the library (`vexds seed chain-check`): the two static hops and the log when one is
not found. Pure Python: a release is a dict of sources."""
from vexds.harvest import chaincheck as C

FILES = {
    "demo/__init__.py": "from .api import load, Loader\n",
    "demo/api.py": '''
import pickle
from os import system as run
from ._core import parse, Registry

def load(path):
    return Loader(path).read()

class Loader:
    def __init__(self, path):
        self.path = path
    def read(self):
        return parse(open(self.path).read())

def unrelated(cb, obj):
    cb(obj)
    getattr(obj, "go")()
''',
    "demo/_core.py": '''
import pickle

def parse(text):                 # the root cause
    if text.startswith("P"):
        return _unpickle(text)
    return text

def _unpickle(text):             # the sink: calls pickle.loads
    return pickle.loads(text.encode())

class Registry:
    pass
''',
}
RC = [{"demo/_core.py": "parse"}]


def test_both_hops_found_with_their_paths():
    r = C.check(FILES, "demo.load", RC, sink_calls=["pickle.loads"])
    h1, h2 = r["entry_to_root_cause"], r["root_cause_to_sink"]
    assert h1["found"] and h1["path"] == ["load", "Loader.read", "parse"] and h1["edges"] == ["call", "call"]
    assert h1["cost"] == 2.0 and not h1["weak"]
    assert h2["found"] and h2["path"] == ["parse", "_unpickle"]
    assert r["verdict"] == "chain" and r["sink"]["holders"] == 1


def test_a_sink_def_from_a_runtime_frame_and_a_sink_inside_the_root_cause():
    r = C.check(FILES, "demo.load", RC, sink_defs=[("demo/_core.py", "_unpickle")])
    assert r["root_cause_to_sink"]["path"] == ["parse", "_unpickle"]
    r = C.check(FILES, "demo.load", [{"demo/_core.py": "_unpickle"}], sink_calls=["pickle.loads"])
    assert r["root_cause_to_sink"]["inside_root_cause"] and r["root_cause_to_sink"]["cost"] == 0


def test_a_call_is_matched_by_the_name_its_import_gives_it():
    g = C.E.build(FILES)
    assert C.external_name(g, "demo.api", "run") == "os.system"
    assert C.external_name(g, "demo.api", "pickle.loads") == "pickle.loads"
    assert C.external_name(g, "demo.api", "open") == "open"
    assert C.external_name(g, "demo.api", "parse") is None            # a def of the release
    assert C.holds_call(g, "demo._core:_unpickle", {"pickle.loads"}) == "pickle.loads"


def test_a_hop_not_found_logs_what_the_search_saw():
    r = C.check(FILES, "demo.api.unrelated", RC, sink_calls=["pickle.loads"])
    h1 = r["entry_to_root_cause"]
    assert not h1["found"] and r["verdict"] == "root_cause_to_sink"
    assert h1["unresolved_calls"]["callback"] == 1 and h1["unresolved_calls"]["dynamic"] == 1
    assert {"names": ["demo.load", "demo.api.load"], "cost": 2.0} in h1["entries_that_reach"]
    assert h1["cost_cut_edges"] == 0 and h1["reached"] >= 1


def test_missing_targets_are_named_with_look_alikes():
    r = C.check(FILES, "demo.nothere", [{"demo/old.py": "Old.parse"}])
    assert r["entry"]["missing"] and r["root_cause"]["missing"][0]["similar"] == ["demo._core:parse"]
    assert r["entry_to_root_cause"]["skipped"] and r["verdict"] == "none"


def test_a_root_cause_found_only_by_its_name_is_logged_as_relocated():
    r = C.check(FILES, "demo.load", [{"demo/old.py": "parse"}])
    assert r["root_cause"]["relocated"] == [{"spec": "demo/old.py:parse", "located": "demo._core:parse"}]
    assert r["entry_to_root_cause"]["found"]


def test_with_no_sink_hop_two_lists_the_dangerous_calls_the_root_cause_reaches():
    h2 = C.check(FILES, "demo.load", RC)["root_cause_to_sink"]
    assert h2["skipped"] == "no sink given"
    assert [c["call"] for c in h2["dangerous_calls_reached"]] == ["pickle.loads"]


def test_a_nested_function_s_frame_is_credited_to_its_def():
    g = C.E.build(FILES)
    assert C.locate_frame(g, "demo/_core.py", "parse.<locals>.inner") == "demo._core:parse"


# ---- the other engines: CodeQL's call graph and Pysa's taint, beside the ast graph ------------

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from vexds.harvest import chaincheck_engines as CE

# A callback: the ast graph only guesses `entry -> root` (a `ref` edge, weak); CodeQL resolves
# entry -> run -> root through the parameter.
CB_FILES = {
    "cb/__init__.py": "from .api import entry\n",
    "cb/api.py": '''
from ._core import root

def run(fn, x):
    return fn(x)

def entry(x):
    return run(root, x)
''',
    "cb/_core.py": '''
import pickle

def root(x):
    def inner(y):
        return pickle.loads(y)
    return inner(x)
''',
}
CB_RC = [{"cb/_core.py": "root"}]
# What CallEdges.ql gives on CB_FILES (CodeQL 2.25.6), as (caller path, caller qualname, kind,
# target path, target qualname); the nested `root.inner` is credited to `root`.
CB_EDGES = [
    ("cb/api.py", "entry", "call", "cb/api.py", "run"),
    ("cb/api.py", "run", "call", "cb/_core.py", "root"),
    ("cb/_core.py", "root", "call", "cb/_core.py", "root.inner"),
    ("cb/_core.py", "root.inner", "api", "", "pickle.loads"),
]


def test_codeql_rows_map_to_def_ids_nested_scopes_to_their_holder_and_classes_to_init():
    g = C.E.build(FILES)
    defs = {(d.path, d.qualname): did for did, d in g.defs.items()}
    fwd, api = CE.edge_index([("demo/api.py", "load", "class", "demo/api.py", "Loader"),
                              ("demo/api.py", "load.listcomp", "api", "", "os.system"),
                              ("demo/api.py", "nowhere", "call", "demo/_core.py", "parse")], defs)
    assert fwd == {"demo.api:load": [("demo.api:Loader.__init__", "class")]}
    assert api == {"demo.api:load": {"os.system"}}


def test_codeql_makes_a_weak_ast_hop_sure(monkeypatch):
    monkeypatch.setattr(CE, "codeql_edges", lambda files, work: (CB_EDGES, "codeql: stub"))
    assert C.check(CB_FILES, "cb.entry", CB_RC)["entry_to_root_cause"]["weak"]
    r = C.check(CB_FILES, "cb.entry", CB_RC, sink_calls=["pickle.loads"], engines=("ast", "codeql"))
    h1 = r["entry_to_root_cause"]
    assert h1["found"] and h1["engines"] == {"ast": True, "codeql": True} and h1["agree"] is True
    assert h1["codeql"]["path"] == ["entry", "run", "root"] and not h1["weak"] and not r["weak"]
    assert r["root_cause_to_sink"]["inside_root_cause"] and r["verdict"] == "chain"


def test_an_entry_point_that_is_a_root_cause_def_is_found_by_every_engine(monkeypatch):
    monkeypatch.setattr(CE, "codeql_edges", lambda files, work: ([], "codeql: stub"))
    r = C.check(CB_FILES, "cb.entry", [{"cb/api.py": "entry"}], engines=("ast", "codeql"))
    assert r["entry_to_root_cause"]["engines"] == {"ast": True, "codeql": True}


def test_a_hop_only_codeql_resolves_is_found_and_the_ast_log_is_kept(monkeypatch):
    # demo.api.unrelated calls getattr(obj, "go")(): no ast edge; say CodeQL resolved it to parse.
    edges = [("demo/api.py", "unrelated", "call", "demo/_core.py", "parse")]
    monkeypatch.setattr(CE, "codeql_edges", lambda files, work: (edges, "codeql: stub"))
    r = C.check(FILES, "demo.api.unrelated", RC, engines=("ast", "codeql"))
    h1 = r["entry_to_root_cause"]
    assert h1["engines"] == {"ast": False, "codeql": True} and h1["agree"] is False
    assert h1["found"] and h1["by"] == ["codeql"] and h1["path"] == ["unrelated", "parse"]
    assert h1["unresolved_calls"]["dynamic"] >= 1 and r["verdict"] == "entry_to_root_cause"


def test_an_engine_with_no_verdict_is_not_a_miss(monkeypatch):
    monkeypatch.setattr(CE, "codeql_edges", lambda files, work: (None, "codeql is not on PATH"))
    monkeypatch.setenv("VEXDS_PYRE_BIN", "")
    monkeypatch.delenv("VEXDS_PYRE_WRAP", raising=False)
    monkeypatch.setattr(CE.shutil, "which", lambda name: None)
    r = C.check(FILES, "demo.api.unrelated", RC, engines=C.ENGINES)
    h1 = r["entry_to_root_cause"]
    assert h1["engines"] == {"ast": False, "codeql": None, "pysa": None} and h1["agree"] is None
    assert not h1["found"] and "pyre is not on PATH" in r["engine_notes"]["pysa"]


def test_pysa_models_taint_the_entry_arguments_and_the_sink_call():
    m = CE.pysa_models(["cb.api:entry"], ["cb._core:root"], [], ["pickle.loads", "open"])
    assert 'fully_qualified_name.equals("cb.api.entry")' in m and "TaintSource[ChainEntry]" in m
    assert 'Not(name.equals("self"))' in m and "TaintSink[ChainRootCauseSink]" in m
    assert 'fully_qualified_name.equals("pickle.loads")' in m and '"builtins.open"' in m
    assert CE.pysa_models(["cb.api:entry"], [], [], []) == ""


# An entry point that takes only self (a property, `handle(self)`): its data comes through the
# object (psd-tools SmartObject.data, stanza Pretrain.emb, langroid WriteFileTool.handle, #190).
SELF_FILES = {"so/__init__.py": "", "so/mod.py": '''
class C:
    @property
    def data(self):
        return self.load(self.path)

    def handle(self):
        return self.load(self.path)

    @classmethod
    def make(cls):
        return cls()

    def load(self, path, *rest, **kw):
        return open(path)
'''}


@pytest.mark.parametrize("dids, expected", [
    (["so.mod:C.data"], True), (["so.mod:C.handle"], True), (["so.mod:C.make"], True),
    (["so.mod:C.load"], False), (["so.mod:C.data", "so.mod:C.load"], False),
    (["so.mod:C.gone"], False), (["so.other:C.data"], False), ([], False)])
def test_a_def_that_takes_only_self_or_cls_is_told_apart(dids, expected):
    assert CE.only_self(SELF_FILES, dids) is expected


def _fake_pyre(monkeypatch, matched):
    """pyre that reports no issue and dumps `matched` as the queries that matched a callable."""
    def run(cmd, **kw):
        dump = Path(kw["cwd"]) / "queries.json"
        dump.write_text(json.dumps({f"{CE.QUERY_PREFIX}_{q}_methods": [{"x": 1}] for q in matched}))
        return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")
    monkeypatch.setattr(CE, "pyre_bin", lambda: "pyre")
    monkeypatch.delenv("VEXDS_PYRE_WRAP", raising=False)
    monkeypatch.setattr(CE.subprocess, "run", run)


@pytest.mark.parametrize("entry, says", [
    ("so.mod:C.data", "the entry point takes no argument besides self or cls"),
    ("so.mod:C.handle", "the entry point takes no argument besides self or cls"),
    ("so.mod:C.load", "no callable matched entry")])
def test_pysa_says_why_an_entry_that_takes_only_self_has_no_verdict(tmp_path, monkeypatch, entry, says):
    _fake_pyre(monkeypatch, ["rc_sink", "rc_source", "sink"])
    r = CE.run_pysa(SELF_FILES, tmp_path, [entry], ["so.mod:C.load"], [], ["open"])
    assert r.hop1 is None and f"hop1: {says}" in r.detail
    assert r.hop2 is False


def test_pysa_says_why_a_root_cause_that_takes_only_self_has_no_hop_two(tmp_path, monkeypatch):
    _fake_pyre(monkeypatch, ["entry", "rc_sink", "sink"])
    r = CE.run_pysa(SELF_FILES, tmp_path, ["so.mod:C.load"], ["so.mod:C.handle"], [], ["open"])
    assert r.hop2 is None and "hop2: the root cause takes no argument besides self or cls" in r.detail


def _tools():
    cq = os.environ.get("VEXDS_CODEQL_BIN") or shutil.which("codeql")
    pyre = os.environ.get("VEXDS_PYRE_WRAP") or os.environ.get("VEXDS_PYRE_BIN") or shutil.which("pyre")
    return cq, pyre


@pytest.mark.slow
@pytest.mark.skipif(not all(_tools()), reason="needs CodeQL and pyre (VEXDS_CODEQL_BIN, VEXDS_PYRE_BIN/WRAP)")
def test_the_real_engines_follow_the_callback(tmp_path, monkeypatch):
    monkeypatch.delenv("VEXDS_CHAINCHECK_CACHE", raising=False)
    monkeypatch.setenv("VEXDS_CHAINCHECK_TMP", str(tmp_path))
    r = C.check(CB_FILES, "cb.entry", CB_RC, sink_calls=["pickle.loads"], engines=C.ENGINES)
    h1 = r["entry_to_root_cause"]
    assert h1["engines"]["codeql"] is True and h1["codeql"]["path"] == ["entry", "run", "root"], r["engine_notes"]
    assert h1["engines"]["pysa"] is True, r["engine_notes"]
