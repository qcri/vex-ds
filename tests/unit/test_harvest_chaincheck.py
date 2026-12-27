"""V_stat for the library (`vexds seed chain-check`): the two static hops and the log when one is
not found. Pure Python: a release is a dict of sources."""
import pytest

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

import os
import shutil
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


# ------------------------------------------------------------------ strict (#190)

STRICT = {
    "app/__init__.py": "from .api import read, Reader\n",
    "app/api.py": '''
from ._core import parse, helper

def outer(path):                 # calls read: the outermost
    return read(path)

def read(path):
    return parse(path)

def _private(path):
    return parse(path)

def lonely(path):
    return path

def by_ref(path):                # only names the root cause
    return map(parse, path)

class Reader:
    def run(self, path):
        return self._go(path)
    def _go(self, path):
        return parse(path)

def by_name(path, r):            # a receiver of unknown type
    return r._go(path)
''',
    "app/_core.py": '''
import pickle
from os import system as sh

def parse(path):                 # the root cause
    sh("true")
    return _load(path)

def _load(path):
    return pickle.loads(path)

def helper():
    return eval("1")
''',
}
SRC = [{"app/_core.py": "parse"}]


def test_strict_passes_over_sure_calls_and_names_the_harmful_call():
    r = C.strict(STRICT, "Reader.run", SRC, ["pickle.loads"])
    assert r["passed"] and r["why"] is None
    assert r["entry"] == {"fq_call": "Reader.run", "module": "app", "id": "app.api:Reader.run",
                          "fallback": False, "first_choice": "Reader.run"}
    assert r["hop1"] == {"path": ["app.api:Reader.run", "app.api:Reader._go", "app._core:parse"],
                         "edges": ["call", "call"]}
    assert r["hop2"] == {"path": ["app._core:parse", "app._core:_load"], "inside_root_cause": False,
                         "call": "pickle.loads"}


def test_strict_finds_the_call_in_the_root_cause_itself_by_its_written_or_outside_name():
    for name in ("sh", "os.system", "system"):
        h2 = C.strict(STRICT, "app.read", SRC, [name])["hop2"]
        assert h2 == {"path": ["app._core:parse"], "inside_root_cause": True, "call": name}


def test_strict_entry_that_is_the_root_cause_has_an_empty_path():
    r = C.strict(STRICT, "app.read", [{"app/api.py": "read"}], ["pickle.loads"])
    assert r["passed"] and r["hop1"] == {"path": ["app.api:read"], "edges": []}


def test_strict_harmful_entry_passes_once_the_root_cause_is_reached():
    r = C.strict(STRICT, "app.read", SRC, "entry")
    assert r["passed"] and r["hop2"]["inside_root_cause"] and r["hop2"]["call"] == "entry"


@pytest.mark.parametrize("calls", [None, []])
def test_strict_fails_without_a_harmful_call(calls):
    r = C.strict(STRICT, "app.read", SRC, calls)
    assert not r["passed"] and r["why"] == "the seed names no harmful call"


def test_strict_fails_when_the_harmful_call_is_not_reached():
    r = C.strict(STRICT, "app.read", SRC, ["eval"])                 # only helper() makes it
    assert not r["passed"] and "eval" in r["why"] and r["hop1"] and r["hop2"] is None


@pytest.mark.parametrize("fq", ["api.by_ref", "api.by_name"])
def test_strict_refuses_a_guessed_edge(fq):
    assert C.check(STRICT, fq, SRC, sink_calls=["pickle.loads"])["entry_to_root_cause"]["weak"]
    r = C.strict(STRICT, fq, SRC, ["pickle.loads"])
    assert r["entry"]["fallback"] and r["entry"]["first_choice"] == fq       # not by its own path
    # nothing public left but the guess (imported as _p: `parse` would be public as app.api.parse)
    only = {"app/__init__.py": "", "app/_core.py": STRICT["app/_core.py"],
            "app/api.py": "from ._core import parse as _p\n\ndef by_ref(p):\n    return map(_p, p)\n"}
    r = C.strict(only, "api.by_ref", SRC, ["pickle.loads"])
    assert not r["passed"] and "no other public function" in r["why"]


def test_strict_refuses_a_guessed_edge_to_the_harmful_call():
    files = {"m.py": "import pickle\n\ndef root(p):\n    return map(_load, p)\n\ndef _load(p):\n    return pickle.loads(p)\n"}
    r = C.strict(files, "m.root", [{"m.py": "root"}], ["pickle.loads"])
    assert not r["passed"] and "no call-only path from the root cause" in r["why"]


@pytest.mark.parametrize("fq", ["api._private", "app.lonely", "app.nothere", None])
def test_strict_falls_back_to_the_outermost_public_function(fq):
    r = C.strict(STRICT, fq, SRC, ["pickle.loads"])
    # outer and Reader.run are outermost, both 2 calls away (read is not: outer calls it); of
    # app.api.outer and app.Reader.run, both three parts, the shorter
    assert r["passed"] and r["entry"] == {"fq_call": "api.outer", "module": "app.api", "id": "app.api:outer",
                                          "fallback": True, "first_choice": fq}
    assert r["hop1"]["path"] == ["app.api:outer", "app.api:read", "app._core:parse"]


def test_strict_fallback_writes_a_method_as_class_and_method():
    files = {"app/__init__.py": "from ._r import Reader\n", "app/_core.py": STRICT["app/_core.py"],
             "app/_r.py": "from ._core import parse\n\nclass Reader:\n    def run(self, p):\n        return parse(p)\n"}
    e = C.strict(files, "app.gone", SRC, ["pickle.loads"])["entry"]
    assert (e["fq_call"], e["module"]) == ("Reader.run", "app")


def test_strict_fallback_names_the_defining_module_not_one_that_imports_it():
    files = {"app/__init__.py": "", "app/_core.py": STRICT["app/_core.py"], "app/cli.py": "from .stash import Stash\n",
             "app/stash.py": "from ._core import parse as _p\n\nclass Stash:\n    def pop(self, p):\n        return _p(p)\n"}
    e = C.strict(files, None, SRC, ["pickle.loads"])["entry"]
    assert (e["fq_call"], e["module"]) == ("Stash.pop", "app.stash")


def test_strict_fallback_with_functions_that_call_each_other():
    files = {"m.py": "import pickle\n\ndef a(p):\n    return b(p)\n\ndef b(p):\n    a(p)\n    return _r(p)\n\n"
                     "def _r(p):\n    return pickle.loads(p)\n"}
    r = C.strict(files, None, [{"m.py": "_r"}], ["pickle.loads"])
    assert r["passed"] and r["entry"]["fq_call"] == "m.a"            # the longer path


def test_strict_takes_the_entry_from_the_seeds_module():
    body = "from ._core import parse\n\nclass Box:\n    def get(self, p):\n        return %s\n"
    files = {"app/__init__.py": "", "app/_core.py": STRICT["app/_core.py"],
             "app/x.py": body % "p", "app/y.py": body % "parse(p)"}
    assert not C.strict(files, "Box.get", SRC, ["pickle.loads"])["entry"]["fallback"]
    r = C.strict(files, "Box.get", SRC, ["pickle.loads"], module="app.x")
    assert r["passed"] and r["entry"]["fallback"] and r["entry"]["module"] == "app.y"
    assert not C.strict(files, "Box.get", SRC, ["pickle.loads"], module="app.y")["entry"]["fallback"]


def test_chain_check_strict_prints_a_verdict_per_seed(tmp_path, monkeypatch, capsys):
    import yaml
    monkeypatch.setattr("vexds.harvest.vulnfuncs.release_files", lambda name, version: dict(STRICT))
    seeds = []
    for name, calls in (("good", ["pickle.loads"]), ("bad", None)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "seed.yaml").write_text(yaml.safe_dump({
            "library": {"purl": "pkg:pypi/app", "affected_version": "1"},
            "sink": {"module": "app", "fq_call": "app.read", "vulnerable_functions": SRC, "harmful_calls": calls}}))
        seeds.append(str(tmp_path / name))
    assert C.main([*seeds, "--strict"]) == 0
    out = capsys.readouterr().out
    assert "good: PASS: app.read -> app._core:parse -> pickle.loads (through _load)" in out
    assert "bad: FAIL: the seed names no harmful call" in out and "2 seeds: 1 passed" in out
    with pytest.raises(SystemExit):
        C.main([*seeds, "--strict", "--sink", "pickle.loads"])
