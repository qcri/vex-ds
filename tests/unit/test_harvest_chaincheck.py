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
