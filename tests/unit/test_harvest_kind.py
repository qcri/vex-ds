"""harvest/kind.py: what a c.api candidate is in the pinned wheel (harvest scale review, 2026-12-16)."""
import pytest

from vexds.harvest import facts, kind, vulnfuncs
from vexds.harvest.kind import build_index, symbol_kind

FILES = {
    "demo/__init__.py": "from pathlib import Path\nfrom typing import IO\nfrom .core import load, Client\n",
    "demo/core.py": '''
from pydantic import BaseModel
from typing import Protocol
import abc
class DemoError(Exception): pass
class SubError(DemoError): pass
class Settings:
    def __init__(self, strict=True):
        self.strict = strict
class Client:
    def __init__(self, url):
        self.session = open(url)
    def fetch(self, path):
        return open(path).read()
class Base:
    def preprocess_cell(self, cell):
        """doc"""
        raise NotImplementedError
class Abstract(abc.ABC):
    @abc.abstractmethod
    def run(self, x):
        return x
class LikeP(Protocol):
    def save_pretrained(self, d): ...
class Req(BaseModel):
    x: int
def load(s):
    return eval(s)
def _helper(p):
    return p.strip()
''',
    "demo/cli.py": "def go(argv):\n    print(argv)\n",
    "demo/tests/test_x.py": "def load(): pass\n",
}


@pytest.fixture(scope="module")
def ix():
    return build_index(FILES, skip=vulnfuncs.is_test_path)


@pytest.mark.parametrize("name, expected", [
    ("load", "function"), ("demo.load", "function"), ("cli.go", "function"), ("_helper", "function"),
    ("Client.fetch", "method"), ("Client", "constructor"),
    ("DemoError", "exception"), ("SubError", "exception"),            # through a base in the package
    ("Path", "reexport"), ("Path.open", "reexport"), ("IO.write", "reexport"),
    ("Base.preprocess_cell", "stub"), ("preprocess_cell", "stub"), ("Abstract.run", "stub"),
    ("LikeP", "protocol"), ("LikeP.save_pretrained", "protocol"),
    ("Req.construct", "inherited"), ("Req", "inert_class"), ("Settings", "inert_class"),
    ("demo.cli", "module"), ("os.path.join", "outside_package"),
    ("missing", "not_found"), ("Client.nope", "not_found"),
])
def test_symbol_kind(ix, name, expected):
    k = symbol_kind(name, ix)
    assert k.kind == expected, k.reason
    assert k.keep == (expected in kind.KEEP)


def test_test_files_are_not_read(ix):
    assert symbol_kind("load", ix).where == "demo/core.py"


# ------------------------------------------------------------------ in the harvest

from tests.unit.test_harvest import CVE, offline  # noqa: E402,F401  (the offline fixture)

WHEEL = {"demolib/__init__.py": "from .loader import load_config\n",
         "demolib/loader.py": "import pickle\ndef load_config(data):\n    return pickle.loads(data)\n"}


def test_the_kind_check_drops_what_cannot_be_an_entry_point(offline, monkeypatch):
    monkeypatch.setattr(vulnfuncs, "release_files", lambda name, version: WHEEL)
    h = facts.harvest(CVE, use_cache=False, check_kind=True)
    assert [c.name for c in h.capi][0] == "load_config"
    assert {r["name"]: r["kind"] for r in h.kind_rejected} == {"pickle.loads": "outside_package"}
    assert h.fq_call_kind["keep"] and h.disposition == "eligible"
    assert h.kind_check == "demolib==1.1.0 wheel"


def test_an_exception_pick_is_dropped_and_the_cve_is_not_eligible(offline, monkeypatch):
    wheel = {"demolib/__init__.py": "class load_config(Exception):\n    pass\n"}
    monkeypatch.setattr(vulnfuncs, "release_files", lambda name, version: wheel)
    h = facts.harvest(CVE, use_cache=False, check_kind=True)
    assert "load_config" in {r["name"] for r in h.kind_rejected}
    assert h.disposition != "eligible"


def test_no_code_in_the_wheel_drops_nothing(offline, monkeypatch):
    monkeypatch.setattr(vulnfuncs, "release_files", lambda name, version: {})
    plain = facts.harvest(CVE, use_cache=False)
    h = facts.harvest(CVE, use_cache=False, check_kind=True)
    assert [c.name for c in h.capi] == [c.name for c in plain.capi] and not h.kind_rejected
    assert h.kind_check.startswith("not run") and h.disposition == plain.disposition


def test_a_written_fq_call_that_cannot_be_called_keeps_the_cve_from_the_build(offline, monkeypatch):
    # load_config is real, but the written form names a module the release does not have
    monkeypatch.setattr(vulnfuncs, "release_files", lambda name, version: WHEEL)
    monkeypatch.setattr(facts, "fq_call_form", lambda *a, **k: "demolib_wrong.load_config")
    h = facts.harvest(CVE, use_cache=False, check_kind=True)
    assert h.fq_call_kind == {"kind": "outside_package", "keep": False, "reason": h.fq_call_kind["reason"]}
    assert h.disposition != "eligible" and any("cannot be an entry point" in g for g in h.gaps)
