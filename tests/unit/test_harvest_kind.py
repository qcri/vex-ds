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
    monkeypatch.setattr(vulnfuncs, "wheel_programs", lambda name, version: [])   # a meta package
    plain = facts.harvest(CVE, use_cache=False)
    h = facts.harvest(CVE, use_cache=False, check_kind=True)
    assert [c.name for c in h.capi] == [c.name for c in plain.capi] and not h.kind_rejected
    assert h.kind_check.startswith("not run") and h.disposition == plain.disposition


def test_a_wheel_that_only_installs_a_program_has_no_entry_point(offline, monkeypatch):
    # shamefile 0.1.6: one compiled binary in .data/scripts, no .py; the advisory's
    # subprocess.run must not become the c.api
    monkeypatch.setattr(vulnfuncs, "release_files", lambda name, version: {})
    monkeypatch.setattr(vulnfuncs, "wheel_programs", lambda name, version: ["shame"])
    h = facts.harvest(CVE, use_cache=False, check_kind=True)
    assert h.capi == [] and h.kind_rejected and {d["kind"] for d in h.kind_rejected} == {"no_python_api"}
    assert h.kind_check.startswith("no Python API") and "shame" in h.kind_check
    assert h.disposition != "eligible" and any(g.startswith("no Python API") for g in h.gaps)


def test_a_written_fq_call_that_cannot_be_called_keeps_the_cve_from_the_build(offline, monkeypatch):
    # load_config is real, but the written form names a module the release does not have
    monkeypatch.setattr(vulnfuncs, "release_files", lambda name, version: WHEEL)
    monkeypatch.setattr(facts, "fq_call_form", lambda *a, **k: "demolib_wrong.load_config")
    h = facts.harvest(CVE, use_cache=False, check_kind=True)
    assert h.fq_call_kind == {"kind": "outside_package", "keep": False, "reason": h.fq_call_kind["reason"]}
    assert h.disposition != "eligible" and any("cannot be an entry point" in g for g in h.gaps)


# ------------------------------------------------------------------ read or write: the witness

import dataclasses  # noqa: E402

from vexds.harvest import emit_v2  # noqa: E402
from vexds.harvest.classify import file_effect  # noqa: E402


@pytest.mark.parametrize("text, expected", [
    ("allows an attacker to read arbitrary files from the server's filesystem", "read"),
    ("Local File Inclusion in get_notebook_data allows attackers to read files", "read"),
    ("permits attackers to access sensitive system files, such as /etc/passwd", "read"),
    ("allows malicious template authors to load and render arbitrary files via include", "read"),
    ("allows an attacker to perform arbitrary file writes via path traversal", "write"),
    ("receiving a file could result in overwriting critical local files", "write"),
    ("an attacker could cause the tool to create a .sql file in an arbitrary location", "write"),
    ("a restored archive member can write files to other locations", "write"),
    ("a request path can escape the configured filesystem share root", None),    # says neither
    ("results in arbitrary file read or arbitrary file write", None),            # says both alike
])
def test_file_effect_reads_the_advisory(text, expected):
    assert file_effect(text, ["CWE-22"])[0] == expected


def test_file_effect_is_only_for_path_cwes():
    assert file_effect("read arbitrary files", ["CWE-918"]) == (None, "not a path CWE")


def test_a_read_gets_the_file_read_witness_and_a_guess_is_marked(offline):
    h = facts.harvest(CVE, use_cache=False)
    read = dataclasses.replace(h, cwe=["CWE-22"], file_effect="read", file_effect_from="the advisory says read")
    write = dataclasses.replace(read, file_effect="write")
    guess = dataclasses.replace(read, file_effect=None, file_effect_from="the advisory does not say")
    ssrf = dataclasses.replace(read, cwe=["CWE-918"])
    assert (read.witness, write.witness, guess.witness, ssrf.witness) == \
        ("file_read", "filesystem", "filesystem", "ssrf_canary")
    v = emit_v2.build(read)["verification"]
    assert v["v_dyn"]["witness"] == "file_read" and "v_dyn.witness" not in v["unverified"]
    assert "reads -> file_read" in v["provenance"]["v_dyn.witness"]["source"]
    g = emit_v2.build(guess)["verification"]
    assert g["v_dyn"]["witness"] == "filesystem" and "v_dyn.witness" in g["unverified"]
