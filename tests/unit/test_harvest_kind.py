"""harvest/kind.py: what a c.api candidate is in the pinned wheel (harvest scale review, 2026-12-16)."""
import pytest

from vexds.harvest import facts, kind, sources, vulnfuncs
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


# ---- review of #187 (Copilot, 2026-12-17): valid entry points the check must keep

def test_an_internal_alias_is_its_definition():
    ix = build_index({"demo/__init__.py": "from .core import _load as load\n",
                      "demo/core.py": "def _load(p):\n    return open(p).read()\n",
                      "demo/abs.py": "from demo.core import _load as read_it\n"})
    for name in ("load", "demo.load", "read_it", "demo.abs.read_it"):
        assert symbol_kind(name, ix).kind == "function", name


def test_a_constructor_that_only_calls_super_runs_the_base_constructor():
    ix = build_index({"demo/m.py": "class Base:\n    def __init__(self, p):\n        self.d = open(p).read()\n"
                                   "class Child(Base):\n    def __init__(self, p):\n        super().__init__(p)\n"
                                   "class Plain:\n    def __init__(self, p):\n        self.p = p\n"
                                   "class Kid(Plain):\n    def __init__(self, p):\n        super().__init__(p)\n"})
    k = symbol_kind("Child", ix)
    assert k.kind == "constructor" and "Base.__init__" in k.reason
    assert symbol_kind("Kid", ix).kind == "inert_class"            # the base only stores too


def test_a_class_implementing_a_protocol_is_concrete():
    ix = build_index({"demo/m.py": "from typing import Protocol\n"
                                   "class Loader(Protocol):\n    def load(self, p): ...\n"
                                   "class SubProto(Loader, Protocol):\n    def save(self, p): ...\n"
                                   "class FileLoader(Loader):\n    def load(self, p):\n        return open(p).read()\n"})
    assert symbol_kind("FileLoader.load", ix).kind == "method"
    assert symbol_kind("Loader.load", ix).kind == "protocol"
    assert symbol_kind("SubProto", ix).kind == "protocol"          # PEP 544: lists Protocol itself


def test_a_module_path_picks_that_modules_definition():
    ix = build_index({"demo/__init__.py": "", "demo/a.py": "def run():\n    pass\nx = 1\n",
                      "demo/b.py": "def run(p):\n    return open(p).read()\ndef load(p):\n    return p\n"})
    assert symbol_kind("demo.b.run", ix).kind == "function"         # not demo.a's stub
    assert symbol_kind("demo.a.run", ix).kind == "stub"
    assert symbol_kind("run", ix).kind == "function"                # a bare name: any keepable definition
    # A written module without the name is kept: the harvester writes `<package>.<name>`
    # when it cannot resolve the module, and re-exports and partial paths are common.
    assert symbol_kind("demo.a.load", ix).kind == "function"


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
    ("Directory traversal allows attackers to download arbitrary files from the server", "read"),
    ("the client downloads the archive to an arbitrary location chosen by the server", "write"),
    ("a path traversal in the download endpoint", None),                         # no direction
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


# ------------------------------------------------------------------ #187 review (Jawed, 2026-12-21)

def test_a_name_not_found_statically_is_kept_and_flagged_not_dropped(offline, monkeypatch):
    # The check is static: a name made at run time (a module __getattr__) reads as missing.
    wheel = {"demolib/__init__.py": "def __getattr__(name):\n    from . import loader\n    return loader.load_config\n",
             "demolib/loader.py": "import pickle\ndef _impl(data):\n    return pickle.loads(data)\n"}
    monkeypatch.setattr(vulnfuncs, "release_files", lambda name, version: wheel)
    h = facts.harvest(CVE, use_cache=False, check_kind=True)
    assert "load_config" in [c.name for c in h.capi]
    assert "load_config" not in {r["name"] for r in h.kind_rejected}
    assert {d["name"] for d in h.kind_flagged} >= {"load_config"}


def test_dropping_the_top_candidate_is_a_gap_and_keeps_the_cve_from_the_build():
    from vexds.harvest.capi import Cand
    m = sources.MultiAdvisory(vuln_id=CVE, pypi_name="demolib", cwe_ids=["CWE-502"])
    pick = Cand("demolib.loader.load_config", in_prose_dotted=True, in_fix=True)
    assert facts._disposition(m, "deserialization", pick, None, own=["demolib"])[0] == "eligible"
    dropped = [{"name": "demolib.Loader", "kind": "inert_class", "reason": "stores only", "top": True,
                "named": True, "in_fix": False}]
    gap = facts._dropped_gap(dropped, pick.name, ["demolib"])
    assert "demolib.Loader (the top candidate, named in the advisory)" in gap and pick.name in gap
    d, gaps = facts._disposition(m, "deserialization", pick, None, own=["demolib"], kind_dropped=gap)
    assert d == "rejected_buildable" and gaps == [gap]


def test_dropping_a_raw_stdlib_sink_or_an_unremarkable_name_is_no_gap():
    raw = [{"name": "pickle.loads", "kind": "outside_package", "reason": "stdlib", "top": True,
            "named": True, "in_fix": False}]
    quiet = [{"name": "demolib.util.Thing", "kind": "inert_class", "reason": "x", "top": False,
              "named": False, "in_fix": False}]
    assert facts._dropped_gap(raw, "demolib.load", ["demolib"]) is None
    assert facts._dropped_gap(quiet, "demolib.load", ["demolib"]) is None


def test_an_abstained_cve_gets_one_gap_for_one_cause():
    from vexds.harvest.capi import Cand
    m = sources.MultiAdvisory(vuln_id=CVE, pypi_name="demolib", cwe_ids=["CWE-502"])
    pick = Cand("demolib.loader.load_config", in_prose_dotted=True, in_fix=True)
    d, gaps = facts._disposition(m, "deserialization", pick, None, own=["demolib"], abstained="no entry point")
    assert d == "rejected_buildable" and len(gaps) == 1 and "found no candidate" in gaps[0]


def test_defs_under_a_top_level_if_or_try_are_indexed():
    files = {"demo/__init__.py": '''
import sys
try:
    from _speedups import render
except ImportError:
    def render(template, ctx):
        return open(template).read()
if sys.version_info >= (3, 8):
    class Loader:
        def __init__(self, path):
            self.data = open(path).read()
else:
    class Loader:
        pass
'''}
    ix = build_index(files)
    assert symbol_kind("render", ix).keep
    assert symbol_kind("Loader", ix).kind == "constructor"


def test_no_wheel_at_all_is_told_apart_from_a_wheel_without_code(offline, monkeypatch):
    monkeypatch.setattr(vulnfuncs, "release_files", lambda name, version: {})
    monkeypatch.setattr(vulnfuncs, "wheel_programs", lambda name, version: [])
    h = facts.harvest(CVE, use_cache=False, check_kind=True)
    assert h.kind_check.startswith("not run: no wheel of") and "sdist only" in h.kind_check


def test_the_guess_is_a_flag_on_the_harvest_not_a_word_in_its_text(offline):
    h = facts.harvest(CVE, use_cache=False)
    guess = dataclasses.replace(h, cwe=["CWE-22"], file_effect=None, file_effect_from="the advisory does not say")
    plain = dataclasses.replace(h, cwe=["CWE-502"], file_effect=None, file_effect_from="not a path CWE")
    ssrf = dataclasses.replace(guess, cwe=["CWE-918"])
    assert (guess.witness_guessed, plain.witness_guessed, ssrf.witness_guessed) == (True, False, False)


def test_a_path_cwe_that_says_neither_has_no_effect_and_the_inferred_cwe_counts(offline, monkeypatch):
    seen = []
    def fake(text, cwes):
        seen.append(list(cwes))
        return (None, "the advisory does not say read or write (read 0 [], write 0 [])")
    monkeypatch.setattr(facts, "file_effect", fake)
    real_infer = facts.infer
    monkeypatch.setattr(facts, "infer", lambda text, cwes: {**real_infer(text, cwes), "inferred_cwe": "CWE-22"})
    h = facts.harvest(CVE, use_cache=False)
    assert "CWE-22" in seen[-1]                      # the inferred CWE reaches file_effect
    assert h.effect is None and h.witness == "filesystem" and h.witness_guessed
