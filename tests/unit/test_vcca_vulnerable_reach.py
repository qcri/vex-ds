"""#136, P5: a VCCA mutant's harmless run must reach one of the seed's
`vulnerable_functions`, not only the entry point.

pyyaml's VCCA constant `b'hello: world\\nfoo: 42\\n'` reaches `yaml.load` but never
`FullConstructor.construct_python_*` (only a `!!python/` tag calls them), and both
pyyaml VCCA mutants were admitted. The probe `vulnerable_function_reached` reads the
benign run's coverage of those defs; it decides for a VCCA mutant whose seed lists
them, unless the catalogue excepts the seed's library_reach.

The coverage runner runs for real against a small library under a `site-packages`
folder (as in test_sink_args.py); the verdict uses a stubbed `v_dyn` (as in
test_benign_run.py). No Docker.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.spec.models import load_seed
from vexds.verify import dyn
from vexds.verify.dyn import VDynResult
from vexds.verify.probes import (
    ROLE_DECIDES_NOT_AFFECTED, ROLE_RECORDED, SINK_CONSTANT_PROBE, VULN_REACHED_PROBE,
    ProbeContext, ProbeResult, VulnerableFunctionReachedProbe, benign_probes_for,
    library_reach_exception, load_catalogue, vcca_reach_role)

REPO = Path(__file__).resolve().parents[2]
SEEDS = REPO / "datasets/paper10/spec/seeds"
VCCA = "vulnerable_code_cannot_be_controlled_by_adversary"
#: Lists three FullConstructor methods as vulnerable_functions; not excepted.
PYYAML = load_seed(SEEDS / "pyyaml-cve-2020-14343-transitive")
#: Lists `yaml/__init__.py: load` (#138 gave the pyyaml fixtures that list); not excepted.
FIXTURE = load_seed(REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml")


def _without_vulnerable_functions(seed):
    location = seed.cve.location.model_copy(update={"vulnerable_functions": []})
    return seed.model_copy(update={"cve": seed.cve.model_copy(update={"location": location})})


#: Lists none: the fixture with its list cleared, built here so a fixture edit cannot
#: change what it stands for.
NO_VF = _without_vulnerable_functions(FIXTURE)
#: Lists one, and the catalogue excepts its library_reach.
EXCEPTED = load_seed(SEEDS / "utcp-cli-cve-2026-45369-transitive")


def test_the_seeds_are_what_the_tests_assume():
    assert [f"{f.file}:{f.function}" for f in PYYAML.cve.location.vulnerable_functions] == [
        "yaml/constructor.py:FullConstructor.construct_python_object_new",
        "yaml/constructor.py:FullConstructor.construct_python_object",
        "yaml/constructor.py:FullConstructor.construct_python_module"]
    assert not library_reach_exception(PYYAML.seed_id)
    assert [f"{f.file}:{f.function}" for f in FIXTURE.cve.location.vulnerable_functions] == [
        "yaml/__init__.py:load"]
    assert not library_reach_exception(FIXTURE.seed_id)
    assert not NO_VF.cve.location.vulnerable_functions
    assert FIXTURE.cve.location.vulnerable_functions           # the copy left the fixture alone
    assert EXCEPTED.cve.location.vulnerable_functions and library_reach_exception(EXCEPTED.seed_id)


# --------------------------------------------------------------------------
# The runner: which defs ran, by file in site-packages and exact qualname
# --------------------------------------------------------------------------

#: A pyyaml-shaped library: `load` is the entry, the FullConstructor methods are the
#: vulnerable functions, and the names around them are traps.
CONSTRUCTOR = '''
class SafeConstructor:
    def construct_python_object(self, node):      # same method name, another class
        return node

class FullConstructor(SafeConstructor):
    def construct_python_object(self, node):
        return node

    def construct_python_object_new(self, node):  # the prefix trap
        return node

    def construct_python_module(self, node):
        return node

def construct_python_object(node):                # same name, module level
    return node
'''
INIT = '''
from .constructor import FullConstructor, SafeConstructor, construct_python_object

def load(stream, tag=None):
    c = FullConstructor()
    if tag == "new":
        return c.construct_python_object_new(stream)
    if tag == "obj":
        return c.construct_python_object(stream)
    if tag == "safe":
        return SafeConstructor().construct_python_object(stream)
    if tag == "bare":
        return construct_python_object(stream)
    return stream
'''
VULN = [{"file": "fakeyaml/constructor.py", "function": "FullConstructor.construct_python_object_new"},
        {"file": "fakeyaml/constructor.py", "function": "FullConstructor.construct_python_object"},
        {"file": "fakeyaml/constructor.py", "function": "FullConstructor.construct_python_module"}]


def _run(tmp_path: Path, app_src: str, vuln: list[dict] | None = VULN,
         work_files: dict[str, str] | None = None, site_files: dict[str, str] | None = None) -> dict:
    site = tmp_path / "site-packages"
    for rel, src in {"fakeyaml/__init__.py": INIT, "fakeyaml/constructor.py": CONSTRUCTOR,
                     **(site_files or {})}.items():
        (site / rel).parent.mkdir(parents=True, exist_ok=True)
        (site / rel).write_text(src)
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    for rel, src in (work_files or {}).items():
        (work / rel).parent.mkdir(parents=True, exist_ok=True)
        (work / rel).write_text(src)
    (work / "app.py").write_text(app_src)
    (work / "_runner.py").write_text(dyn._COVERAGE_RUNNER)
    trace = work / "trace.json"
    env = dict(os.environ)
    env.update({"VEXDS_APP_PATH": str(work / "app.py"), "VEXDS_TRACE_PATH": str(trace),
                "VEXDS_LOCATION_FILE_SUB": "app.py", "VEXDS_LOCATION_FUNC": "main",
                "PYTHONPATH": str(site)})
    env.pop("VEXDS_VULN_FUNCS", None)
    if vuln is not None:
        env["VEXDS_VULN_FUNCS"] = json.dumps(vuln)
    subprocess.run([sys.executable, str(work / "_runner.py")], cwd=str(work), env=env,
                   capture_output=True, text=True, timeout=60)
    return json.loads(trace.read_text())


def _app(tag: str | None) -> str:
    return f"import fakeyaml\ndef main():\n    fakeyaml.load(b'hello: world', tag={tag!r})\nmain()\n"


FOUND = [f"{d['file']}:{d['function']}" for d in VULN]


def test_the_entry_alone_reaches_no_vulnerable_function(tmp_path):
    """pyyaml's case: the constant reaches `load`, nothing under it."""
    pytest.importorskip("coverage")
    t = _run(tmp_path, _app(None))
    assert t["vulnerable_functions_found"] == FOUND
    assert t["vulnerable_functions_reached"] == []


@pytest.mark.parametrize("tag,reached", [
    ("new", ["fakeyaml/constructor.py:FullConstructor.construct_python_object_new"]),
    ("obj", ["fakeyaml/constructor.py:FullConstructor.construct_python_object"]),
    ("safe", []),       # SafeConstructor.construct_python_object: same name, another class
    ("bare", []),       # module-level construct_python_object: same name, not a method
])
def test_a_method_is_matched_by_its_exact_qualname(tmp_path, tag, reached):
    """`construct_python_object` is never `construct_python_object_new` (the prefix
    trap), and a same-named def elsewhere in the file is not the class's method."""
    pytest.importorskip("coverage")
    assert _run(tmp_path, _app(tag))["vulnerable_functions_reached"] == reached


def test_a_def_the_library_does_not_have_is_not_found(tmp_path):
    pytest.importorskip("coverage")
    t = _run(tmp_path, _app("obj"), vuln=[
        {"file": "fakeyaml/constructor.py", "function": "FullConstructor.gone"},
        {"file": "fakeyaml/missing.py", "function": "load"},
        {"file": "fakeyaml/constructor.py", "function": "FullConstructor"}])   # a class, not a def
    assert t["vulnerable_functions_found"] == [] and t["vulnerable_functions_reached"] == []


def test_without_the_env_the_runner_does_not_look(tmp_path):
    pytest.importorskip("coverage")
    t = _run(tmp_path, _app("obj"), vuln=None)
    assert "vulnerable_functions_found" not in t and "vulnerable_functions_reached" not in t


#: terminal-controller transitive's shape: M (`ops_console.run_command`, beside
#: app.py) and L (`terminal_lib.py:run_command`, installed) share the name.
L_SRC = "def run_command(cmd):\n    return cmd\n"
M_SRC = ("import terminal_lib\n"
         "def run_command(cmd, real=True):\n"
         "    return terminal_lib.run_command(cmd) if real else cmd\n")


@pytest.mark.parametrize("real,reached", [(True, ["terminal_lib.py:run_command"]), (False, [])])
def test_a_transitive_seed_is_read_in_ls_files_not_in_the_wrapper(tmp_path, real, reached):
    pytest.importorskip("coverage")
    app = f"import ops_console\ndef main():\n    ops_console.run_command('pwd', real={real})\nmain()\n"
    t = _run(tmp_path, app, vuln=[{"file": "terminal_lib.py", "function": "run_command"}],
             work_files={"ops_console.py": M_SRC}, site_files={"terminal_lib.py": L_SRC})
    assert t["vulnerable_functions_found"] == ["terminal_lib.py:run_command"]
    assert t["vulnerable_functions_reached"] == reached


def test_a_copy_of_the_file_beside_the_app_is_not_the_library(tmp_path):
    """Only a sys.path entry under site-packages is searched: the same relative path
    in the app's directory (sys.path[0]) is not the installed library."""
    pytest.importorskip("coverage")
    t = _run(tmp_path, _app("obj"), work_files={"fakeyaml/__init__.py": INIT,
                                                "fakeyaml/constructor.py": CONSTRUCTOR})
    assert t["vulnerable_functions_found"] == FOUND        # the installed copy's defs
    assert t["vulnerable_functions_reached"] == []         # the app ran the local copy


def test_the_env_carries_the_seeds_vulnerable_functions():
    env = dyn.vulnerable_functions_env(PYYAML)
    assert json.loads(env["VEXDS_VULN_FUNCS"]) == [
        {"file": "yaml/constructor.py", "function": f"FullConstructor.{n}"}
        for n in ("construct_python_object_new", "construct_python_object", "construct_python_module")]
    assert dyn.vulnerable_functions_env(NO_VF) == {}


# --------------------------------------------------------------------------
# The probe's reading
# --------------------------------------------------------------------------


def _check(seed, trace, ran=True) -> ProbeResult:
    ctx = ProbeContext(sandbox=SimpleNamespace(), seed=seed, spec=seed.verification.v_dyn,
                       workdir=Path("."), benign=True, trace=trace, app_ran=ran)
    return VulnerableFunctionReachedProbe(VULN_REACHED_PROBE, "justification",
                                          ROLE_DECIDES_NOT_AFFECTED).check(ctx)


YAML_FOUND = [f"{f.file}:{f.function}" for f in PYYAML.cve.location.vulnerable_functions]


@pytest.mark.parametrize("seed,trace,ran,measured,triggered", [
    (PYYAML, {"vulnerable_functions_found": YAML_FOUND,
              "vulnerable_functions_reached": YAML_FOUND[1:2]}, True, True, True),
    (PYYAML, {"vulnerable_functions_found": YAML_FOUND,
              "vulnerable_functions_reached": []}, True, True, False),     # only `load` ran
    (PYYAML, {"vulnerable_functions_found": YAML_FOUND,
              "vulnerable_functions_reached": []}, False, False, False),   # the app did not run
    (PYYAML, {"vulnerable_functions_found": [],
              "vulnerable_functions_reached": []}, True, False, False),    # not in the library
    (PYYAML, {}, True, False, False),                                      # the runner did not look
    (NO_VF, {}, True, False, False),                                       # the seed lists none
])
def test_the_probe_reading(seed, trace, ran, measured, triggered):
    r = _check(seed, trace, ran)
    assert (r.measured, r.triggered) == (measured, triggered), r.evidence


def test_a_def_missing_from_the_library_is_named():
    r = _check(PYYAML, {"vulnerable_functions_found": YAML_FOUND[:2],
                        "vulnerable_functions_reached": YAML_FOUND[:1]})
    assert r.triggered and r.evidence["missing"] == YAML_FOUND[2:]


# --------------------------------------------------------------------------
# The role: decisive for VCCA when the seed lists vulnerable_functions
# --------------------------------------------------------------------------


def test_the_catalogue_lists_the_probe_in_the_benign_run():
    cat = load_catalogue()
    assert VULN_REACHED_PROBE in cat["benign_run"]
    assert cat["probes"][VULN_REACHED_PROBE]["check"] == VulnerableFunctionReachedProbe.check_key
    assert cat["probes"][VULN_REACHED_PROBE]["family"] == "justification"


@pytest.mark.parametrize("seed,role", [
    (PYYAML, ROLE_DECIDES_NOT_AFFECTED),
    (FIXTURE, ROLE_DECIDES_NOT_AFFECTED),
    (NO_VF, ROLE_RECORDED),          # no vulnerable_functions: the old check (the sink reached)
    (EXCEPTED, ROLE_RECORDED),       # library_reach excepted in the catalogue
    (None, ROLE_RECORDED),
])
def test_the_role_on_a_vcca_mutant(seed, role):
    assert vcca_reach_role(seed) == role
    roles = {p.name: p.role for p in benign_probes_for(expect_affected=False, justification=VCCA,
                                                       seed=seed)}
    assert roles[VULN_REACHED_PROBE] == role


@pytest.mark.parametrize("expect_affected,justification", [
    (True, None), (True, VCCA), (False, None), (False, "vulnerable_code_not_in_execute_path"),
    (False, "component_not_present"), (False, "vulnerable_code_not_present")])
def test_no_other_program_takes_the_probe(expect_affected, justification):
    names = {p.name for p in benign_probes_for(expect_affected=expect_affected,
                                               justification=justification, seed=PYYAML)}
    assert VULN_REACHED_PROBE not in names


# --------------------------------------------------------------------------
# The verdict on a VCCA mutant (v_dyn stubbed, the benign probes read for real)
# --------------------------------------------------------------------------

SINK_CALLS = [{"qualname": "full_load", "args": [
    {"name": "stream", "repr": "b'hello: world\\nfoo: 42\\n'", "sha256": "h", "literal": True}]}]


class Stub:
    """The first call is the VCCA mutant's PoC run (passed: no effect, the sink took
    the constant), the second its benign run, whose follow-up probes read `trace`."""

    def __init__(self, trace: dict):
        self.trace = trace

    def __call__(self, sandbox, seed, *, expect_reached, benign=False, followup=None,
                 parent_output=None, checks_mutant=False, justification=None,
                 feature_off_defs=None, poc_sink_calls=None):
        if not benign:
            return VDynResult(
                ok=True, location_reached=True, side_effect_observed=False, runnable=True,
                server_exit_code=0, duration_s=0.1, detail="main run",
                probes=[ProbeResult("fs_region", "witness", False, "decides_both"),
                        ProbeResult("runnable", "liveness", True, "decides_not_affected"),
                        ProbeResult("poc_sink_args", "justification", True, "recorded",
                                    evidence={"calls": SINK_CALLS})])
        (sandbox.workdir / "poc.benign.stdout").write_text("200 {'hello': 'world'}\n")
        ctx = ProbeContext(
            sandbox=sandbox, seed=seed, spec=seed.verification.v_dyn, workdir=sandbox.workdir,
            is_http=True, benign=True, parent_output=parent_output, checks_mutant=checks_mutant,
            poc_sink_calls=poc_sink_calls,
            trace={"unhandled_errors": [], "response_statuses": [200], "sink_calls": SINK_CALLS,
                   "component_installed": True, **self.trace},
            poc_connections=1, effect_seen=False, app_ran=True)
        return VDynResult(ok=False, location_reached=True, side_effect_observed=False,
                          runnable=True, server_exit_code=0, duration_s=0.1, detail="benign run",
                          probes=dyn._check_all(followup or [], ctx))


def _vcca(monkeypatch, tmp_path, seed, trace) -> VDynResult:
    (tmp_path / "poc.py").write_text("import sys\nBENIGN = '--benign' in sys.argv\n")
    monkeypatch.setattr(dyn, "v_dyn", Stub(trace))
    return dyn.v_dyn_baselined(SimpleNamespace(workdir=tmp_path), seed, expect_reached=False,
                               baseline=True, parent_output="200 {'hello': 'world'}",
                               justification=VCCA)


def _found(seed) -> list[str]:
    return [f"{f.file}:{f.function}" for f in seed.cve.location.vulnerable_functions]


def test_a_constant_that_reaches_only_the_entry_is_rejected(monkeypatch, tmp_path):
    """pyyaml: `load` ran, no FullConstructor.construct_python_* did."""
    res = _vcca(monkeypatch, tmp_path, PYYAML,
                {"vulnerable_functions_found": _found(PYYAML), "vulnerable_functions_reached": []})
    r = res.probe(VULN_REACHED_PROBE)
    assert r.role == ROLE_DECIDES_NOT_AFFECTED and r.measured and not r.triggered
    assert res.probe(SINK_CONSTANT_PROBE).triggered          # the rest of VCCA's check held
    assert res.ok is False and "REJECTED by the benign run: vulnerable_function_reached" in res.detail


def test_a_constant_that_reaches_a_vulnerable_function_is_admitted(monkeypatch, tmp_path):
    found = _found(PYYAML)
    res = _vcca(monkeypatch, tmp_path, PYYAML,
                {"vulnerable_functions_found": found, "vulnerable_functions_reached": found[1:2]})
    assert res.probe(VULN_REACHED_PROBE).triggered and res.ok is True, res.detail


def test_an_unmeasured_reading_rejects_instead_of_abstaining(monkeypatch, tmp_path):
    """The runner did not look (a stale image's runner, a def not in the library):
    nothing shows the vulnerable code ran, so the VCCA mutant is rejected, as an
    unmeasured `sink_args_constant` rejects it (#109)."""
    res = _vcca(monkeypatch, tmp_path, PYYAML, {})
    assert not res.probe(VULN_REACHED_PROBE).measured
    assert res.ok is False


@pytest.mark.parametrize("seed", [NO_VF, EXCEPTED])
def test_without_vulnerable_functions_or_with_the_exception_nothing_changes(monkeypatch, tmp_path,
                                                                             seed):
    """No vulnerable_functions: the sink reached (`benign_sink_args`) stays the check.
    The catalogue's library_reach exception: recorded only, like library_reach. Both
    admitted with no vulnerable function reached (or none looked for)."""
    trace = ({"vulnerable_functions_found": _found(seed), "vulnerable_functions_reached": []}
             if seed.cve.location.vulnerable_functions else {})
    res = _vcca(monkeypatch, tmp_path, seed, trace)
    r = res.probe(VULN_REACHED_PROBE)
    assert r.role == ROLE_RECORDED and not r.triggered
    assert res.ok is True, res.detail
