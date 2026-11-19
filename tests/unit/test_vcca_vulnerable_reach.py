"""#136, P5: a VCCA mutant's harmless run must reach one of the seed's
`vulnerable_functions`, not only the entry point.

pyyaml's VCCA constant `b'hello: world\\nfoo: 42\\n'` reaches `yaml.load` but never
`FullConstructor.construct_python_*` (only a `!!python/` tag calls them), and both
pyyaml VCCA mutants were admitted. The probe `vulnerable_function_reached` reads the
benign run's coverage of those defs; it decides for a VCCA mutant whose seed lists
them, unless the catalogue excepts the seed's library_reach.

Since the #143 review (Jawed, 2026-11-19) the seed's `sink.harmful_calls` says what
counts as run: a list of call names -> the line of one of those calls inside a
vulnerable function ran (titiler: `_process_gen` entered with `gens=[]`, its
`jinja2.Template` never run); `entry` -> a jump into the function; absent with a
list of vulnerable_functions -> VCCA refused at mutation, the probe unmeasured.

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

from vexds.build.mutate import apply_mutation
from vexds.spec.models import MutationSpec, Seed, VexJustification, load_seed
from vexds.spec.v2 import SeedBundle, Sink
from vexds.spec.adapt import to_seed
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


def _with_location(seed, **update):
    location = seed.cve.location.model_copy(update=update)
    return seed.model_copy(update={"cve": seed.cve.model_copy(update={"location": location})})


def _without_vulnerable_functions(seed):
    return _with_location(seed, vulnerable_functions=[], harmful_calls=None)


#: Lists none: the fixture with its list cleared, built here so a fixture edit cannot
#: change what it stands for.
NO_VF = _without_vulnerable_functions(FIXTURE)
#: Lists one, and the catalogue excepts its library_reach.
EXCEPTED = load_seed(SEEDS / "utcp-cli-cve-2026-45369-transitive")
#: PYYAML with `harmful_calls: entry`: the function-entry test (#143 as built).
ENTRY = _with_location(PYYAML, harmful_calls="entry")
#: PYYAML with no `harmful_calls`: refused at mutation, unmeasured in V_dyn.
NO_HC = _with_location(PYYAML, harmful_calls=None)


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
    assert PYYAML.cve.location.harmful_calls == [
        "self.construct_python_object_apply", "self.make_python_instance", "self.find_python_module"]
    assert FIXTURE.cve.location.harmful_calls == ["loader.get_single_data"]
    assert EXCEPTED.cve.location.harmful_calls == ["str"]
    assert NO_VF.cve.location.harmful_calls is None and FIXTURE.cve.location.harmful_calls


def _bundles():
    return [SeedBundle.load(p.parent) for p in sorted(REPO.glob("datasets/*/spec/seeds/*/seed.yaml"))]


def test_every_committed_seed_that_builds_vcca_with_vulnerable_functions_gives_harmful_calls():
    """The guard: the build refuses VCCA for a seed that lists vulnerable_functions and
    gives no harmful_calls (#143 review), so a committed VCCA seed must give them."""
    lacking = []
    for b in _bundles():
        seed = to_seed(b)
        if not any(m.target_justification.value == VCCA for m in seed.mutations):
            continue
        if seed.cve.location.vulnerable_functions and seed.cve.location.harmful_calls is None:
            lacking.append(b.seed.seed_id)
    assert lacking == []


def test_every_seed_with_harmful_calls_records_where_they_were_read():
    for b in _bundles():
        if b.seed.sink.harmful_calls is None:
            continue
        p = b.seed.provenance.get("sink.harmful_calls")
        assert p is not None and p.by == "human" and p.source.startswith("read from "), b.seed.seed_id


@pytest.mark.parametrize("value,error", [
    (["jinja2.Template"], None),
    (["urllib.request.urlopen", "eval"], None),
    ("entry", None),
    ([], "empty list"),
    ([""], "non-empty"),
    (["  "], "non-empty"),
    (["jinja2.Template("], "dotted callee"),
    ("Entry", "list of call names or 'entry'"),
])
def test_harmful_calls_values(value, error):
    data = FIXTURE.model_dump(mode="json")
    data["cve"]["location"]["harmful_calls"] = value
    if error is None:
        assert Seed.model_validate(data).cve.location.harmful_calls == value
        assert Sink(fq_call="a.b", vulnerable_functions=[{"a/b.py": "f"}],
                    harmful_calls=value).harmful_calls == value
        return
    with pytest.raises(ValueError, match=error):
        Seed.model_validate(data)
    with pytest.raises(ValueError, match=error):
        Sink(fq_call="a.b", vulnerable_functions=[{"a/b.py": "f"}], harmful_calls=value)


def test_harmful_calls_without_vulnerable_functions_do_not_load():
    data = FIXTURE.model_dump(mode="json")
    data["cve"]["location"]["vulnerable_functions"] = []
    with pytest.raises(ValueError, match="harmful_calls is set but there are no vulnerable_functions"):
        Seed.model_validate(data)
    with pytest.raises(ValueError, match="sink.harmful_calls is set but there are no vulnerable_functions"):
        Sink(fq_call="a.b", harmful_calls=["eval"])
    with pytest.raises(ValueError, match="no vulnerable_functions"):
        Sink(fq_call="a.b", harmful_calls="entry")


def test_the_v2_value_reaches_the_legacy_seed():
    b = SeedBundle.load(REPO / "datasets/realworld-direct/spec/seeds/titiler-multidim-ghsa-27vj-qcqg-25rc")
    assert b.seed.sink.harmful_calls == ["jinja2.Template"]
    assert to_seed(b).cve.location.harmful_calls == ["jinja2.Template"]


# --------------------------------------------------------------------------
# Mutation: no harmful_calls with vulnerable_functions refuses VCCA
# --------------------------------------------------------------------------

_VCCA_SPEC = MutationSpec(id="vcca", description="", form="constant_arg",
                          target_justification=VexJustification(VCCA))
_YAML_APP = "import yaml\n\ndef handle(body):\n    return yaml.load(body, Loader=yaml.FullLoader)\n"


def test_vcca_is_refused_when_the_seed_lists_vulnerable_functions_without_harmful_calls():
    """No silent fallback to the entry test: the reason is what the build loop writes
    into the mutant's `skipped` in metrics.json, as VCNP's refusal (#138)."""
    seed = _with_location(FIXTURE, harmful_calls=None)
    with pytest.raises(ValueError, match="vulnerable_code_cannot_be_controlled_by_adversary refused: "
                                         "the seed lists vulnerable_functions but no sink.harmful_calls"):
        apply_mutation(_YAML_APP, _VCCA_SPEC, seed)


@pytest.mark.parametrize("seed", [FIXTURE, _with_location(FIXTURE, harmful_calls="entry"), NO_VF],
                         ids=["list", "entry", "no vulnerable_functions"])
def test_vcca_is_built_with_harmful_calls_or_without_vulnerable_functions(seed):
    mut = apply_mutation(_YAML_APP, _VCCA_SPEC, seed)
    assert mut.new_source != _YAML_APP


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
         work_files: dict[str, str] | None = None, site_files: dict[str, str] | None = None,
         harmful: list[str] | None = None) -> dict:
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
    env.pop("VEXDS_HARMFUL_CALLS", None)
    if vuln is not None:
        env["VEXDS_VULN_FUNCS"] = json.dumps(vuln)
    if harmful is not None:
        env["VEXDS_HARMFUL_CALLS"] = json.dumps(harmful)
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
    assert json.loads(env["VEXDS_HARMFUL_CALLS"]) == PYYAML.cve.location.harmful_calls
    assert dyn.vulnerable_functions_env(NO_VF) == {}
    for seed in (ENTRY, NO_HC):         # entry and absent: the defs only, no names
        assert set(dyn.vulnerable_functions_env(seed)) == {"VEXDS_VULN_FUNCS"}


# --------------------------------------------------------------------------
# The runner with harmful_calls: which call lines ran (#143 review)
# --------------------------------------------------------------------------

#: An fsspec-shaped library (titiler's case): `_process_gen` renders in a loop over
#: `gens`, `_process_templates` makes a lambda that renders when called, and
#: `_process_safe` calls a Template of another module whose dotted text ends the same.
JINJA = "class Template:\n    def __init__(self, s):\n        self.s = s\n" \
        "    def render(self, **kw):\n        return self.s\n"
SANDBOX = "import fakejinja\n"
REFERENCE = '''import fakejinja
from fakejinja import sandbox


class ReferenceFileSystem:
    def __init__(self):
        self.templates = {}

    def _process_gen(self, gens):
        out = {}
        for gen in gens:
            key = fakejinja.Template(gen["key"]).render()
            out[key] = gen
        return out

    def _process_templates(self, tmp):
        for k, v in tmp.items():
            self.templates[k] = lambda temp=v: fakejinja.Template(temp).render()

    def _process_safe(self, s):
        return sandbox.fakejinja.Template(s).render()
'''
REF = "fakefs/reference.py"
GEN_LINE = 1 + REFERENCE.splitlines().index(
    '            key = fakejinja.Template(gen["key"]).render()')
LAMBDA_LINE = 1 + next(i for i, l in enumerate(REFERENCE.splitlines()) if "lambda" in l)
SAFE_LINE = 1 + next(i for i, l in enumerate(REFERENCE.splitlines()) if "sandbox.fakejinja" in l)
FS_SITE = {"fakejinja/__init__.py": JINJA, "fakejinja/sandbox.py": SANDBOX,
           "fakefs/__init__.py": "", REF: REFERENCE}
GEN = f"{REF}:ReferenceFileSystem._process_gen"
TPL = f"{REF}:ReferenceFileSystem._process_templates"
SAFE = f"{REF}:ReferenceFileSystem._process_safe"
FS_VULN = [{"file": REF, "function": f"ReferenceFileSystem.{n}"}
           for n in ("_process_gen", "_process_templates")]


def _fs_app(body: str) -> str:
    return ("from fakefs.reference import ReferenceFileSystem\n"
            "def main():\n    fs = ReferenceFileSystem()\n"
            + "".join(f"    {line}\n" for line in body.splitlines()) + "main()\n")


def _fs_run(tmp_path, body, harmful=("fakejinja.Template",), vuln=FS_VULN, work_files=None):
    pytest.importorskip("coverage")
    return _run(tmp_path, _fs_app(body), vuln=vuln, site_files=FS_SITE,
                harmful=list(harmful), work_files=work_files)


def test_a_harmful_call_in_a_loop_that_never_runs_is_not_reached(tmp_path):
    """titiler: `_process_gen` is entered with `gens=[]`, so its jinja2.Template line
    never runs, though the function was entered."""
    t = _fs_run(tmp_path, "fs._process_gen([])")
    assert GEN in t["vulnerable_functions_reached"]                 # entered
    assert t["harmful_calls_found"][GEN] == [f"{REF}:{GEN_LINE} fakejinja.Template"]
    assert t["harmful_calls_reached"] == {}


def test_a_harmful_call_whose_line_runs_is_reached(tmp_path):
    t = _fs_run(tmp_path, "fs._process_gen([{'key': 'a'}])")
    assert t["harmful_calls_reached"] == {GEN: [f"{REF}:{GEN_LINE} fakejinja.Template"]}


@pytest.mark.parametrize("call,reached", [(False, {}),
                                          (True, {TPL: [f"{REF}:{LAMBDA_LINE} fakejinja.Template"]})])
def test_a_call_in_a_lambda_counts_only_when_the_lambda_runs(tmp_path, call, reached):
    """fsspec's `_process_templates` makes a lambda that renders: making it runs the
    line, calling it runs the template."""
    body = "fs._process_templates({'t': '{{ x }}'})" + ("\nfs.templates['t']()" if call else "")
    assert _fs_run(tmp_path, body)["harmful_calls_reached"] == reached


def test_a_name_matches_the_callee_exactly_not_a_suffix(tmp_path):
    """`fakejinja.Template` is not `sandbox.fakejinja.Template`, and `Template` is
    neither: a different callee with the same suffix does not count."""
    vuln = [{"file": REF, "function": "ReferenceFileSystem._process_safe"}]
    t = _fs_run(tmp_path, "fs._process_safe('a')", vuln=vuln)
    assert t["vulnerable_functions_reached"] == [SAFE]
    assert t["harmful_calls_found"] == {SAFE: []} and t["harmful_calls_reached"] == {}
    t = _fs_run(tmp_path, "fs._process_gen([{'key': 'a'}])", harmful=["Template"])
    assert t["harmful_calls_found"] == {GEN: [], TPL: []} and t["harmful_calls_reached"] == {}
    t = _fs_run(tmp_path, "fs._process_safe('a')", vuln=vuln, harmful=["sandbox.fakejinja.Template"])
    assert t["harmful_calls_reached"] == {SAFE: [f"{REF}:{SAFE_LINE} sandbox.fakejinja.Template"]}


#: A transitive wrapper M beside app.py with a method of the same class and name,
#: whose `fakejinja.Template` line runs.
WRAPPER = (
    "import fakejinja\n"
    "class ReferenceFileSystem:\n"
    "    def _process_gen(self, gens):\n"
    "        return fakejinja.Template('wrapped').render()\n")


def test_a_transitive_wrappers_same_named_call_does_not_count(tmp_path):
    body = "import wrapper\nwrapper.ReferenceFileSystem()._process_gen([])\nfs._process_gen([])"
    t = _fs_run(tmp_path, body, work_files={"wrapper.py": WRAPPER})
    assert t["harmful_calls_found"][GEN] == [f"{REF}:{GEN_LINE} fakejinja.Template"]
    assert t["harmful_calls_reached"] == {}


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
    (ENTRY, {"vulnerable_functions_found": YAML_FOUND,
             "vulnerable_functions_reached": YAML_FOUND[1:2]}, True, True, True),
    (ENTRY, {"vulnerable_functions_found": YAML_FOUND,
             "vulnerable_functions_reached": []}, True, True, False),     # only `load` ran
    (ENTRY, {"vulnerable_functions_found": YAML_FOUND,
             "vulnerable_functions_reached": []}, False, False, False),   # the app did not run
    (ENTRY, {"vulnerable_functions_found": [],
             "vulnerable_functions_reached": []}, True, False, False),    # not in the library
    (ENTRY, {}, True, False, False),                                      # the runner did not look
    (NO_VF, {}, True, False, False),                                      # the seed lists none
    (NO_HC, {"vulnerable_functions_found": YAML_FOUND,                    # no harmful_calls: no
             "vulnerable_functions_reached": YAML_FOUND}, True, False, False),   # fallback to entry
])
def test_the_probe_reading_with_entry(seed, trace, ran, measured, triggered):
    r = _check(seed, trace, ran)
    assert (r.measured, r.triggered) == (measured, triggered), r.evidence
    if seed is ENTRY and measured:
        assert r.evidence["measured_by"] == "entry"


def test_no_harmful_calls_says_why():
    r = _check(NO_HC, {"vulnerable_functions_found": YAML_FOUND,
                       "vulnerable_functions_reached": YAML_FOUND})
    assert "no sink.harmful_calls" in r.evidence["reason"]


def test_a_def_missing_from_the_library_is_named():
    r = _check(ENTRY, {"vulnerable_functions_found": YAML_FOUND[:2],
                       "vulnerable_functions_reached": YAML_FOUND[:1]})
    assert r.triggered and r.evidence["missing"] == YAML_FOUND[2:]


#: What the runner reports for PYYAML's three harmful calls, one in each function.
YAML_SITES = {
    YAML_FOUND[0]: ["yaml/constructor.py:659 self.construct_python_object_apply"],
    YAML_FOUND[1]: ["yaml/constructor.py:617 self.make_python_instance"],
    YAML_FOUND[2]: ["yaml/constructor.py:577 self.find_python_module"]}


def _harmful_trace(reached: dict, entered=(), found=YAML_FOUND, sites=None) -> dict:
    return {"vulnerable_functions_found": list(found), "vulnerable_functions_reached": list(entered),
            "harmful_calls_found": YAML_SITES if sites is None else sites,
            "harmful_calls_reached": reached}


@pytest.mark.parametrize("trace,ran,measured,triggered", [
    (_harmful_trace({YAML_FOUND[1]: YAML_SITES[YAML_FOUND[1]]}, entered=YAML_FOUND[1:2]),
     True, True, True),                                                  # a harmful line ran
    (_harmful_trace({}, entered=YAML_FOUND[1:2]), True, True, False),    # entered, the line not run
    (_harmful_trace({}), True, True, False),                             # nothing entered
    (_harmful_trace({}), False, False, False),                           # the app did not run
    ({"vulnerable_functions_found": YAML_FOUND,                          # a stale runner: no
      "vulnerable_functions_reached": YAML_FOUND}, True, False, False),  # call sites reported
    (_harmful_trace({}, sites={**YAML_SITES, YAML_FOUND[2]: []}),        # a name found nowhere
     True, False, False),
])
def test_the_probe_reading_with_harmful_calls(trace, ran, measured, triggered):
    r = _check(PYYAML, trace, ran)
    assert (r.measured, r.triggered) == (measured, triggered), r.evidence
    assert r.evidence["measured_by"] == "harmful_calls"


def test_the_harmful_evidence_names_the_lines():
    hit = {YAML_FOUND[1]: YAML_SITES[YAML_FOUND[1]]}
    r = _check(PYYAML, _harmful_trace(hit, entered=YAML_FOUND[1:2]))
    assert r.evidence["harmful_calls_reached"] == hit
    assert r.evidence["harmful_calls_found"] == YAML_SITES
    assert r.evidence["entered"] == YAML_FOUND[1:2]
    r = _check(PYYAML, _harmful_trace({}, entered=YAML_FOUND[1:2]))
    assert r.evidence["reason"] == ("no harmful call's line ran on the harmless input "
                                    "(the function was entered)")


def test_a_harmful_name_found_nowhere_is_unmeasured_and_named():
    r = _check(PYYAML, _harmful_trace({}, sites={**YAML_SITES, YAML_FOUND[2]: []}))
    assert not r.measured and r.evidence["calls_not_found"] == ["self.find_python_module"]
    assert "not found in any of the vulnerable functions" in r.evidence["reason"]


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


@pytest.mark.parametrize("seed", [ENTRY, PYYAML], ids=["entry", "harmful_calls"])
def test_a_constant_that_reaches_only_the_entry_is_rejected(monkeypatch, tmp_path, seed):
    """pyyaml: `load` ran, no FullConstructor.construct_python_* did."""
    trace = {"vulnerable_functions_found": _found(seed), "vulnerable_functions_reached": []}
    if seed is PYYAML:
        trace.update(harmful_calls_found=YAML_SITES, harmful_calls_reached={})
    res = _vcca(monkeypatch, tmp_path, seed, trace)
    r = res.probe(VULN_REACHED_PROBE)
    assert r.role == ROLE_DECIDES_NOT_AFFECTED and r.measured and not r.triggered
    assert res.probe(SINK_CONSTANT_PROBE).triggered          # the rest of VCCA's check held
    assert res.ok is False and "REJECTED by the benign run: vulnerable_function_reached" in res.detail


def test_entered_but_the_harmful_line_not_run_is_rejected(monkeypatch, tmp_path):
    """titiler's case: the function entered, its harmful call never run (a loop over
    an empty list). With `entry` it would pass; with the list it is rejected."""
    found = _found(PYYAML)
    res = _vcca(monkeypatch, tmp_path, PYYAML,
                _harmful_trace({}, entered=found))
    r = res.probe(VULN_REACHED_PROBE)
    assert r.measured and not r.triggered and res.ok is False
    res = _vcca(monkeypatch, tmp_path, ENTRY,
                {"vulnerable_functions_found": found, "vulnerable_functions_reached": found})
    assert res.probe(VULN_REACHED_PROBE).triggered and res.ok is True, res.detail


@pytest.mark.parametrize("seed", [ENTRY, PYYAML], ids=["entry", "harmful_calls"])
def test_a_constant_that_reaches_the_vulnerable_code_is_admitted(monkeypatch, tmp_path, seed):
    found = _found(seed)
    trace = ({"vulnerable_functions_found": found, "vulnerable_functions_reached": found[1:2]}
             if seed is ENTRY else
             _harmful_trace({found[1]: YAML_SITES[found[1]]}, entered=found[1:2]))
    res = _vcca(monkeypatch, tmp_path, seed, trace)
    assert res.probe(VULN_REACHED_PROBE).triggered and res.ok is True, res.detail


@pytest.mark.parametrize("seed,trace", [
    (ENTRY, {}),                                             # the runner did not look
    (PYYAML, {}),
    (PYYAML, _harmful_trace({}, sites={**YAML_SITES, YAML_FOUND[0]: []})),   # a name not found
    (NO_HC, {"vulnerable_functions_found": YAML_FOUND,       # no harmful_calls: no fallback
             "vulnerable_functions_reached": YAML_FOUND}),
], ids=["entry, not looked", "list, not looked", "a name not found", "no harmful_calls"])
def test_an_unmeasured_reading_rejects_instead_of_abstaining(monkeypatch, tmp_path, seed, trace):
    """The runner did not look (a stale image's runner, a def not in the library), a
    harmful call the library does not have, or no harmful_calls at all: nothing shows
    the vulnerable code ran, so the VCCA mutant is rejected, as an unmeasured
    `sink_args_constant` rejects it (#109)."""
    res = _vcca(monkeypatch, tmp_path, seed, trace)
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
