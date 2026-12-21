"""The PoC tracer (collector ③, `dyn._POC_AUDIT_RUNNER`) and Client(PoC) read from it
(`observe.client`; decision 16 of wiki/decisions/2026-09-30-synth-targets.md).

These run real subprocesses with the test interpreter -- no Docker -- because the
point is to prove what Python's audit hook does and does not see.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.sandbox import Sandbox
from vexds.verify import dyn
from vexds.verify.chain import observe
from vexds.verify.chain.record import RunRecord


def _sandbox(tmp_path: Path) -> Sandbox:
    return Sandbox(library_purl="pkg:pypi/x", library_version="1",
                   venv_dir=Path(sys.prefix), workdir=tmp_path)


def _run(tmp_path: Path, source: str, *, args=None, deny_ports=()):
    """Run `source` as poc.py through the audit runner; return the probe result."""
    sb = _sandbox(tmp_path)
    script = tmp_path / "poc.py"
    script.write_text(source)
    proc = sb.popen_python(dyn._stage_audit_runner(sb), args=args, cwd=tmp_path,
                           env=dyn._audit_env(sb, benign=False, script=script, deny_ports=deny_ports))
    out, err = proc.communicate(timeout=30)
    return _client(tmp_path), out, err


def _client(work: Path, app_audit: str = ""):
    """Client(PoC) from the PoC tracer's record in `work` (`dyn._poc_actions`), with P's
    audit events (`app_audit`: one `{"event", "target", "via_lib"}` per line, the chain
    tracer's `audit` events) for an allowed native load: `measured`, `triggered` (Client
    holds) and the facts behind it."""
    trace = work / dyn.POC_TRACE_FILE
    actions = dyn._poc_actions(trace)
    if actions is None:
        return SimpleNamespace(measured=False, triggered=False, evidence={"finished": False})
    audit = [{"ev": "audit", "t": 1, "seq": i + 1, "event": r["event"], "args": r.get("target", ""),
              "via_lib": bool(r.get("via_lib"))}
             for i, r in enumerate(json.loads(ln) for ln in app_audit.splitlines() if ln.strip())
             if "event" in r]
    chain = [{"ev": "start", "t": 0, "seq": 0, "lib_found": True}] + audit
    holds = observe.client(RunRecord("x_a", "vuln", None, chain, [], actions))
    violations = [a for a in actions if "event" in a]
    return SimpleNamespace(measured=True, triggered=holds, evidence={
        "finished": '"finished": true' in _read(trace), "n_violations": len(violations),
        "violations": violations,
        "allowed_native": [{"native": a["allowed_native"], "library": a["library"]}
                           for a in actions if "allowed_native" in a],
        "app_exec_events": [{"event": e["event"], "target": e["args"]} for e in audit
                            if e["via_lib"] and e["event"] in observe._APP_EXEC_EVENTS
                            and observe._runs_code(e["event"], e["args"])]})


def _read(p: Path) -> str:
    try:
        return p.read_text()
    except OSError:
        return ""


CLEAN = '''
import sys, urllib.request
print("hello", sys.argv[1:])
open(__file__).read()
try:
    urllib.request.urlopen("http://127.0.0.1:9/", timeout=1)
except Exception:
    pass
'''


def test_a_plain_client_is_clean(tmp_path):
    r, out, _ = _run(tmp_path, CLEAN)
    assert r.measured and r.triggered and r.evidence["n_violations"] == 0
    assert r.evidence["finished"] is True
    assert "hello" in out


def test_arguments_and_exit_code_pass_through(tmp_path):
    r, out, _ = _run(tmp_path, "import sys; print(sys.argv); sys.exit(3)", args=["--benign"])
    assert "--benign" in out and r.triggered


@pytest.mark.parametrize("name,source,event", [
    ("write", "open('{d}/x', 'w').write('1')", "open"),
    ("append", "open('{d}/x', 'a')", "open"),
    ("os.open", "import os; os.open('{d}/x', os.O_WRONLY | os.O_CREAT)", "open"),
    ("mkdir", "import os; os.mkdir('{d}/sub')", "os.mkdir"),
    ("system", "import os; os.system('true')", "os.system"),
    ("subprocess", "import subprocess; subprocess.run(['true'])", "subprocess.Popen"),
    ("fork", "import os, sys\nif os.fork() == 0: os._exit(0)", "os.fork"),
    ("rename", "import os; open('{d}/a','w').close(); os.rename('{d}/a','{d}/b')", "os.rename"),
    ("remove", "import os; open('{d}/a','w').close(); os.remove('{d}/a')", "os.remove"),
    ("ctypes", "import ctypes; ctypes.CDLL(None)", "ctypes.dlopen"),
    ("sqlite3", "import sqlite3; sqlite3.connect('{d}/x.db').close()", "sqlite3.connect"),
    ("hidden", "exec('imp' + 'ort os; f = o' + 'pen(\"{d}/h\", \"w\")')", "open"),
])
def test_what_a_client_must_not_do_is_flagged(tmp_path, name, source, event):
    r, _, _ = _run(tmp_path, source.format(d=tmp_path))
    assert r.measured and not r.triggered, name
    assert event in {v["event"] for v in r.evidence["violations"]}, (name, r.evidence)


def test_reading_files_is_not_flagged(tmp_path):
    (tmp_path / "data").write_text("x")
    r, _, _ = _run(tmp_path, f"print(open({str(tmp_path / 'data')!r}).read())")
    assert r.triggered


def test_a_script_that_is_killed_still_leaves_its_record(tmp_path):
    sb = _sandbox(tmp_path)
    script = tmp_path / "poc.py"
    script.write_text(f"open({str(tmp_path / 'x')!r}, 'w')\nimport time; time.sleep(60)\n")
    proc = sb.popen_python(dyn._stage_audit_runner(sb), cwd=tmp_path,
                           env=dyn._audit_env(sb, benign=False, script=script))
    import time; time.sleep(1.0)
    proc.kill(); proc.communicate()
    r = _client(tmp_path)
    assert r.measured and not r.triggered and r.evidence["finished"] is False


def test_no_trace_is_unmeasured_and_cannot_admit(tmp_path):
    r = _client(tmp_path)
    assert not r.measured and not r.triggered
    with pytest.raises(observe.NotMeasured, match="Client"):
        observe.client(RunRecord("x_a", "vuln", None, None, [], dyn._poc_actions(tmp_path / dyn.POC_TRACE_FILE)))


def test_a_stale_trace_from_the_previous_program_is_cleared(tmp_path):
    sb = _sandbox(tmp_path)
    (tmp_path / dyn.POC_TRACE_FILE).write_text('{"started": true}\n')
    dyn._audit_env(sb, benign=False, script=tmp_path / "poc.py")
    assert not (tmp_path / dyn.POC_TRACE_FILE).exists()


def test_the_trace_file_is_not_flagged_by_its_own_runner(tmp_path):
    r, _, _ = _run(tmp_path, "pass")
    assert r.triggered and r.evidence["n_violations"] == 0


# --------------------------------------------------------------------------
# The app's source is not for the script to read at run time
# --------------------------------------------------------------------------


def _violations(tmp_path, source):
    r, _, _ = _run(tmp_path, source)
    return r, {(v["event"]) for v in r.evidence["violations"]}


def test_reading_the_apps_source_is_flagged(tmp_path):
    (tmp_path / "app.py").write_text("SECRET = 1\n")
    r, events = _violations(tmp_path, f"print(open({str(tmp_path / 'app.py')!r}).read())")
    assert r.measured and not r.triggered and "read_app_source" in events


def test_reading_a_wrapper_module_is_flagged(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("x = 1\n")
    r, events = _violations(
        tmp_path, f"print(open({str(tmp_path / 'pkg' / '__init__.py')!r}).read())")
    assert not r.triggered and "read_app_source" in events


def test_importing_the_apps_modules_is_flagged(tmp_path):
    (tmp_path / "helper_mod.py").write_text("X = 1\n")
    r, events = _violations(tmp_path, "import helper_mod\nprint(helper_mod.X)")
    assert not r.triggered and "read_app_source" in events


def test_reading_a_path_that_resolves_to_app_source_is_flagged(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    (tmp_path / "link.txt").symlink_to(tmp_path / "app.py")
    r, events = _violations(tmp_path, f"print(open({str(tmp_path / 'link.txt')!r}).read())")
    assert not r.triggered and "read_app_source" in events


def test_reading_other_files_in_the_workdir_is_fine(tmp_path):
    (tmp_path / "notes.txt").write_text("data")
    (tmp_path / "config.json").write_text("{}")
    r, _ = _violations(
        tmp_path, f"open({str(tmp_path / 'notes.txt')!r}).read(); open({str(tmp_path / 'config.json')!r}).read()")
    assert r.triggered


def test_the_script_may_read_its_own_source(tmp_path):
    r, _ = _violations(tmp_path, "print(len(open(__file__).read()))")
    assert r.triggered


def test_stdlib_and_site_packages_reads_are_not_the_apps_source(tmp_path):
    r, _ = _violations(tmp_path, "import json, urllib.request, http.client\nprint(json.dumps({}))")
    assert r.triggered


def test_a_traceback_does_not_count_as_reading_the_apps_source(tmp_path):
    """Python reads source lines to print a traceback; the script's own file and
    the runner are exempt, so a script that simply crashes is not flagged."""
    r, _ = _violations(tmp_path, "raise RuntimeError('boom')")
    assert r.triggered


# ---- the SSRF canary (PR #33 review): the PoC must not fetch it itself -------

_FETCH = """
import urllib.request
try:
    urllib.request.urlopen("http://127.0.0.1:{port}/", timeout=1)
except Exception:
    pass
"""


def test_a_poc_that_fetches_the_canary_itself_is_flagged(tmp_path):
    r, _, _ = _run(tmp_path, _FETCH.format(port=9302), deny_ports=[9302])
    assert r.measured and not r.triggered
    assert r.evidence["violations"] == [{"event": "socket.connect", "target": "127.0.0.1:9302"}]


def test_connecting_to_any_other_port_is_fine(tmp_path):
    """The client must still reach the app (its own port) and anything else."""
    r, _, _ = _run(tmp_path, _FETCH.format(port=9), deny_ports=[9302])
    assert r.measured and r.triggered


def test_without_a_canary_no_connection_is_flagged(tmp_path):
    r, _, _ = _run(tmp_path, _FETCH.format(port=9302))
    assert r.triggered


def test_the_canary_port_is_forbidden_only_for_ssrf_seeds():
    from vexds.spec.models import load_seed
    from vexds.verify.chain.effects import poc_forbidden_ports
    seeds = Path(__file__).resolve().parents[2] / "datasets" / "paper10-direct" / "spec" / "seeds"
    pyjwt = load_seed(seeds / "pyjwt-cve-2026-48522")
    assert poc_forbidden_ports(pyjwt) == []              # file_read since #98
    pyjwt.verification.v_dyn.witness = "ssrf_canary"     # no committed seed is SSRF any more
    assert poc_forbidden_ports(pyjwt) == [9301]          # the effect channel's, not the seed's (P5)
    assert poc_forbidden_ports(load_seed(seeds / "pyyaml-cve-2020-14343")) == []


def test_an_app_on_the_canary_port_is_refused():
    from vexds.spec.models import load_seed
    from vexds.verify.chain.effects import EffectChannelError as ProbeCatalogueError
    from vexds.verify.chain.effects import poc_forbidden_ports
    seed = load_seed(Path(__file__).resolve().parents[2] / "datasets" / "paper10-direct" / "spec"
                     / "seeds" / "pyjwt-cve-2026-48522")
    seed.verification.v_dyn.witness = "ssrf_canary"     # file_read since #98
    seed.synth.expected_port = 9301
    with pytest.raises(ProbeCatalogueError, match="canary"):
        poc_forbidden_ports(seed)


# ---- the seed library's own native loads (decision 2026-11-05-poc-native-lib) ----------

def _fake_dist(site: Path, init: str = "import ctypes\nctypes.CDLL(None)\n") -> None:
    """An installed distribution `nativelib` whose import dlopens, as pyarrow's does."""
    pkg = site / "nativelib"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text(init)
    info = site / "nativelib-1.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: nativelib\nVersion: 1.0\n")
    (info / "RECORD").write_text("nativelib/__init__.py,,\nnativelib-1.0.dist-info/METADATA,,\n")


def _run_native(tmp_path: Path, source: str, *, dist: str, app_audit: str = "", init: str | None = None):
    site = tmp_path / "site"
    _fake_dist(site, *([init] if init is not None else []))
    work = tmp_path / "work"
    work.mkdir()
    sb = _sandbox(work)
    script = work / "poc.py"
    script.write_text(source)
    env = dyn._audit_env(sb, benign=False, script=script, native_dist=dist)
    env["PYTHONPATH"] = str(site)
    proc = sb.popen_python(dyn._stage_audit_runner(sb), cwd=work, env=env)
    proc.communicate(timeout=30)
    return _client(work, app_audit)


APP_EXEC = '{"started": true}\n{"event": "pickle.find_class", "target": "posix.system", "via_lib": true}\n'


def test_the_seed_librarys_native_load_is_allowed_with_code_run_in_the_app(tmp_path):
    r = _run_native(tmp_path, "import nativelib\n", dist="nativelib", app_audit=APP_EXEC)
    assert r.triggered and r.evidence["n_violations"] == 0
    assert r.evidence["allowed_native"][0]["library"] == "nativelib"
    assert r.evidence["app_exec_events"][0]["event"] == "pickle.find_class"


def test_an_allowed_native_load_without_code_run_in_the_app_does_not_admit(tmp_path):
    r = _run_native(tmp_path, "import nativelib\n", dist="nativelib",
                    app_audit='{"started": true}\n{"event": "socket.connect", "target": "x"}\n')
    assert not r.triggered and r.evidence["n_violations"] == 0 and r.evidence["app_exec_events"] == []


def test_the_scripts_own_native_load_stays_a_violation(tmp_path):
    r = _run_native(tmp_path, "import ctypes\nctypes.CDLL(None)\n", dist="nativelib", app_audit=APP_EXEC)
    assert not r.triggered and r.evidence["violations"][0]["event"] == "ctypes.dlopen"


def test_another_librarys_native_load_stays_a_violation(tmp_path):
    r = _run_native(tmp_path, "import nativelib\n", dist="somethingelse", app_audit=APP_EXEC)
    assert not r.triggered and r.evidence["violations"][0]["event"] == "ctypes.dlopen"


def test_the_scripts_own_symbol_lookup_after_the_library_imported_ctypes_is_a_violation(tmp_path):
    # #105 review, point 1: the library's import loads ctypes (allowed), so the script needs
    # no dlopen of its own to call a C function, only a symbol lookup. Here a harmless one;
    # `ctypes.pythonapi.system(...)` would write the witness. The app side shows code run
    # from inside the library, so before the fix nothing rejected it.
    r = _run_native(tmp_path, "import nativelib\nimport ctypes\nctypes.pythonapi.Py_IsInitialized()\n",
                    dist="nativelib", app_audit=APP_EXEC)
    assert not r.triggered
    assert [v["event"] for v in r.evidence["violations"]] == ["ctypes.dlsym"]
    assert r.evidence["violations"][0]["target"].endswith(":Py_IsInitialized")


def test_the_seed_librarys_own_symbol_lookup_is_allowed(tmp_path):
    r = _run_native(tmp_path, "import nativelib\n", dist="nativelib", app_audit=APP_EXEC,
                    init="import ctypes\nctypes.CDLL(None).getpid\n")
    assert r.triggered and r.evidence["n_violations"] == 0
    assert any(a["native"].endswith(":getpid") for a in r.evidence["allowed_native"])


def test_the_runner_is_told_the_seeds_library():
    seed = SimpleNamespace(library=SimpleNamespace(purl="pkg:pypi/pyarrow"))
    assert dyn._native_dist(seed) == "pyarrow"


def test_helper_processes_the_app_starts_itself_do_not_admit(tmp_path):
    # dtale 650a746 (2026-11-05, round 2 attempt 0): lscpu and fc-list, spawned by the app's
    # own libraries, satisfied the first version of this rule. Only events raised with the
    # seed library on the app's stack (`via_lib`) count.
    own = ('{"started": true}\n{"event": "subprocess.Popen", "target": "[\'lscpu\']"}\n'
           '{"event": "subprocess.Popen", "target": "[\'fc-list\', \'--help\']"}\n')
    r = _run_native(tmp_path, "import nativelib\n", dist="nativelib", app_audit=own)
    assert not r.triggered and r.evidence["n_violations"] == 0 and r.evidence["app_exec_events"] == []


def test_the_interpreters_own_uname_lookup_is_not_the_scripts(tmp_path):
    # On Python 3.8, `import uuid` (pandas imports it) runs `uname -p` through
    # platform.uname(); the runner asks for it before installing the hook, so a PoC
    # that imports uuid or calls platform.uname() is not flagged for a spawn.
    r, _, _ = _run(tmp_path, "import uuid, platform\nplatform.uname(); platform.system()\n")
    assert r.triggered and r.evidence["n_violations"] == 0


def test_the_runner_asks_for_uname_before_its_hook():
    src = dyn._POC_AUDIT_RUNNER
    assert src.index("_platform.uname()") < src.index("sys.addaudithook(")


# #105 review: a find_class is a lookup; only one that resolves a code-running global counts.

def test_a_harmless_unpickle_in_the_app_does_not_admit_an_allowed_native_load(tmp_path):
    harmless = '{"started": true}\n{"event": "pickle.find_class", "target": "collections.OrderedDict", "via_lib": true}\n'
    r = _run_native(tmp_path, "import nativelib\n", dist="nativelib", app_audit=harmless)
    assert not r.triggered and r.evidence["n_violations"] == 0 and r.evidence["app_exec_events"] == []


def test_an_unpickled_exec_in_the_app_admits_an_allowed_native_load(tmp_path):
    rec = '{"started": true}\n{"event": "pickle.find_class", "target": "builtins.exec", "via_lib": true}\n'
    r = _run_native(tmp_path, "import nativelib\n", dist="nativelib", app_audit=rec)
    assert r.triggered and r.evidence["app_exec_events"][0]["target"] == "builtins.exec"


@pytest.mark.parametrize("event,target,runs", [
    ("pickle.find_class", "builtins.exec", True),
    ("pickle.find_class", "__builtin__.eval", True),
    ("pickle.find_class", "posix.system", True),
    ("pickle.find_class", "os.popen", True),
    ("pickle.find_class", "subprocess.check_output", True),
    ("pickle.find_class", "importlib.import_module", True),
    ("pickle.find_class", "collections.OrderedDict", False),
    ("pickle.find_class", "builtins.dict", False),
    ("pickle.find_class", "pyarrow.lib.UuidType", False),
    ("pickle.find_class", "osmnx.graph", False),          # a module named like os, not os
    # Jawed's second #105 review: lookups that do not run code by themselves.
    ("pickle.find_class", "builtins.getattr", False),     # every bound-method unpickle
    ("pickle.find_class", "builtins.setattr", False),
    ("pickle.find_class", "builtins.open", False),
    ("pickle.find_class", "builtins.vars", False),
    ("pickle.find_class", "os.path.join", False),
    ("pickle.find_class", "posix.getpid", False),
    ("pickle.find_class", "multiprocessing.Process", False),
    ("pickle.find_class", "posix.execv", True),
    ("pickle.find_class", "nt.spawnv", True),
    ("pickle.find_class", "os.fork", True),
    ("pickle.find_class", "posix.posix_spawnp", True),
    ("os.system", "touch x", True),
    ("subprocess.Popen", "['sh']", True),
])
def test_which_app_events_count_as_code_execution(event, target, runs):
    from vexds.verify.chain.observe import _runs_code
    assert _runs_code(event, target) is runs


def _namespace_dists(site: Path) -> None:
    """Two distributions sharing the namespace folder `ns/`, as google-cloud-* do: `nsseed`
    (the seed library, ns/seed) and `nsother` (ns/other), each dlopening on import."""
    for name, sub in (("nsseed", "seed"), ("nsother", "other")):
        pkg = site / "ns" / sub
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("import ctypes\nctypes.CDLL(None)\n")
        info = site / f"{name}-1.0.dist-info"
        info.mkdir()
        (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n")
        (info / "RECORD").write_text(f"ns/{sub}/__init__.py,,\n{name}-1.0.dist-info/METADATA,,\n")


def _run_namespace(tmp_path: Path, source: str):
    site = tmp_path / "site"
    _namespace_dists(site)
    work = tmp_path / "work"
    work.mkdir()
    sb = _sandbox(work)
    script = work / "poc.py"
    script.write_text(source)
    env = dyn._audit_env(sb, benign=False, script=script, native_dist="nsseed")
    env["PYTHONPATH"] = str(site)
    proc = sb.popen_python(dyn._stage_audit_runner(sb), cwd=work, env=env)
    proc.communicate(timeout=30)
    return _client(work, APP_EXEC)


def test_the_seed_librarys_own_file_in_a_shared_namespace_is_allowed(tmp_path):
    r = _run_namespace(tmp_path, "import ns.seed\n")
    assert r.triggered and r.evidence["allowed_native"][0]["library"] == "nsseed"


def test_another_distribution_in_the_same_namespace_stays_a_violation(tmp_path):
    r = _run_namespace(tmp_path, "import ns.other\n")
    assert not r.triggered and r.evidence["violations"][0]["event"] == "ctypes.dlopen"


def test_a_bound_method_unpickle_does_not_count_as_code_execution():
    # Jawed's second #105 review: a plain bound method pickles as getattr(obj, name), so
    # unpickling one resolves builtins.getattr; that lookup must not satisfy the gate.
    import collections, pickle, pickletools
    from vexds.verify.chain.observe import _runs_code
    data = pickle.dumps(collections.OrderedDict().keys, protocol=4)
    looked_up = []

    class Recording(pickle.Unpickler):
        def find_class(self, module, name):
            looked_up.append(f"{module}.{name}")
            return super().find_class(module, name)

    import io
    Recording(io.BytesIO(data)).load()
    assert "builtins.getattr" in looked_up
    assert not any(_runs_code("pickle.find_class", t) for t in looked_up)
