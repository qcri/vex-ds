"""The chain tracer (src/vexds/verify/chain/tracer.py, collector 1 of
wiki/decisions/2026-12-21-vdyn-chain-observations.md).

The tracer runs inside the program's own interpreter, so each test runs a fixture app through it
in a subprocess, under every Python 3.8 to 3.13 found (`uv python find`, else `python3.X` on PATH,
else the running interpreter for its own version; missing ones are skipped), and reads `_vexds_chain.jsonl`. The fixture library `chainlib` lives in a directory
named site-packages (tests/fixtures/chain_tracer/), where the tracer looks for Lib's files.
"""

from __future__ import annotations

import ast
import functools
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from vexds.verify.chain import tracer as T

ROOT = Path(__file__).resolve().parents[2]
TRACER = ROOT / "src" / "vexds" / "verify" / "chain" / "tracer.py"
FIX = ROOT / "tests" / "fixtures" / "chain_tracer"
SITE = FIX / "site-packages"
APPS = FIX / "apps"
CORE = str((SITE / "chainlib" / "core.py").resolve())
VERSIONS = ["3.8", "3.9", "3.10", "3.11", "3.12", "3.13"]


def _is_version(path: str | None, version: str) -> bool:
    if not path:
        return False
    try:
        ver = subprocess.run([path, "-c", "import sys; print('%d.%d' % sys.version_info[:2])"],
                             capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return False
    return ver.returncode == 0 and ver.stdout.strip() == version


def _uv_python(version: str) -> str | None:
    uv = shutil.which("uv")
    if uv is None:
        return None
    try:
        found = subprocess.run([uv, "python", "find", "--no-project", version],
                               capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return found.stdout.strip() if found.returncode == 0 else None


@functools.lru_cache(maxsize=None)
def _python(version: str) -> str | None:
    """An interpreter of `version`: uv's, else `python3.X` on PATH, else this one when it is
    that version (Catherine's #189 review, point 9: without uv every version skipped, the
    running one included)."""
    current = "%d.%d" % sys.version_info[:2]
    for path in (_uv_python(version), shutil.which(f"python{version}"),
                 sys.executable if version == current else None):
        if _is_version(path, version):
            return path
    return None


@pytest.fixture(params=VERSIONS)
def py(request) -> str:
    path = _python(request.param)
    if path is None:
        pytest.skip(f"no Python {request.param} (uv, python{request.param} on PATH, or this one)")
    return path


def test_the_running_python_is_always_one_of_the_versions(monkeypatch):
    """Without uv and with nothing on PATH, the interpreter running the tests still runs its
    own version's tracer tests."""
    monkeypatch.setenv("PATH", "")
    _python.cache_clear()
    try:
        current = "%d.%d" % sys.version_info[:2]
        if current in VERSIONS:
            assert _python(current) == sys.executable
        other = next(v for v in VERSIONS if v != current)
        assert _python(other) is None
    finally:
        _python.cache_clear()


class Run:
    def __init__(self, proc, events, work):
        self.proc, self.events, self.work = proc, events, work

    def of(self, ev, **match):
        return [e for e in self.events if e["ev"] == ev
                and all(e.get(k) == v for k, v in match.items())]

    def first(self, ev, **match):
        """The earliest of the matching events (a watched line is written at every hit: a
        `with` line is hit again when the block exits, from 3.10)."""
        found = self.of(ev, **match)
        assert found, (ev, match, self.proc.stderr)
        return min(found, key=lambda e: (e["t"], e["seq"]))

    def one(self, ev, **match):
        found = self.of(ev, **match)
        assert len(found) == 1, (ev, match, found, self.proc.stderr)
        return found[0]


def run_app(py, tmp_path, app, *args, fq="chainlib.entry", class_ctor=False,
            root=(("chainlib/core.py", "_read"),), sink=("open",), sites=None,
            caps=None, lib_top="chainlib", extra=None, cmd=None, sink_in=None) -> Run:
    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    shutil.copy(TRACER, work / "tracer.py")
    shutil.copy(APPS / app, work / app)
    (work / "data.txt").write_text("hello\nworld\n")
    out = work / "_vexds_chain.jsonl"
    cfg = {"out": str(out), "lib_top": lib_top,
           "entry": {"fq_call": fq, "class_ctor": class_ctor},
           "root_cause": [{"file": f, "function": q} for f, q in root],
           "sink": sink if sink == "entry" else {
               "functions": [{"file": f, "function": q} for f, q in (sink_in if sink_in is not None else root)],
               "calls": list(sink)},
           "site_files": [str(work / app)] if sites is None else list(sites),
           "caps": caps or {"calls_per_function": 50, "repr_chars": 300}}
    cfg.update(extra or {})
    (work / "_vexds_chain.json").write_text(json.dumps(cfg))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "VIRTUAL_ENV"))}
    env.update(PYTHONPATH=str(SITE), PYTHONDONTWRITEBYTECODE="1",
               VEXDS_CHAIN_CONFIG=str(work / "_vexds_chain.json"))
    argv = cmd if cmd is not None else ["tracer.py", app, *args]
    proc = subprocess.run([py, *argv], cwd=work, env=env, capture_output=True, text=True,
                          timeout=120)
    events = ([json.loads(line) for line in out.read_text().splitlines()]
              if out.exists() else [])
    return Run(proc, events, work)


def _well_formed(run: Run) -> None:
    by_pid: dict[int, list[dict]] = {}
    for e in run.events:
        assert {"ev", "seq", "t", "pid"} <= set(e), e
        by_pid.setdefault(e["pid"], []).append(e)
    for evs in by_pid.values():
        assert [e["seq"] for e in evs] == list(range(len(evs)))
        assert [e["t"] for e in evs] == sorted(e["t"] for e in evs)


# ---- the chain ---------------------------------------------------------------------------------

def test_function_entry_decorated_root_cause_and_sink(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "entry", "data.txt")
    assert r.proc.returncode == 0, r.proc.stderr
    _well_formed(r)
    start = r.one("start")
    assert start["lib_found"] is True
    assert r.one("resolve", role="entry")["found"] is True
    assert r.one("resolve", role="root_cause") == {**r.one("resolve", role="root_cause"),
                                                    "found": True, "file": CORE, "line": 18}
    assert r.one("resolve", role="sink")["line"] == 19
    entry = r.one("call", role="entry")
    rc = r.one("call", role="root_cause")
    sink = r.first("line", role="sink")
    assert entry["args"] == {"path": "'data.txt'", "mode": "'r'"}
    assert rc["args"] == {"path": "'data.txt'"}
    assert (sink["file"], sink["line"], sink["callee"], sink["fn"]) == (CORE, 19, "open", "_read")
    rc_ret = r.one("return", role="root_cause")
    entry_ret = r.one("return", role="entry")
    assert entry["seq"] < rc["seq"] < sink["seq"] < rc_ret["seq"] < entry_ret["seq"]
    assert rc_ret["id"] == rc["id"] and entry_ret["id"] == entry["id"]
    assert entry_ret["result"] == "'hello\\nworld\\n'"
    assert r.of("end")


def test_backend_by_version(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "entry", "data.txt")
    start = r.one("start")
    major, minor = (int(x) for x in start["py"].split(".")[:2])
    assert start["backend"] == ("monitoring" if (major, minor) >= (3, 12) else "settrace")


def test_inherited_constructor_through_a_reexport(py, tmp_path):
    # api_c is the class chainlib.Template (re-exported from chainlib.core); its constructor is
    # Base.__init__, which counts only when the instance is a Template.
    r = run_app(py, tmp_path, "app_chain.py", "ctor", fq="chainlib.Template", class_ctor=True,
                root=(("chainlib/core.py", "render_source"),), sink=("_shell.run",))
    assert r.proc.returncode == 0, r.proc.stderr
    res = r.one("resolve", role="entry")
    assert res["found"] and res["kind"] == "constructor"
    assert res["target"] == "chainlib.core.Base.__init__"
    assert res["owner"] == "chainlib.core.Template"
    assert "note" not in res
    call = r.one("call", role="entry")
    assert call["args"] == {"source": "'tpl'"}
    assert r.first("line", role="sink")["callee"] == "_shell.run"
    assert r.one("call", role="root_cause")["seq"] > call["seq"]


def test_own_constructor(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "own_ctor", fq="chainlib.Loader", class_ctor=True)
    res = r.one("resolve", role="entry")
    assert res["found"] and res["target"] == "chainlib.core.Loader.__init__" and "owner" not in res
    assert r.one("call", role="entry")["args"] == {"text": "'text'"}


def test_class_ctor_flag_mismatch_is_noted(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "own_ctor", fq="chainlib.Loader", class_ctor=False)
    assert "class_ctor is false" in r.one("resolve", role="entry")["note"]


def test_star_reexport(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "star", fq="chainlib.starred", root=())
    assert r.one("resolve", role="entry")["target"] == "chainlib.star.starred"
    assert r.one("call", role="entry")["args"] == {"x": "2"}
    assert r.one("return", role="entry")["result"] == "4"


def test_lazy_entry_resolved_at_run_time(py, tmp_path):
    # chainlib.lazy_entry exists only through the package's __getattr__: no static binding.
    r = run_app(py, tmp_path, "app_chain.py", "lazy", fq="chainlib.lazy_entry", root=())
    assert r.proc.returncode == 0, r.proc.stderr
    first, second = r.of("resolve", role="entry")
    assert first["found"] is False and first["pending"] is True
    assert second["found"] is True and second["how"] == "runtime"
    assert second["file"].endswith("chainlib/_lazy.py")
    call = r.one("call", role="entry")
    assert call["args"] == {"x": "1"} and call["seq"] > second["seq"]


def test_an_entry_bound_at_run_time_is_traced_from_its_first_call(py, tmp_path):
    """`safe_load = _inst.load` (Catherine's #189 review, point 2): no def is named
    safe_load, so it resolves at run time. It resolves once the object is at
    fq_call when Lib's code starts or its module's body ends, whatever the called code's name, so no call is
    missed; on 3.12+ resolving restarts the DISABLEd events."""
    r = run_app(py, tmp_path, "app_chain.py", "alias", fq="chainlib.aliased.safe_load", root=())
    assert r.proc.returncode == 0, r.proc.stderr
    first, second = r.of("resolve", role="entry")
    assert first["found"] is False and first["pending"] is True
    assert second["found"] is True and second["how"] == "runtime"
    assert second["target"] == "_Loader.load" and second["file"].endswith("chainlib/aliased.py")
    calls = r.of("call", role="entry")
    assert [c["args"] for c in calls] == [{"x": "1"}, {"x": "2"}, {"x": "3"}]
    assert calls[0]["seq"] > second["seq"]


def test_an_entry_bound_to_another_distributions_function_is_traced(py, tmp_path):
    """While an entry point is pending only Lib's code is looked at, but the object may be
    defined elsewhere: it is found when Lib's module body ends, before its first call."""
    r = run_app(py, tmp_path, "app_chain.py", "outside", fq="chainlib.reexport.outside", root=())
    assert r.proc.returncode == 0, r.proc.stderr
    assert r.of("resolve", role="entry")[-1]["target"] == "helper"
    assert [c["args"] for c in r.of("call", role="entry")] == [{"x": "1"}, {"x": "2"}]


def test_an_entry_bound_to_a_c_function_is_not_reported_as_never_called(py, tmp_path):
    """A C function has no code to trace: the last resolve says so, without `pending`, so its
    calls are not measured instead of never made."""
    r = run_app(py, tmp_path, "app_chain.py", "c_alias", fq="chainlib.reexport.c_loads", root=())
    assert r.proc.returncode == 0, r.proc.stderr
    last = r.of("resolve", role="entry")[-1]
    assert last["found"] is False and "pending" not in last
    assert "has no Python code" in last["reason"]
    # A placeholder is no entry point: still pending, and never seen.
    r = run_app(py, tmp_path / "b", "app_chain.py", "outside", fq="chainlib.reexport.later", root=())
    last = r.of("resolve", role="entry")[-1]
    assert last["pending"] is True and "not seen at run time" in last["reason"]


def test_an_entry_put_there_by_the_app_is_not_reported_as_never_called(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "patched", fq="chainlib.patched_in", root=())
    assert r.proc.returncode == 0, r.proc.stderr
    last = r.of("resolve", role="entry")[-1]
    assert last["found"] is False and "pending" not in last
    assert "outside Lib's code" in last["reason"]


def test_a_pending_entry_is_looked_up_at_libs_calls_only(py, tmp_path):
    """Catherine's #189 review, A: while an entry point was pending every Python call of the
    process looked it up (10 times slower on 3.12), and an entry the app never calls stays
    pending for the whole run."""
    boot = ("import runpy, sys, tracer\n"
            "looks = []\n"
            "real = tracer._object_at\n"
            "tracer._object_at = lambda fq: (looks.append(fq), real(fq))[1]\n"
            "assert tracer.install()\n"
            "sys.argv = sys.argv[1:]\n"
            "runpy.run_path(sys.argv[0], run_name='__main__')\n"
            "print('looks', len(looks))\n")
    (tmp_path / "work").mkdir(parents=True)
    (tmp_path / "work" / "boot.py").write_text(boot)
    r = run_app(py, tmp_path, "app_chain.py", fq="chainlib.nothing_here", root=(),
                cmd=["boot.py", "app_chain.py", "plain"])
    assert r.proc.returncode == 0, r.proc.stderr
    assert 0 < int(r.proc.stdout.split()[-1]) < 100
    assert r.of("resolve", role="entry")[-1]["pending"] is True


def test_generator_is_one_call(py, tmp_path):
    # A generator's activation is one call, from its first start to its end: resumes and yields
    # are not events. The second one is closed early (GeneratorExit).
    r = run_app(py, tmp_path, "app_chain.py", "gen", "data.txt",
                root=(("chainlib/core.py", "gen_lines"),))
    assert r.proc.returncode == 0, r.proc.stderr
    calls = r.of("call", role="root_cause")
    assert len(calls) == 2
    ret = r.one("return", role="root_cause")
    assert ret["id"] == calls[0]["id"] and ret["result"] == "'done'"
    rai = r.one("raise", role="root_cause")
    assert rai["id"] == calls[1]["id"] and rai["exc"] == "GeneratorExit"
    assert r.first("line", role="sink")["line"] == 44


def test_a_generator_that_catches_throw_is_one_call(py, tmp_path):
    """Catherine's #189 review: up to 3.11 each throw() a generator caught, when it yielded
    again at the same place, read as leaving the frame (extra call/raise events). A thrown
    error that does leave it, after a finally, is still its raise."""
    r = run_app(py, tmp_path, "app_chain.py", "throw", fq="chainlib.core.catcher",
                root=(("chainlib/core.py", "cleaner"),), sink="entry")
    assert r.proc.returncode == 0, r.proc.stderr
    call = r.one("call", role="entry")
    ret = r.one("return", role="entry")
    assert ret["id"] == call["id"] and ret["result"] == "'caught'"
    assert not r.of("raise", role="entry")
    left = r.one("call", role="root_cause")
    rai = r.one("raise", role="root_cause")
    assert rai["id"] == left["id"] and rai["exc"] == "KeyError"


def test_coroutine_is_one_call(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "async", "data.txt",
                root=(("chainlib/core.py", "aread"),))
    assert r.proc.returncode == 0, r.proc.stderr
    call = r.one("call", role="root_cause")
    ret = r.one("return", role="root_cause")
    assert ret["id"] == call["id"] and ret["result"] == "'hello\\nworld\\n'"
    assert r.first("line", role="sink")["line"] == 61


def test_thread(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "thread", "data.txt")
    assert r.proc.returncode == 0, r.proc.stderr
    assert r.one("call", role="entry")
    assert r.first("line", role="sink")


def test_a_thread_started_with_thread_start_new_thread(py, tmp_path):
    """Catherine's #189 review: up to 3.11 settrace missed a thread started with
    `_thread.start_new_thread` (threading.settrace covers `threading` only)."""
    r = run_app(py, tmp_path, "app_chain.py", "rawthread", "data.txt")
    assert r.proc.returncode == 0, r.proc.stderr
    assert r.one("call", role="entry")
    assert r.first("line", role="sink")


@pytest.mark.parametrize("when", ["nocall", "call"])
def test_sink_in_a_lambda_counts_when_the_lambda_runs(py, tmp_path, when):
    r = run_app(py, tmp_path, "app_chain.py", "lambda", when, fq="chainlib.make_runner",
                root=(("chainlib/core.py", "make_runner"),), sink=("_shell.run",))
    assert r.proc.returncode == 0, r.proc.stderr
    assert r.one("resolve", role="sink")["line"] == 51
    assert r.one("call", role="root_cause")
    assert len(r.of("line", role="sink")) == (1 if when == "call" else 0)


@pytest.mark.parametrize("items", ["none", "two"])
def test_a_sink_in_a_comprehension_counts_only_when_it_iterates(py, tmp_path, items):
    """titiler: `_process_gen` entered with `gens=[]` builds its comprehension and never
    runs the call in it, on every version (from 3.12 the comprehension is inlined)."""
    r = run_app(py, tmp_path, "app_chain.py", "comp", items, fq="chainlib.core.run_all",
                root=(("chainlib/core.py", "run_all"),), sink=("_shell.run",))
    assert r.proc.returncode == 0, r.proc.stderr
    assert len(r.of("line", role="sink")) == {"none": 0, "two": 2}[items]


#: chainlib/shapes.py: function -> the hits of its sink when its argument makes the call happen.
SHAPES = {"ternary": 1, "bool_and": 1, "bool_or": 1, "one_line_if": 1, "comprehension": 1,
          "genexp": 1, "two_line_or": 1, "c_ternary": 1, "c_and": 1, "multi_line": 1, "star": 1,
          "keyword": 1, "argument_raises": 1, "nested": 2, "with_item": 1, "in_finally": 1,
          "two_lambdas": 1, "decorated_inner": 1, "raising": 1, "python_raising": 1}


@pytest.mark.parametrize("runs", ["1", "0"])
@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_sink_is_hit_when_its_call_happens(py, tmp_path, shape, runs):
    """Mohannad's #189 review, point 2: a sink was hit as soon as its line started, so a call
    in a conditional expression, after `and`/`or` or in a one-line `if` counted though it never
    ran. It is hit at the call itself, whether the callee is Python or C (settrace gives no call
    event for a C one) and whether or not it raises."""
    r = run_app(py, tmp_path, "app_chain.py", "shape", f"{shape}:{runs}",
                fq=f"chainlib.shapes.{shape}", root=(("chainlib/shapes.py", shape),),
                sink=("_shell.run", "_shell.ctx", "_shell.deco", "pickle.loads"))
    assert r.proc.returncode == 0, r.proc.stderr
    assert r.one("call", role="root_cause")
    hits = len(r.of("line", role="sink"))
    if runs == "0":
        assert hits == 0
    elif shape in ("decorated_inner", "with_item"):
        assert hits >= SHAPES[shape]      # the documented second instruction, from 3.11 / 3.12
    else:
        assert hits == SHAPES[shape]


@pytest.mark.parametrize("version", ["3.12", "3.13"])
def test_a_sink_is_still_hit_when_no_monitoring_tool_id_is_free(tmp_path, version):
    """3.12+ with every tool id taken: settrace, which gives no reliable opcode events there,
    watches the sink call's lines."""
    py = _python(version)
    if py is None:
        pytest.skip(f"no Python {version}")
    boot = ("import runpy, sys, tracer\n"
            "for t in (2, 3, 4, 5):\n    sys.monitoring.use_tool_id(t, 'other')\n"
            "assert tracer.install()\n"
            "sys.argv = sys.argv[1:]\n"
            "runpy.run_path(sys.argv[0], run_name='__main__')\n")
    (tmp_path / "work").mkdir(parents=True)
    (tmp_path / "work" / "boot.py").write_text(boot)
    r = run_app(py, tmp_path, "app_chain.py", cmd=["boot.py", "app_chain.py", "entry", "data.txt"])
    assert r.of("start")[-1]["backend"] == "settrace"
    assert r.first("line", role="sink")["line"] == 19


def test_call_forms_leaves_the_tree_as_it_was():
    """The sink calls are moved only while compiling, a call listed for two of the sink's
    functions keeps both marks, and a tree that does not compile gives nothing."""
    src = "def f(a):\n    return run(a) if a else (run\n        .x(a))\n"
    tree = ast.parse(src)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    before = ast.dump(tree, include_attributes=True)
    forms = T._call_forms(tree, "f.py", [(calls[0], "m1"), (calls[0], "m2"), (calls[1], "m3")])
    assert ast.dump(tree, include_attributes=True) == before
    (_form, at), = forms[(1, "f")]
    assert at == {0: ["m1", "m2"], 1: ["m3"]}
    bad = ast.parse("def f():\n    return run()\n")
    bad.body.append(ast.Return(value=None, lineno=3, col_offset=0, end_lineno=3, end_col_offset=1))
    assert T._call_forms(bad, "f.py", []) == {}


def test_code_that_does_not_match_its_source_keeps_the_calls_lines(py, tmp_path):
    """A sink call is never missed: when the running code is not what its source compiles to
    here (a stale .pyc, a rewritten module), the call's lines are watched, as before."""
    script = (
        "import sys; sys.path.insert(0, sys.argv[1])\n"
        "import tracer as T\n"
        "ns = {}; exec(compile('def f(a):\\n  g(); return run(a)', 'f.py', 'exec'), ns)\n"
        "c = T._Code(); c.sinks = [(2, 2, 'm')]\n"
        "import ast; tree = ast.parse('def f(a):\\n  return run(a)')\n"
        "call = tree.body[0].body[0].value\n"
        "c.forms = T._call_forms(tree, 'f.py', [(call, 'm')])\n"
        "w = T._watch(c, ns['f'].__code__)\n"
        "assert (w.points, w.lines) == ({}, {2: ['m']}), (w.points, w.lines)\n"
        "print('ok')\n")
    shutil.copy(TRACER, tmp_path / "tracer.py")
    proc = subprocess.run([py, "-I", "-c", script, str(tmp_path)], capture_output=True, text=True,
                          timeout=60)
    assert proc.stdout.strip() == "ok", proc.stderr


def test_mlflow_like_root_cause_runs_before_the_sink_in_another_call(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "mlflow", "data.txt", fq="chainlib.register",
                root=(("chainlib/store.py", "register"), ("chainlib/store.py", "fetch")))
    assert r.proc.returncode == 0, r.proc.stderr
    assert r.one("resolve", role="sink", fn="register")["found"] is False
    assert r.one("resolve", role="sink", fn="fetch")["found"] is True
    reg = r.one("call", role="root_cause", fn="register")
    reg_ret = r.one("return", role="root_cause", fn="register")
    fetch = r.one("call", role="root_cause", fn="fetch")
    sink = r.first("line", role="sink")
    assert reg["t"] < reg_ret["t"] < fetch["t"] < sink["t"]
    assert sink["fn"] == "fetch"


def test_entry_sink(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "entry", "data.txt", sink="entry")
    res = r.one("resolve", role="sink")
    assert (res["found"], res["callee"], res["line"]) == (True, "entry", 18)
    rc = r.one("call", role="root_cause")
    sink = r.first("line", role="sink")
    assert (sink["callee"], sink["line"], sink["fn"]) == ("entry", 18, "_read")
    assert sink["seq"] > rc["seq"]


# ---- caps and reprs ----------------------------------------------------------------------------

def test_repr_never_raises_and_is_capped(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "repr", fq="chainlib.render_source", root=())
    assert r.proc.returncode == 0, r.proc.stderr
    first, second = r.of("call", role="entry")
    assert "repr raised RuntimeError" in first["args"]["src"]
    assert len(second["args"]["src"]) <= 300
    assert all(len(e["result"]) <= 300 for e in r.of("return"))


def test_each_argument_carries_the_hash_of_its_whole_repr(py, tmp_path):
    """The capped repr cannot tell two long values apart: the tracer writes the sha256 of
    each argument's whole repr (None when that repr raises) and names the arguments it
    shortened, which are never literals."""
    import hashlib
    r = run_app(py, tmp_path, "app_chain.py", "repr", fq="chainlib.render_source", root=())
    first, second = r.of("call", role="entry")
    assert first["arg_sha"] == {"src": None} and first["args_short"] == ["src"]
    whole = repr("x" * 5000)
    assert second["arg_sha"] == {"src": hashlib.sha256(whole.encode()).hexdigest()}
    assert second["args_short"] == ["src"] and len(second["args"]["src"]) <= 300
    e = run_app(py, tmp_path / "b", "app_chain.py", "entry", "data.txt")
    call = e.one("call", role="entry")
    assert call["args_short"] == [] and call["arg_sha"]["path"] == hashlib.sha256(b"'data.txt'").hexdigest()


_WHOLE_CHECK = """
import sys, time
sys.path.insert(0, sys.argv[1])
import tracer

def deep(n, leaf, box=list):
    v = leaf
    for _ in range(n):
        v = box([v]) if box is not dict else {"k": v}
    return v

# Two values that differ only past depth 70 (Copilot's #189 point): different whole reprs.
for box in (list, tuple, dict, frozenset):
    a, b = tracer._full_repr(deep(80, "a", box)), tracer._full_repr(deep(80, "b", box))
    assert None not in (a, b) and a != b, box
    assert a == repr(deep(80, "a", box)), box
assert tracer._full_repr([[]] * 3) == "[[], [], []]"
# A set's items by their repr: the same text under any hash seed (mixed types, frozensets).
assert tracer._full_repr({"b", 1, None, ("x",)}) == "{'b', ('x',), 1, None}"
assert tracer._full_repr(frozenset([frozenset("a"), frozenset("b")])) == \
    "frozenset({frozenset({'a'}), frozenset({'b'})})"
assert "..." in tracer._new_repr(300).repr(deep(70, "a"))     # the capped repr still elides
# A list that contains itself (Catherine's #189 point 3): printed as the builtin repr does,
# at once.
t0 = time.perf_counter()
a = []
a.append(a)
a.append(a)
d = {}
d["me"] = d
t = ([],)
t[0].append(t)
for v in (a, d, t, [a, [a, d]]):
    assert tracer._full_repr(v) == repr(v), (tracer._full_repr(v), repr(v))
assert tracer._full_repr(a) == "[[...], [...]]"
assert "..." in tracer._new_repr(300).repr(a)
# Nesting deeper than the stack: not made (None), never a hang or a crash.
assert tracer._full_repr(deep(100000, "a")) is None
# A subvalue shared at every level: the item budget stops it.
x = []
for _ in range(64):
    x = [x, x]
assert tracer._full_repr(x) is None
assert time.perf_counter() - t0 < 10, time.perf_counter() - t0
print("ok")
"""


def test_the_whole_repr_prints_cycles_and_has_no_depth_limit(py, tmp_path):
    """Catherine's #189 review, point 3: reprlib has no cycle check, so a list holding itself
    twice hung the whole repr (2^64 nodes at depth 64), and its depth limit elided values
    that differ only deeper (Copilot). The whole repr now tracks the containers being
    printed, prints a cycle as the builtin repr does, and has no depth limit: a nesting
    deeper than the stack fails it (None: Args not measured). Every Python 3.8 to 3.13."""
    shutil.copy(TRACER, tmp_path / "tracer.py")
    proc = subprocess.run([py, "-I", "-c", _WHOLE_CHECK, str(tmp_path)],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0 and proc.stdout.strip() == "ok", proc.stderr


def test_an_arguments_repr_runs_once_per_call(py, tmp_path):
    """Catherine's #189 review: the argument's __repr__ ran about 5 times per chain call (the
    capped repr, the whole one, each nested copy). It runs once per object for the call's
    arguments and once for its result (`starred` returns the list doubled): the capped repr
    is the whole one when nothing would be elided."""
    import hashlib
    r = run_app(py, tmp_path, "app_chain.py", "count", fq="chainlib.starred", root=())
    assert r.proc.returncode == 0, r.proc.stderr
    assert "repr calls 2" in r.proc.stdout
    call = r.one("call", role="entry")
    (name, text), = call["args"].items()
    assert text == "[Counted(), Counted(), (Counted(),)]" and call["args_short"] == []
    assert call["arg_sha"][name] == hashlib.sha256(text.encode()).hexdigest()


_ADDRESSES = """
import sys, io, functools, threading
sys.path.insert(0, sys.argv[1])
import tracer

class Session(object):
    def __init__(self, url, extra=None):
        self.url, self.extra = url, extra
    def __getattr__(self, name):
        raise RuntimeError("user getattr ran: " + name)
    @property
    def prop(self):
        raise RuntimeError("property ran")

class Slotted(object):
    __slots__ = ("a", "b")
    def __init__(self, a):
        self.a = a

class SlotSub(Slotted):
    def __init__(self, a, c):
        self.a, self.c = a, c

class Named(object):
    def __init__(self, data):
        self.data = data
    def __repr__(self):
        return "<Named at 0x%x>" % id(self)

class Bag(dict):
    def __repr__(self):
        return "<Bag at 0x%x>" % id(self)

class Lying(object):
    __dict__ = property(lambda self: 1 / 0)

class Other(Session):
    pass

def f():
    pass

r = tracer._full_repr
keep = []                    # every object stays alive: no address is used twice
def new(make):
    keep.append(make())
    return r(keep[-1])

SAME = [lambda: Session("u"), lambda: Session("u", Session("v")), lambda: Slotted(1),
        lambda: SlotSub(1, 2), lambda: Named([1]), lambda: Bag(a=Session("u")),
        lambda: [Session("u")], lambda: {"s": Session("u")}, lambda: Lying(), lambda: object(),
        lambda: io.BytesIO(b"x"), lambda: io.StringIO("x"), lambda: threading.Lock(),
        lambda: Session("u", threading.RLock()), lambda: (lambda: 0), lambda: Session("u").__init__,
        lambda: functools.partial(f, 1), lambda: memoryview(bytearray(b"x"))]
for i, make in enumerate(SAME):
    a, b = new(make), new(make)
    assert a is not None and a == b, (i, a, b)
    assert " at 0x" not in a, (i, a)
DIFFERENT = [(lambda: Session("u"), lambda: Session("w")), (lambda: Session("u"), lambda: Other("u")),
             (lambda: Session("u", Session("v")), lambda: Session("u", Session("w"))),
             (lambda: Slotted(1), lambda: Slotted(2)), (lambda: SlotSub(1, 2), lambda: SlotSub(1, 3)),
             (lambda: SlotSub(1, 2), lambda: SlotSub(2, 2)), (lambda: Named([1]), lambda: Named([2])),
             (lambda: Bag(a=1), lambda: Bag(a=2)),
             (lambda: io.BytesIO(b"x"), lambda: io.BytesIO(b"y")),
             (lambda: io.StringIO("x"), lambda: io.StringIO("y")),
             (lambda: memoryview(b"x"), lambda: memoryview(b"y")),
             (lambda: Session("u").__init__, lambda: Session("w").__init__)]
for i, (one, two) in enumerate(DIFFERENT):
    a, b = new(one), new(two)
    assert None not in (a, b) and a != b, (i, a, b)
# A string is data: an address written in it stays.
assert r(" at 0x1f") == "' at 0x1f'" != r(" at 0x2f")
# Objects that hold each other, and one shared by many (a tree walk of it is exponential).
def ring(x):
    a, b = Session("a"), Session(x)
    a.extra, b.extra = b, a
    return a
assert new(lambda: ring("b")) == new(lambda: ring("b")) != new(lambda: ring("c"))
def shared(x):
    s = Session(x)
    for _ in range(40):
        s = Session("n", [s, s])
    return s
assert new(lambda: shared("b")) == new(lambda: shared("b")) != new(lambda: shared("c"))
assert new(lambda: shared("b")) is not None
print("ok")
"""


def test_an_address_in_a_repr_is_replaced_by_the_objects_data(py, tmp_path):
    """Catherine's #189 review, B, and Mohannad's 3c: a default repr carries a memory address,
    different on every run, so a correct VCCA mutant failed Args. The address is dropped and
    the object's own data is hashed instead, read without running any user code: the same
    data at another address is equal, other data in the same class is not."""
    shutil.copy(TRACER, tmp_path / "tracer.py")
    proc = subprocess.run([py, "-I", "-c", _ADDRESSES, str(tmp_path)], capture_output=True,
                          text=True, timeout=60)
    assert proc.returncode == 0 and proc.stdout.strip() == "ok", proc.stderr


_SET_HASH = """
import sys, hashlib
sys.path.insert(0, sys.argv[1])
import tracer
v = {"alpha", "beta", "gamma", 1, 2.5, None, ("t",), frozenset(["x", "y"])}
print(hashlib.sha256(tracer._full_repr(v).encode()).hexdigest())
"""


def test_a_mixed_type_set_hashes_the_same_under_every_hash_seed(py, tmp_path):
    """Catherine's #189 review: a mixed-type set's items were in hash-seed order, so its
    hash changed between x_a and x_h and could fail Args_eq without reason."""
    shutil.copy(TRACER, tmp_path / "tracer.py")
    seen = set()
    for seed in ("0", "1", "2", "12345"):
        env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        env["PYTHONHASHSEED"] = seed
        proc = subprocess.run([py, "-c", _SET_HASH, str(tmp_path)], capture_output=True,
                              text=True, timeout=60, env=env)
        assert proc.returncode == 0, proc.stderr
        seen.add(proc.stdout.strip())
    assert len(seen) == 1


def test_a_cyclic_argument_is_recorded_at_once(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "cycle", fq="chainlib.render_source", root=())
    assert r.proc.returncode == 0, r.proc.stderr
    import hashlib
    call = r.one("call", role="entry")
    assert call["arg_sha"]["src"] == hashlib.sha256(b"[[...], [...]]").hexdigest()


def test_calls_per_function_cap(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "cap", fq="chainlib.starred", root=(),
                caps={"calls_per_function": 5, "repr_chars": 50})
    assert len(r.of("call", role="entry")) == 5
    assert len(r.of("return", role="entry")) == 5
    assert r.one("cap")["limit"] == 5
    assert r.one("end")["dropped"] == {"entry chainlib.starred": 55}


def test_every_sink_hit_up_to_the_cap(py, tmp_path):
    """Every hit of a sink line is written up to the cap (a hit during the request must not be
    hidden by one at startup), then one `cap` event for that line."""
    r = run_app(py, tmp_path, "app_chain.py", "repeat", "data.txt",
                caps={"calls_per_function": 5, "repr_chars": 50})
    assert r.proc.returncode == 0, r.proc.stderr
    hits = r.of("line", role="sink")
    assert len(hits) == 5 and {(h["file"], h["line"]) for h in hits} == {(CORE, 19)}
    assert [h["t"] for h in hits] == sorted(h["t"] for h in hits)
    cap = r.one("cap", role="sink")
    assert (cap["file"], cap["line"], cap["limit"]) == (CORE, 19, 5)
    assert r.one("end")["dropped"]["sink %s:19" % CORE] >= 1      # a lower bound on 3.12+


# ---- exceptions and errors ---------------------------------------------------------------------

def test_raise_event_for_a_caught_error(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "raise", root=(("chainlib/core.py", "boom"),))
    assert r.proc.returncode == 0, r.proc.stderr
    rai = r.one("raise", role="root_cause")
    assert (rai["exc"], rai["msg"]) == ("ValueError", "boom 1")
    assert not r.of("return", role="root_cause")
    assert not r.of("error")


def test_uncaught_error_names_its_raising_frame(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "uncaught", root=(("chainlib/core.py", "boom"),))
    assert r.proc.returncode == 1
    assert "ValueError: boom 2" in r.proc.stderr          # the app's traceback, as without
    err = r.one("error")
    assert (err["exc"], err["file"], err["line"], err["via"]) == ("ValueError", CORE, 55,
                                                                  "excepthook")


def test_record_error_from_a_handler(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "handler")
    assert r.proc.returncode == 0, r.proc.stderr
    err = r.one("error")
    assert (err["via"], err["file"], err["line"]) == ("handler", CORE, 55)


def test_an_error_written_once_is_not_kept_alive(monkeypatch):
    """Catherine's #189 review: `_ERRORS_SEEN` kept every exception written, with its
    traceback and frames, for a server's lifetime. The written mark is on the exception."""
    import gc
    import weakref
    written = []
    monkeypatch.setattr(T, "_emit", lambda ev, fields: written.append(fields))

    class Boom(Exception):
        pass

    try:
        raise Boom("x")
    except Boom as e:
        exc = e
    T._error(Boom, exc, exc.__traceback__, "handler")
    T._error(Boom, exc, exc.__traceback__, "excepthook")
    assert len(written) == 1
    ref = weakref.ref(exc)
    del exc
    gc.collect()
    assert ref() is None


# ---- sites -------------------------------------------------------------------------------------

def _sites(r: Run) -> set[tuple[str, int]]:
    return {(e["file"], e["line"]) for e in r.of("resolve", role="site")}


def test_feature_off_site_handled(py, tmp_path):
    r = run_app(py, tmp_path, "app_off.py", "handled", "data.txt")
    assert r.proc.returncode == 0, r.proc.stderr
    app = str((r.work / "app_off.py").resolve())
    assert r.one("resolve", role="site_file")["sites"] == 2
    assert _sites(r) == {(app, 18), (app, 25)}
    line = r.one("line", role="site")
    assert (line["file"], line["line"], line["fn"]) == (app, 25, "handler")
    assert not r.of("error") and not r.of("call")


def test_feature_off_site_uncaught(py, tmp_path):
    r = run_app(py, tmp_path, "app_off.py", "uncaught", "data.txt")
    assert r.proc.returncode == 1
    err = r.one("error")
    assert (err["exc"], err["via"]) == ("NotImplementedError", "excepthook")
    assert (err["file"], err["line"]) in _sites(r)


def test_feature_off_site_in_a_thread(py, tmp_path):
    r = run_app(py, tmp_path, "app_off.py", "thread", "data.txt")
    err = r.one("error")
    assert err["via"] == "thread" and (err["file"], err["line"]) in _sites(r)


def test_feature_off_site_in_module_code(py, tmp_path):
    r = run_app(py, tmp_path, "app_off.py", "toplevel", "data.txt")
    assert r.proc.returncode == 1
    app = str((r.work / "app_off.py").resolve())
    line = r.one("line", role="site")
    assert (line["line"], line["fn"]) == (18, "<module>")
    err = r.one("error")
    assert (err["file"], err["line"]) == (app, 18)


def test_vcnp_stub_is_a_site_not_a_sink(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "stub", fq="chainlib.stubbed.danger",
                root=(("chainlib/stubbed.py", "danger"),), sink="entry",
                sites=["chainlib/stubbed.py"])
    assert r.proc.returncode == 1
    stub = str((SITE / "chainlib" / "stubbed.py").resolve())
    res = r.one("resolve", role="sink")
    assert res["found"] is False and res["stub"] is True
    assert _sites(r) == {(stub, 3)}
    assert r.one("call", role="root_cause") and r.one("call", role="entry")
    assert r.one("line", role="site")["line"] == 3
    assert not r.of("line", role="sink")
    assert r.one("raise", role="root_cause")["exc"] == "NotImplementedError"
    err = r.one("error")
    assert (err["file"], err["line"]) == (stub, 3)


# ---- resolution failures -----------------------------------------------------------------------

def test_lib_not_installed(py, tmp_path):
    r = run_app(py, tmp_path, "app_off.py", "handled", "data.txt", lib_top="nolib_at_all")
    assert r.one("start")["lib_found"] is False
    for role in ("entry", "root_cause", "sink"):
        res = r.one("resolve", role=role)
        assert res["found"] is False and res["reason"]


def test_unresolvable_names_are_reported(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "star", fq="chainlib.nothing_here",
                root=(("chainlib/core.py", "nope"), ("chainlib/missing.py", "f")))
    reasons = {e["fn"]: e["reason"] for e in r.of("resolve", role="root_cause")}
    assert "no def nope" in reasons["nope"]
    assert "not found under site-packages" in reasons["f"]
    entry = r.of("resolve", role="entry")
    assert entry[0]["pending"] is True
    assert entry[-1]["found"] is False and "not seen at run time" in entry[-1]["reason"]
    missing = run_app(py, tmp_path / "second", "app_chain.py", "star",
                      sites=[str(tmp_path / "no_such_app.py")])
    assert missing.one("resolve", role="site_file")["found"] is False


# ---- processes, output, audit ------------------------------------------------------------------

def test_forked_child_writes_with_its_own_pid(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "fork", "data.txt")
    assert r.proc.returncode == 0, r.proc.stderr
    _well_formed(r)
    parent = r.one("start")["pid"]
    fork = r.one("fork")
    assert fork["ppid"] == parent and fork["pid"] != parent and fork["seq"] == 0
    assert r.one("call", role="entry")["pid"] == fork["pid"]


def test_os_exit_keeps_what_was_written(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", "osexit", "data.txt")
    assert r.proc.returncode == 3
    assert r.first("line", role="sink") and r.one("return", role="entry")
    assert not r.of("end")


def test_audit_canary_and_processes(py, tmp_path):
    canary = str(tmp_path / "work" / "data.txt")
    r = run_app(py, tmp_path, "app_chain.py", "canary", canary,
                extra={"read_canary": [canary]})
    assert r.proc.returncode == 0, r.proc.stderr
    opens = r.of("audit", event="open", canary=True)
    assert [o["via_lib"] for o in opens] == [True, False]
    popen = r.one("audit", event="subprocess.Popen")
    assert popen["via_lib"] is False and "true" in popen["args"]


# ---- ways to start it --------------------------------------------------------------------------

def test_dash_m_launch(py, tmp_path):
    r = run_app(py, tmp_path, "app_chain.py", cmd=["tracer.py", "-m", "app_chain", "entry",
                                                     "data.txt"])
    assert r.proc.returncode == 0, r.proc.stderr
    assert r.one("call", role="entry") and r.first("line", role="sink")


def test_install_from_a_bootstrap(py, tmp_path):
    boot = ("import runpy, sys, tracer\n"
            "assert tracer.install()\n"
            "sys.argv = sys.argv[1:]\n"
            "runpy.run_path(sys.argv[0], run_name='__main__')\n")
    (tmp_path / "work").mkdir(parents=True, exist_ok=True)
    (tmp_path / "work" / "boot.py").write_text(boot)
    r = run_app(py, tmp_path, "app_chain.py",
                cmd=["boot.py", "app_chain.py", "entry", "data.txt"])
    assert r.proc.returncode == 0, r.proc.stderr
    assert r.one("call", role="entry") and r.first("line", role="sink")


def test_an_install_that_fails_says_so_and_the_trace_is_refused(py, tmp_path):
    from vexds.verify.chain import observe as O
    from vexds.verify.chain.record import DriverRecord, RunRecord
    r = run_app(py, tmp_path, "app_chain.py", "entry", "data.txt",
                extra={"root_cause": [{"file": 3, "function": "_read"}]})
    assert r.proc.returncode == 0, r.proc.stderr             # the app still runs
    assert [("error" in e) for e in r.of("start")] == [False, True]
    rec = RunRecord("x_a", "vuln", DriverRecord("http", True, True, (200,)), r.events, [], [])
    with pytest.raises(O.NotMeasured, match="failed to install"):
        O.err(rec)


def test_install_without_config_does_nothing(py, tmp_path):
    shutil.copy(TRACER, tmp_path / "tracer.py")
    env = {k: v for k, v in os.environ.items() if k != T.ENV and not k.startswith("PYTHON")}
    out = subprocess.run([py, "-c", "import tracer; print(tracer.install())"], cwd=tmp_path,
                         env=env, capture_output=True, text=True, timeout=60)
    assert out.stdout.strip() == "False", out.stderr


# ---- static rules, in process ------------------------------------------------------------------

def test_source_is_python38_syntax():
    ast.parse(TRACER.read_text(), feature_version=(3, 8))


def _root(src: str) -> ast.FunctionDef:
    return ast.parse(src).body[0]


def test_sink_calls_scopes():
    src = (
        "def f(x, cb=run(0)):\n"              # a default: runs at def time, not a sink
        "    run(1)\n"                          # root's own code
        "    g = lambda: run(2)\n"              # the lambda's code
        "    [run(3) for _ in x]\n"             # a comprehension (its own code up to 3.11)
        "    (run(4) for _ in run(5))\n"        # genexp body / its first iterable (root's code)
        "    def inner():\n"
        "        mod.run(6)\n"                  # another callee text
        "    return run(\n"
        "        7)\n"
    )
    calls = T.sink_calls(_root(src), {"run"})
    got = [(c.lineno, type(s).__name__ if s is not None else None, len(comps))
           for c, s, comps in calls]
    assert got == [(2, None, 0), (3, "Lambda", 0), (4, None, 1), (5, "GeneratorExp", 0),
                   (5, None, 0), (8, None, 0)]
    assert [c.lineno for c, _, _ in T.sink_calls(_root(src), {"mod.run"})] == [7]


def test_off_raise_rule():
    tree = ast.parse(
        "raise NotImplementedError('feature disabled')\n"            # not where a mutation puts it
        "raise NotImplementedError('feature disabled') from None\n"
        "raise NotImplementedError('other')\n"
        "class C:\n"
        "    def m(self):\n"
        "        raise NotImplementedError(\"feature disabled\")\n"      # a VCNP stub
        "if False:\n    pass\nelse:\n    raise NotImplementedError('feature disabled')\n"
        "try:\n    import x\nexcept ImportError:\n    raise NotImplementedError('feature disabled')\n")
    assert [(st.lineno, q) for st, _, q in T.off_raises(tree)] == [(6, "C.m"), (10, "<module>"),
                                                                    (14, "<module>")]


def test_code_keys_of_a_decorated_def():
    node = ast.parse("@a\n@b\ndef f():\n    pass\n").body[0]
    assert T.code_keys(node) == [(1, "f"), (3, "f")]
