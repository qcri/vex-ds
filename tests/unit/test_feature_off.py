"""The feature-off check (wiki/decisions/2026-10-21-feature-off-expected-error.md):
the dead guard and CNP raise `NotImplementedError("feature disabled")`; the
verifier accepts it only when that line ran and every unhandled error was raised
at it. The probes, their roles, and the runner that feeds them."""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from vexds.build.mutate import _apply_dead_guard
from vexds.spec.models import Seed, VulnLocation
from vexds.verify import dyn
from vexds.verify.probes import (
    FEATURE_OFF_HANDLED_PROBE, FEATURE_OFF_REACH_PROBE, HANDLED_PROBE, ROLE_DECIDES_BOTH,
    ROLE_DECIDES_NOT_AFFECTED, ROLE_RECORDED, FeatureOffHandledProbe, FeatureOffReachedProbe,
    ProbeContext, ProbeResult, benign_probes_for, probes_for)

REPO = Path(__file__).resolve().parents[2]
SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))
VCNIEP, CNP = "vulnerable_code_not_in_execute_path", "component_not_present"
APP = "/app/app.py"
RAISE_AT = f"{APP}:12"


def _ctx(trace, *, is_http=True, connections=1, app_started=True, exit_code=None):
    return ProbeContext(
        sandbox=SimpleNamespace(), seed=SEED, spec=SEED.verification.v_dyn, workdir=Path("."),
        is_http=is_http, benign=True, trace=trace, poc_connections=connections,
        app_started=app_started, server_exit_code=exit_code)


def _trace(reached=True, origins=()):
    return {"feature_off_found": [RAISE_AT], "feature_off_reached": [RAISE_AT] if reached else [],
            "unhandled_origins": list(origins), "unhandled_errors": [o["type"] for o in origins]}


def _origin(file=APP, line=12, type_="NotImplementedError"):
    return {"type": type_, "file": file, "line": line}


def _handled(trace, **kw):
    return FeatureOffHandledProbe(FEATURE_OFF_HANDLED_PROBE, "availability", ROLE_DECIDES_NOT_AFFECTED).check(
        _ctx(trace, **kw))


def _reached(trace):
    return FeatureOffReachedProbe(FEATURE_OFF_REACH_PROBE, "attribution", ROLE_DECIDES_NOT_AFFECTED).check(
        _ctx(trace))


# ------------------------------------------------------------------ the PoC-run probe

def test_reached_reads_whether_a_raise_line_ran():
    assert _reached(_trace(reached=True)).triggered
    r = _reached(_trace(reached=False))
    assert r.measured and not r.triggered


@pytest.mark.parametrize("trace", [{}, {"feature_off_found": [], "feature_off_reached": []},
                                   {"feature_off_found": [RAISE_AT], "feature_off_reached": [RAISE_AT]}])
def test_reached_is_unmeasured_without_a_raise(trace):
    assert not _reached(trace).measured


def test_reached_has_the_harmless_runs_rule():
    """The PoC run, like the harmless run: the raise ran AND no unhandled error
    came from anywhere else (Jawed, 2026-10-22)."""
    at_raise = _origin(*RAISE_AT.rsplit(":", 1)[0:1], line=int(RAISE_AT.rsplit(":", 1)[1]))
    assert _reached(_trace(origins=[at_raise])).triggered
    r = _reached(_trace(origins=[at_raise, _origin(line=3, type_="TypeError")]))
    assert r.measured and not r.triggered and r.evidence["foreign_errors"]


# ------------------------------------------------------------------ the harmless-run probe

@pytest.mark.parametrize("origins,ok", [
    ([], True),                                          # the app caught it (any answer)
    ([_origin()], True),                                 # not caught: raised at our line
    ([_origin(), _origin()], True),
    ([_origin(line=30)], False),                         # NotImplementedError from elsewhere
    ([_origin(file="/usr/lib/x.py")], False),            # e.g. a library's abstract method
    ([_origin(), _origin(line=5, type_="TypeError")], False),   # ours plus another crash
])
def test_handled_http_accepts_only_errors_raised_at_the_raise_line(origins, ok):
    r = _handled(_trace(origins=origins))
    assert r.measured and r.triggered is ok


def test_handled_fails_when_the_raise_did_not_run():
    """A crash BEFORE the raise (caught by the app, so nothing is unhandled) is
    the case #49 reopened for: the raise line never ran."""
    r = _handled(_trace(reached=False))
    assert r.measured and not r.triggered


@pytest.mark.parametrize("trace,kw", [
    ({}, {}),
    ({"feature_off_found": [], "feature_off_reached": [], "unhandled_origins": []}, {}),
    (_trace(), {"connections": 0}),
])
def test_handled_unmeasured(trace, kw):
    assert not _handled(trace, **kw).measured


@pytest.mark.parametrize("origins,code,ok", [
    ([], 0, True),
    ([_origin()], 1, True),                              # exited on our raise
    ([_origin(line=3, type_="ValueError")], 1, False),
    ([], 1, False),                                      # non-zero with no error of ours
    ([_origin()], None, False),                          # hung
])
def test_handled_cli(origins, code, ok):
    r = _handled(_trace(origins=origins), is_http=False, exit_code=code)
    assert r.triggered is ok


# ------------------------------------------------------------------ roles

def _roles(probes):
    return {p.name: p.role for p in probes}


@pytest.mark.parametrize("justification", [VCNIEP, CNP, "vulnerable_code_not_present"])
def test_the_feature_off_probes_decide_for_the_feature_off_mutations(justification):
    assert _roles(probes_for(SEED, justification))[FEATURE_OFF_REACH_PROBE] == ROLE_DECIDES_NOT_AFFECTED
    benign = _roles(benign_probes_for(expect_affected=False, justification=justification))
    assert benign[FEATURE_OFF_HANDLED_PROBE] == ROLE_DECIDES_NOT_AFFECTED
    assert benign[HANDLED_PROBE] == ROLE_RECORDED


@pytest.mark.parametrize("justification", [
    None, "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"])
def test_they_are_recorded_only_for_everything_else(justification):
    assert _roles(probes_for(SEED, justification))[FEATURE_OFF_REACH_PROBE] == ROLE_RECORDED
    assert _roles(benign_probes_for(expect_affected=False, justification=justification))[
        FEATURE_OFF_HANDLED_PROBE] == ROLE_RECORDED
    assert _roles(benign_probes_for(expect_affected=True))[FEATURE_OFF_HANDLED_PROBE] == ROLE_RECORDED


def test_an_attack_that_missed_the_raise_is_rejected_but_the_app_still_ran():
    """`feature_off_reached` decides not_affected for a feature-off mutant, but it is not
    the app running: the mutant is rejected for the missed raise, and `runnable` stays
    True, so the detail says what broke instead of "program did not run" (#77)."""
    results = [ProbeResult("fs_region", "witness", False, ROLE_DECIDES_BOTH),
               ProbeResult("runnable", "liveness", True, ROLE_DECIDES_NOT_AFFECTED),
               ProbeResult(FEATURE_OFF_REACH_PROBE, "justification", False,
                           ROLE_DECIDES_NOT_AFFECTED)]
    assert dyn._probe_verdict(results, expect_reached=False) == (False, [FEATURE_OFF_REACH_PROBE])
    assert dyn._app_ran(results) is True


# ------------------------------------------------------------------ the runner, end to end

PARENT = """
import yaml
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        try:
            result = yaml.safe_load(body)
        except Exception as e:
            self.send_response(500); self.end_headers(); self.wfile.write(str(e).encode()); return
        if self.path == '/nocatch':
            other = yaml.safe_load(body)
        if self.path == '/elsewhere':
            raise NotImplementedError("feature disabled")
        self.send_response(200); self.end_headers(); self.wfile.write(str(result).encode())
    def log_message(self, *a):
        pass
HTTPServer(('127.0.0.1', {port}), H).serve_forever()
"""
LOC = VulnLocation(module="yaml", symbol="safe_load", fq_call="yaml.safe_load")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _serve(tmp_path: Path, src: str, paths: list[str], files: dict[str, str] | None = None,
           **extra_env: str) -> dict:
    pytest.importorskip("coverage")
    port = _free_port()
    (tmp_path / "app.py").write_text(src.replace("{port}", str(port)))
    for rel, text in (files or {}).items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    (tmp_path / "_vexds_runner.py").write_text(dyn._COVERAGE_RUNNER)
    env = dict(os.environ, VEXDS_APP_PATH=str(tmp_path / "app.py"),
               VEXDS_TRACE_PATH=str(tmp_path / "trace.json"),
               VEXDS_LOCATION_FILE_SUB="app.py", VEXDS_LOCATION_FUNC="do_POST", **extra_env)
    p = subprocess.Popen([sys.executable, str(tmp_path / "_vexds_runner.py")], cwd=tmp_path,
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         start_new_session=True)
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.1)
        for path in paths:
            try:
                urllib.request.urlopen(urllib.request.Request(
                    f"http://127.0.0.1:{port}{path}", data=b"a: 1"), timeout=5).read()
            except Exception:
                pass
    finally:
        os.killpg(p.pid, signal.SIGTERM)
        p.communicate(timeout=30)
    return json.loads((tmp_path / "trace.json").read_text())


def _verdict(trace):
    return _handled(trace).triggered


def test_runner_a_caught_feature_off_error_passes(tmp_path):
    pytest.importorskip("yaml")
    mutant, n = _apply_dead_guard(PARENT, LOC)
    assert n == 2
    trace = _serve(tmp_path, mutant, ["/"])
    assert len(trace["feature_off_found"]) == 2 and len(trace["feature_off_reached"]) == 1
    assert trace["unhandled_origins"] == []               # the app caught it and answered 500
    assert _verdict(trace)


def test_runner_an_uncaught_feature_off_error_is_traced_to_its_line(tmp_path):
    pytest.importorskip("yaml")
    mutant, _ = _apply_dead_guard(PARENT.replace("        try:\n            result", "        if True:\n            result")
                                  .replace("        except Exception as e:\n            self.send_response(500); self.end_headers(); self.wfile.write(str(e).encode()); return\n", ""),
                                  LOC)
    trace = _serve(tmp_path, mutant, ["/"])
    (origin,) = trace["unhandled_origins"]
    assert origin["type"] == "NotImplementedError"
    assert f"{origin['file']}:{origin['line']}" == trace["feature_off_reached"][0]
    assert _verdict(trace)


def test_runner_a_notimplementederror_from_elsewhere_fails(tmp_path):
    """The app's own `raise NotImplementedError("feature disabled")` outside a
    guard has another line: rejected although type and message match."""
    pytest.importorskip("yaml")
    no_guard_call = PARENT.replace("            result = yaml.safe_load(body)\n", "            result = body\n")
    mutant, n = _apply_dead_guard(no_guard_call, LOC)          # guards only /nocatch's call
    assert n == 1
    trace = _serve(tmp_path, mutant, ["/elsewhere"])
    assert trace["unhandled_origins"] and not trace["feature_off_reached"]
    assert not _verdict(trace)


WRAPPER = """import yaml

def parse(body):
    return yaml.safe_load(body)
"""
TRANSITIVE_APP = PARENT.replace("import yaml\n", "import wrap\n", 1).replace(
    "            result = yaml.safe_load(body)\n", "            result = wrap.parse(body)\n").replace(
    "            other = yaml.safe_load(body)\n", "            other = wrap.parse(body)\n")


def test_runner_finds_the_raise_in_a_transitive_wrapper(tmp_path):
    """A transitive seed's dead guard sits in the wrapper M, not in app.py: the
    runner looks there when VEXDS_FEATURE_OFF_FILES names it (#57 review, point 1:
    `found [] reached []` before, so every such mutant was rejected)."""
    pytest.importorskip("yaml")
    guarded, n = _apply_dead_guard(WRAPPER, LOC)
    assert n == 1
    (tmp_path / "a").mkdir(); (tmp_path / "b").mkdir()
    without = _serve(tmp_path / "a", TRANSITIVE_APP, ["/"], {"wrap/__init__.py": guarded})
    assert without["feature_off_found"] == []
    trace = _serve(tmp_path / "b", TRANSITIVE_APP, ["/"], {"wrap/__init__.py": guarded},
                   VEXDS_FEATURE_OFF_FILES=json.dumps(["wrap/__init__.py"]))
    from vexds.verify.feature_off import raise_lines
    (line,) = raise_lines(guarded)
    assert [f.rsplit("/", 2)[-2:] for f in trace["feature_off_found"]] == [["wrap", f"__init__.py:{line}"]]
    assert trace["feature_off_reached"] == trace["feature_off_found"]
    assert _verdict(trace)


def test_runner_records_a_crash_in_a_thread_the_app_started(tmp_path):
    """A worker thread's crash is the app failing too: recorded as an unhandled
    error from its line, so the feature-off check sees it (#57 review, nit)."""
    pytest.importorskip("yaml")
    app = PARENT.replace(
        "        if self.path == '/elsewhere':\n",
        "        if self.path == '/thread':\n"
        "            import threading\n"
        "            t = threading.Thread(target=lambda: 1 / 0); t.start(); t.join()\n"
        "        if self.path == '/elsewhere':\n")
    trace = _serve(tmp_path, app, ["/thread"])
    assert [o["type"] for o in trace["unhandled_origins"]] == ["ZeroDivisionError"]


def test_a_harmless_request_need_not_reach_deeper_vcnp_dummies():
    """VCNP on the fix's functions (option (b) of #62): when no dummy is fq_call's
    own def (`feature_off_doorless`), a harmless request that does not reach them
    passes if nothing failed, like the parent's; an error still fails, and so does
    the same unreached run without the flag (the dead guard, CNP, VCNP on fq_call)."""
    doorless = {**_trace(reached=False), "feature_off_doorless": True}
    assert _handled(doorless).triggered
    assert _handled(doorless, is_http=False, exit_code=0).triggered
    assert not _handled(doorless, is_http=False, exit_code=1).triggered
    assert not _handled({**doorless, **_trace(reached=False, origins=[_origin(line=40, type_="KeyError")]),
                         "feature_off_doorless": True}).triggered
    assert not _handled(_trace(reached=False)).triggered
    assert _handled({**_trace(), "feature_off_doorless": True}).triggered     # reaching them is fine too


def test_the_runner_marks_doorless_vcnp_dummies(monkeypatch):
    import ast
    import json
    import os
    from vexds.verify.dyn import _COVERAGE_RUNNER
    tree = ast.parse(_COVERAGE_RUNNER)
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_feature_off_doorless")
    ns = {"json": json, "os": os}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), "runner", "exec"), ns)
    for defs, want in (([{"file": "y.py", "function": "a", "door": False}], True),
                       ([{"file": "y.py", "function": "a", "door": False},
                         {"file": "y.py", "function": "b", "door": True}], False),
                       ([], False)):
        monkeypatch.setenv("VEXDS_FEATURE_OFF_DEFS", json.dumps(defs))
        assert ns["_feature_off_doorless"]() is want
    monkeypatch.delenv("VEXDS_FEATURE_OFF_DEFS")
    assert ns["_feature_off_doorless"]() is False
