"""The benign run (decision 18 of wiki/decisions/2026-09-30-synth-targets.md,
extended 2026-10-13).

After the exploit run passes, V_dyn fires the SAME PoC once more with `--benign`,
for an affected parent and for a not_affected mutant, and reads three probes:
`benign_no_effect` (recorded), `benign_handled` (decisive both ways: a program that
crashes on a harmless input is rejected) and `benign_answer` (recorded; a mutant's
answer is compared with the parent's).

The model/app/Docker calls are stubbed; the probe classes, the coverage runner,
the benign flag and the capture names run for real.
"""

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

from vexds.build import run
from vexds.sandbox import Sandbox
from vexds.spec.models import Seed, VexJustification
from vexds.store import progstore
from vexds.verify import dyn, gate
from vexds.verify.dyn import VDynResult
from vexds.verify.probes import (
    ANSWER_PROBE, BASELINE_PROBE, BENIGN_ROLES, COMPONENT_PROBE, HANDLED_PROBE, LEGACY_BASELINE_PROBE,
    SINK_ARGS_PROBE, FEATURE_OFF_HANDLED_PROBE, SINK_CONSTANT_PROBE, VULN_REACHED_PROBE,
    ROLE_DECIDES_AFFECTED, ROLE_DECIDES_NOT_AFFECTED, ROLE_RECORDED, NoEffectProbe, ProbeContext,
    ProbeResult, RequestHandledProbe, SameAnswerProbe, benign_probes_for, load_catalogue,
    probes_for)
from vexds.verify.probes.rerun import APP_BENIGN_STDOUT, POC_BENIGN_STDOUT

REPO = Path(__file__).resolve().parents[2]
HTTP_SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))
STDIN_SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cli_stdin_cve_2020_14343.yaml").read_text()))
#: HTTP_SEED with no `vulnerable_functions` (#138 gave the fixture one): on a VCCA
#: mutant `vulnerable_function_reached` then only records, so a VCCA test here reads
#: the checks it is about (`benign_sink_args`, `sink_args_constant`), not #136's probe.
_LOCATION = HTTP_SEED.cve.location.model_copy(update={"vulnerable_functions": [], "harmful_calls": None})
NO_VF_SEED = HTTP_SEED.model_copy(update={"cve": HTTP_SEED.cve.model_copy(update={"location": _LOCATION})})
BENIGN = (BASELINE_PROBE, HANDLED_PROBE, ANSWER_PROBE, SINK_ARGS_PROBE, COMPONENT_PROBE,
          FEATURE_OFF_HANDLED_PROBE)


def _sandbox(tmp_path: Path) -> Sandbox:
    return Sandbox(library_purl="pkg:pypi/x", library_version="1",
                   venv_dir=Path(sys.prefix), workdir=tmp_path)


# --------------------------------------------------------------------------
# The menu: catalogue entries and roles per direction
# --------------------------------------------------------------------------


def test_the_catalogue_lists_the_benign_and_fixed_runs():
    cat = load_catalogue()
    # the last two on VCCA mutants only
    assert cat["benign_run"] == [*BENIGN, SINK_CONSTANT_PROBE, VULN_REACHED_PROBE]
    assert cat["fixed_run"] == ["fixed_no_effect"]
    for name in (*BENIGN, SINK_CONSTANT_PROBE, VULN_REACHED_PROBE, "fixed_no_effect"):
        assert name in cat["probes"], name
    assert cat["probes"]["fixed_no_effect"]["check"] == cat["probes"][BASELINE_PROBE]["check"]


def test_the_follow_up_probes_are_not_part_of_the_exploit_run():
    exploit = {p.name for p in probes_for(HTTP_SEED)}
    assert not exploit & {*BENIGN, "fixed_no_effect"}


@pytest.mark.parametrize("expect_affected,roles", [
    (True, [ROLE_RECORDED, ROLE_DECIDES_AFFECTED, ROLE_RECORDED, ROLE_RECORDED, ROLE_RECORDED,
            ROLE_RECORDED]),
    (False, [ROLE_RECORDED, ROLE_DECIDES_NOT_AFFECTED, ROLE_RECORDED, ROLE_RECORDED, ROLE_RECORDED,
             ROLE_RECORDED]),
])
def test_roles_per_direction(expect_affected, roles):
    probes = benign_probes_for(expect_affected=expect_affected)
    assert [p.name for p in probes] == list(BENIGN)
    assert [p.role for p in probes] == roles
    assert set(BENIGN_ROLES) == {*BENIGN, SINK_CONSTANT_PROBE, VULN_REACHED_PROBE}


# --------------------------------------------------------------------------
# The three probe classes
# --------------------------------------------------------------------------


def _ctx(tmp_path, *, is_http=True, trace=None, connections=1, app_started=True,
         exit_code=None, effect=False, ran=True, expected=None, mutant=False):
    return ProbeContext(
        sandbox=SimpleNamespace(), seed=HTTP_SEED, spec=HTTP_SEED.verification.v_dyn,
        workdir=tmp_path, is_http=is_http, benign=True, parent_output=expected,
        checks_mutant=mutant,
        trace={"unhandled_errors": []} if trace is None else trace,
        poc_connections=connections, app_started=app_started, server_exit_code=exit_code,
        effect_seen=effect, app_ran=ran)


def _handled(ctx) -> ProbeResult:
    return RequestHandledProbe(HANDLED_PROBE, "liveness", ROLE_DECIDES_NOT_AFFECTED).check(ctx)


def test_handled_http_clean(tmp_path):
    r = _handled(_ctx(tmp_path))
    assert r.measured and r.triggered


def test_handled_http_a_handler_that_raised(tmp_path):
    r = _handled(_ctx(tmp_path, trace={"unhandled_errors": ["NameError"]}))
    assert r.measured and not r.triggered and r.evidence["errors"] == ["NameError"]


@pytest.mark.parametrize("statuses,ok", [
    ([200], True),
    ([500], False),           # the app caught its error and answered it (#49 point 1)
    ([200, 503], False),
    ([501, 200], True),       # http.server's own 501 to a GET health check is not the app
    ([404], True),            # a client error is the input's, not a crash
    ([], True),               # no status recorded (uvicorn): judged on errors only
])
def test_handled_http_server_error(tmp_path, statuses, ok):
    r = _handled(_ctx(tmp_path, trace={"unhandled_errors": [], "response_statuses": statuses}))
    assert r.measured and r.triggered is ok and r.evidence["statuses"] == statuses
    assert ("server error" in r.evidence.get("reason", "")) is not ok


@pytest.mark.parametrize("kwargs,reason", [
    (dict(trace={}), "no trace"),                       # runner never wrote one
    (dict(connections=0), "never reached"),             # the benign input did not arrive
    (dict(connections=None), "never reached"),
])
def test_handled_http_unmeasured(tmp_path, kwargs, reason):
    r = _handled(_ctx(tmp_path, **kwargs))
    assert not r.measured and not r.triggered and reason in r.evidence["reason"]


@pytest.mark.parametrize("errors,exit_code,ok", [
    ([], 0, True), ([], 1, False), (["ValueError"], 1, False), ([], None, False)])
def test_handled_cli(tmp_path, errors, exit_code, ok):
    r = _handled(_ctx(tmp_path, is_http=False, trace={"unhandled_errors": errors},
                      exit_code=exit_code))
    assert r.measured and r.triggered is ok


def test_handled_cli_app_that_did_not_start_is_unmeasured(tmp_path):
    r = _handled(_ctx(tmp_path, is_http=False, app_started=False, exit_code=1))
    assert not r.measured


def test_handled_does_not_read_the_answer_text(tmp_path):
    """Since 2026-10-21 `benign_handled` sees only errors that reached the
    server's error handler; it no longer looks for the dead guard's `_UNSET`
    error texts in the answer. A feature-off mutant is decided by
    `feature_off_handled` instead (decision 2026-10-21-feature-off-expected-error)."""
    (tmp_path / POC_BENIGN_STDOUT).write_text("error: 'object' object is not subscriptable\n")
    assert _handled(_ctx(tmp_path, expected="200 ok", mutant=True)).triggered


ERROR_PAGE = ("<!DOCTYPE HTML>\n<html><body>\n<h1>Error response</h1>\n"
              "<p>Message: schema error: expected type 'object'.</p>\n</body></html>\n")


def test_the_parent_records_its_whole_output_and_the_answer_is_taken_alike(tmp_path):
    (tmp_path / POC_BENIGN_STDOUT).write_text(ERROR_PAGE)
    parent = SameAnswerProbe(ANSWER_PROBE, "liveness", ROLE_RECORDED).check(_ctx(tmp_path))
    assert parent.evidence["output"] == ERROR_PAGE.strip()
    assert parent.evidence["answer"] == "</body></html>"
    mutant = SameAnswerProbe(ANSWER_PROBE, "liveness", ROLE_RECORDED).check(
        _ctx(tmp_path, expected=parent.evidence["output"], mutant=True))
    assert mutant.measured and mutant.triggered and mutant.evidence["expected"] == "</body></html>"


def test_handled_does_not_read_a_parents_answer(tmp_path):
    """#42 review point 2: every benign run has expect_reached=False, so the parent
    is told apart by `checks_mutant`. A parent whose harmless answer says
    `type 'object'` (jsonschema-style wording) is not rejected."""
    (tmp_path / POC_BENIGN_STDOUT).write_text("schema error: expected type 'object'\n")
    assert _handled(_ctx(tmp_path, mutant=False)).triggered


def test_the_benign_run_says_whether_it_checks_a_mutant(monkeypatch, tmp_path):
    for expect_reached, mutant in ((True, False), (False, True)):
        stub = Stub(_main(expect_reached=expect_reached), _seen())
        _baselined(monkeypatch, tmp_path, stub, expect_reached=expect_reached)
        assert stub.checks_mutant is mutant


def _answer(ctx) -> ProbeResult:
    return SameAnswerProbe(ANSWER_PROBE, "liveness", ROLE_RECORDED).check(ctx)


def test_answer_on_the_parent_is_recorded(tmp_path):
    (tmp_path / "poc.benign.stdout").write_text("sending\n200 {'a': 1}\n\n")
    r = _answer(_ctx(tmp_path))
    assert r.measured and r.triggered and r.evidence["answer"] == "200 {'a': 1}"


@pytest.mark.parametrize("got,same", [("200 {'a': 1}", True), ("200 None", False)])
def test_answer_on_a_mutant_is_compared(tmp_path, got, same):
    (tmp_path / "poc.benign.stdout").write_text(got + "\n")
    r = _answer(_ctx(tmp_path, expected="200 {'a': 1}"))
    assert r.measured and r.triggered is same and r.evidence["expected"] == "200 {'a': 1}"


def test_answer_cli_is_the_apps_stdout(tmp_path):
    (tmp_path / "app.benign.stdout").write_text("a: 1\n")
    assert _answer(_ctx(tmp_path, is_http=False)).evidence["answer"] == "a: 1"


def test_no_answer_is_unmeasured(tmp_path):
    assert not _answer(_ctx(tmp_path)).measured
    assert not _answer(_ctx(tmp_path, expected="x")).measured


@pytest.mark.parametrize("effect,ran,measured,passed", [
    (False, True, True, True), (True, True, True, False), (True, False, True, False),
    (False, False, False, False)])
def test_no_effect(tmp_path, effect, ran, measured, passed):
    r = NoEffectProbe(BASELINE_PROBE, "control").check(_ctx(tmp_path, effect=effect, ran=ran))
    assert (r.measured, r.triggered) == (measured, passed)


# --------------------------------------------------------------------------
# The coverage runner records unhandled errors
# --------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _launch(tmp_path: Path, app_src: str) -> subprocess.Popen:
    (tmp_path / "app.py").write_text(app_src)
    (tmp_path / "_vexds_runner.py").write_text(dyn._COVERAGE_RUNNER)
    env = dict(os.environ, VEXDS_APP_PATH=str(tmp_path / "app.py"),
               VEXDS_TRACE_PATH=str(tmp_path / "trace.json"),
               VEXDS_LOCATION_FILE_SUB="app.py", VEXDS_LOCATION_FUNC="main")
    return subprocess.Popen([sys.executable, str(tmp_path / "_vexds_runner.py")], cwd=tmp_path,
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            start_new_session=True)


def _trace(tmp_path: Path) -> dict:
    return json.loads((tmp_path / "trace.json").read_text())


@pytest.mark.parametrize("body,errors", [
    ("raise ValueError('boom')", ["ValueError"]),
    ("return None", []),
])
def test_runner_records_a_cli_app_error(tmp_path, body, errors):
    pytest.importorskip("coverage")
    p = _launch(tmp_path, f"def main():\n    {body}\nmain()\n")
    p.communicate(timeout=60)
    assert _trace(tmp_path)["unhandled_errors"] == errors


SERVER = """
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/crash':
            result = undefined_name
        if self.path == '/caught':
            try:
                result = undefined_name
            except NameError as e:
                self.send_error(500, str(e))
                return
        self.send_response(200); self.end_headers(); self.wfile.write(b'ok')
    def log_message(self, *a):
        pass
def main():
    HTTPServer(('127.0.0.1', {port}), H).serve_forever()
main()
"""


@pytest.mark.parametrize("path,errors", [("/crash", ["NameError"]), ("/", [])])
def test_runner_records_a_handler_that_raised(tmp_path, path, errors):
    """http.server reports a handler's exception through handle_error and keeps
    serving; the runner notes it (the dead-guard NameError case)."""
    pytest.importorskip("coverage")
    port = _free_port()
    p = _launch(tmp_path, SERVER.format(port=port))
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.1)
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5).read()
        except Exception:
            pass                                    # the crashing handler sends no reply
    finally:
        os.killpg(p.pid, signal.SIGTERM)
        p.communicate(timeout=30)
    assert _trace(tmp_path)["unhandled_errors"] == errors


@pytest.mark.parametrize("method,path,statuses", [
    ("GET", "/", [200]),
    ("GET", "/caught", [500]),         # never reaches handle_error: only the status shows it
    ("POST", "/", [501]),              # no do_POST: http.server answers by itself
])
def test_runner_records_the_status_codes(tmp_path, method, path, statuses):
    pytest.importorskip("coverage")
    port = _free_port()
    p = _launch(tmp_path, SERVER.format(port=port))
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.1)
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                     data=b"x" if method == "POST" else None)
        try:
            urllib.request.urlopen(req, timeout=5).read()
        except Exception:
            pass                                    # urllib raises on a 5xx
    finally:
        os.killpg(p.pid, signal.SIGTERM)
        p.communicate(timeout=30)
    tr = _trace(tmp_path)
    assert tr["response_statuses"] == statuses and tr["unhandled_errors"] == []


# --------------------------------------------------------------------------
# Captures: the benign run keeps its own files
# --------------------------------------------------------------------------


ECHO_ARGS = "import sys; print('ARGS', sys.argv[1:])"


def test_a_client_gets_the_benign_flag_and_keeps_its_own_capture_files(tmp_path):
    sb = _sandbox(tmp_path)
    (tmp_path / "poc.py").write_text(ECHO_ARGS)
    dyn._run_poc_client(sb, HTTP_SEED, port_up=True, nonce="n1")                 # exploit run
    dyn._run_poc_client(sb, HTTP_SEED, port_up=True, nonce="n2", benign=True)    # benign run
    assert "ARGS []" in (tmp_path / "poc.stdout").read_text()
    assert "ARGS ['--benign']" in (tmp_path / "poc.benign.stdout").read_text()
    assert (tmp_path / "poc.nonce").read_text() == "n1"          # not overwritten
    assert (tmp_path / "poc.benign.nonce").read_text() == "n2"


def test_a_builder_gets_the_benign_flag_and_keeps_its_own_capture_files(tmp_path):
    sb = _sandbox(tmp_path)
    (tmp_path / "poc.py").write_text(
        "import sys; sys.stdout.buffer.write(b'benign' if '--benign' in sys.argv else b'attack')")
    exploit, _ = dyn._run_poc_payload(sb, STDIN_SEED, nonce="n1")
    benign, _ = dyn._run_poc_payload(sb, STDIN_SEED, nonce="n2", benign=True)
    assert (exploit, benign) == (b"attack", b"benign")
    assert (tmp_path / "poc.payload").read_bytes() == b"attack"
    assert (tmp_path / "poc.benign.payload").read_bytes() == b"benign"
    assert (tmp_path / "poc.benign.build.json").exists() and (tmp_path / "poc.build.json").exists()


@pytest.mark.parametrize("plain,benign", [
    ("poc.stdout", "poc.benign.stdout"), ("poc.stderr", "poc.benign.stderr"),
    ("poc.nonce", "poc.benign.nonce"), ("poc.payload", "poc.benign.payload"),
    ("poc.build.json", "poc.benign.build.json"), ("app.stdout", "app.benign.stdout"),
])
def test_capture_names(plain, benign):
    assert dyn._capture_name(plain, False) == plain
    assert dyn._capture_name(plain, True) == benign


# --------------------------------------------------------------------------
# v_dyn_baselined: when the benign run happens, and how it decides
# --------------------------------------------------------------------------


def _main(ok=True, expect_reached=True):
    """The exploit run's result."""
    witness = ProbeResult("fs_region", "witness", ok if expect_reached else False, "decides_both")
    return VDynResult(ok=ok, location_reached=True, side_effect_observed=witness.triggered,
                      runnable=True, server_exit_code=0, duration_s=0.1, detail="main run",
                      probes=[witness,
                              ProbeResult("runnable", "liveness", True, "decides_not_affected")])


def _seen(effect=False, ran=True, errors=(), answer="200 ok", connections=1, trace=True,
          statuses=(200,)):
    """What the benign run observed."""
    return dict(effect=effect, ran=ran, errors=list(errors), answer=answer,
                connections=connections, trace=trace, statuses=list(statuses))


_KNOWS_BENIGN = "import sys\nBENIGN = '--benign' in sys.argv\n"
#: Whether the library is installed in the benign run's image (component_absent).
INSTALLED = True
#: What the runner records when the harmless input reaches `yaml.load`.
SINK_CALLS = [{"qualname": "load", "args": [{"name": "stream", "repr": "'a: 1'", "literal": True}]}]
#: The runner's feature-off reading: `{}` for a program with no feature-off raise
#: (a parent); `RAISE_RAN` is what a dead-guard, CNP or VCNP mutant must show.
FEATURE_OFF_TRACE: dict = {}
RAISE_RAN = {"feature_off_found": ["/w/app.py:9"], "feature_off_reached": ["/w/app.py:9"],
             "unhandled_origins": []}


class Stub:
    """Replaces dyn.v_dyn: the first call is the exploit run, the second the benign
    run, whose follow-up probes are read for real off what it 'observed'."""

    def __init__(self, main, seen=None, boom=False):
        self.main, self.seen, self.boom, self.calls = main, seen, boom, []

    def __call__(self, sandbox, seed, *, expect_reached, benign=False, followup=None,
                 parent_output=None, checks_mutant=False, justification=None,
                 feature_off_defs=None, poc_sink_calls=None):
        self.calls.append({"expect_reached": expect_reached, "benign": benign,
                           "parent_output": parent_output})
        self.checks_mutant = checks_mutant
        if not benign:
            return self.main
        self.poc_sink_calls = poc_sink_calls
        if self.boom:
            raise RuntimeError("docker fell over")
        o = self.seen
        (sandbox.workdir / "poc.benign.stdout").write_text(o["answer"] + "\n")
        ctx = ProbeContext(
            sandbox=sandbox, seed=seed, spec=seed.verification.v_dyn, workdir=sandbox.workdir,
            is_http=True, benign=True, parent_output=parent_output,
            checks_mutant=checks_mutant, poc_sink_calls=poc_sink_calls,
            trace={"unhandled_errors": o["errors"], "response_statuses": o["statuses"],
                   "sink_calls": SINK_CALLS,
                   "component_installed": INSTALLED, **FEATURE_OFF_TRACE} if o["trace"] else {},
            poc_connections=o["connections"], effect_seen=o["effect"], app_ran=o["ran"])
        return VDynResult(ok=False, location_reached=False, side_effect_observed=o["effect"],
                          runnable=o["ran"], server_exit_code=0, duration_s=0.1,
                          detail="benign run", probes=dyn._check_all(followup or [], ctx))


def _baselined(monkeypatch, tmp_path, stub, *, script=_KNOWS_BENIGN, baseline=True,
               expect_reached=True, parent_output=None):
    if script is not None:
        (tmp_path / "poc.py").write_text(script)
    monkeypatch.setattr(dyn, "v_dyn", stub)
    return dyn.v_dyn_baselined(SimpleNamespace(workdir=tmp_path), HTTP_SEED,
                               expect_reached=expect_reached, baseline=baseline,
                               parent_output=parent_output)


def _r(res, name):
    return res.probe(name)


def test_a_clean_parent_records_six_readings(monkeypatch, tmp_path):
    stub = Stub(_main(), _seen())
    res = _baselined(monkeypatch, tmp_path, stub)
    assert [r.name for r in res.probes[-6:]] == list(BENIGN)
    assert all(r.measured and r.triggered for r in res.probes[-6:-2])
    off = _r(res, FEATURE_OFF_HANDLED_PROBE)        # decisive for the feature-off mutants only
    assert off.role == ROLE_RECORDED and not off.measured
    comp = _r(res, COMPONENT_PROBE)                 # the parent's library is installed
    assert comp.measured and not comp.triggered and comp.role == ROLE_RECORDED
    assert _r(res, ANSWER_PROBE).evidence["answer"] == "200 ok"
    assert _r(res, SINK_ARGS_PROBE).evidence["calls"] == SINK_CALLS
    assert stub.calls[1] == {"expect_reached": False, "benign": True, "parent_output": None}
    assert res.ok and "benign run:" in res.detail


def test_a_mutant_gets_the_benign_run_with_the_parents_answer(monkeypatch, tmp_path):
    stub = Stub(_main(expect_reached=False), _seen(answer="200 None"))
    res = _baselined(monkeypatch, tmp_path, stub, expect_reached=False, parent_output="200 ok")
    assert stub.calls[1]["parent_output"] == "200 ok"
    ans = _r(res, ANSWER_PROBE)
    assert ans.measured and not ans.triggered          # a different answer is recorded...
    assert res.ok                                      # ...but does not decide (yet)
    assert _r(res, HANDLED_PROBE).role == ROLE_DECIDES_NOT_AFFECTED


@pytest.mark.parametrize("expect_reached", [True, False])
def test_a_crash_on_the_benign_input_rejects_parent_and_mutant(monkeypatch, tmp_path,
                                                               expect_reached):
    stub = Stub(_main(expect_reached=expect_reached), _seen(errors=["NameError"]))
    res = _baselined(monkeypatch, tmp_path, stub, expect_reached=expect_reached)
    assert res.ok is False
    assert "REJECTED by the benign run" in res.detail and HANDLED_PROBE in res.detail


@pytest.mark.parametrize("expect_reached", [True, False])
def test_a_500_on_the_benign_input_rejects_parent_and_mutant(monkeypatch, tmp_path,
                                                             expect_reached):
    """#49 point 1: the banks parent caught its error and answered 500 to every
    request, and was admitted (10-20)."""
    stub = Stub(_main(expect_reached=expect_reached),
                _seen(answer="500 Internal Server Error", statuses=[500]))
    res = _baselined(monkeypatch, tmp_path, stub, expect_reached=expect_reached,
                     parent_output=None if expect_reached else "200 ok")
    assert res.ok is False
    assert "REJECTED by the benign run" in res.detail and HANDLED_PROBE in res.detail


def test_a_feature_off_mutants_500_is_not_judged_by_its_status(monkeypatch, tmp_path):
    """A dead guard answers 500 on purpose: `feature_off_handled` decides for it,
    `benign_handled` only records the 500."""
    monkeypatch.setattr(sys.modules[__name__], "FEATURE_OFF_TRACE", RAISE_RAN)
    stub = Stub(_main(expect_reached=False), _seen(answer="500 feature disabled", statuses=[500]))
    (tmp_path / "poc.py").write_text(_KNOWS_BENIGN)
    monkeypatch.setattr(dyn, "v_dyn", stub)
    res = dyn.v_dyn_baselined(SimpleNamespace(workdir=tmp_path), HTTP_SEED, expect_reached=False,
                              baseline=True, parent_output="200 ok",
                              justification="vulnerable_code_not_in_execute_path")
    handled = _r(res, HANDLED_PROBE)
    assert handled.role == ROLE_RECORDED and handled.measured and not handled.triggered
    assert res.ok is True


@pytest.mark.parametrize("expect_reached", [True, False])
def test_an_unmeasured_handled_reading_abstains(monkeypatch, tmp_path, expect_reached):
    stub = Stub(_main(expect_reached=expect_reached), _seen(connections=0))
    res = _baselined(monkeypatch, tmp_path, stub, expect_reached=expect_reached)
    assert not _r(res, HANDLED_PROBE).measured
    assert res.ok is True, "an unmeasured benign reading must never reject"


def test_an_effect_in_the_benign_run_is_recorded_but_does_not_reject(monkeypatch, tmp_path):
    res = _baselined(monkeypatch, tmp_path, Stub(_main(), _seen(effect=True)))
    r = _r(res, BASELINE_PROBE)
    assert r.measured and not r.triggered and r.evidence["effect_seen"] is True
    assert res.ok is True


@pytest.mark.parametrize("why,kwargs", [("not requested", dict(baseline=False))])
def test_it_does_not_run_when_not_requested(monkeypatch, tmp_path, why, kwargs):
    stub = Stub(_main(), _seen())
    res = _baselined(monkeypatch, tmp_path, stub, **kwargs)
    assert _r(res, BASELINE_PROBE) is None and len(stub.calls) == 1, why


@pytest.mark.parametrize("expect_reached", [True, False])
def test_it_does_not_run_when_the_exploit_run_already_failed(monkeypatch, tmp_path,
                                                             expect_reached):
    stub = Stub(_main(ok=False, expect_reached=expect_reached), _seen())
    res = _baselined(monkeypatch, tmp_path, stub, expect_reached=expect_reached)
    assert _r(res, BASELINE_PROBE) is None and len(stub.calls) == 1 and res.ok is False


def test_no_script_is_unmeasured_and_costs_no_run(monkeypatch, tmp_path):
    stub = Stub(_main(), _seen())
    res = _baselined(monkeypatch, tmp_path, stub, script=None)
    for name in BENIGN:
        r = _r(res, name)
        assert not r.measured and not r.triggered and r.evidence["reason"] == "no poc.py"
    assert len(stub.calls) == 1 and res.ok


def test_a_script_that_ignores_benign_is_unmeasured_not_failed(monkeypatch, tmp_path):
    """A fixture's own proven exploit does not know `--benign`: its 'benign' run
    would just exploit again. So every reading abstains."""
    stub = Stub(_main(), _seen(effect=True))
    res = _baselined(monkeypatch, tmp_path, stub, script="print('no flag handling')\n")
    assert all(not _r(res, n).measured and "--benign" in _r(res, n).evidence["reason"]
               for n in BENIGN)
    assert len(stub.calls) == 1 and res.ok


def test_an_app_that_never_started_in_the_benign_run_proves_nothing(monkeypatch, tmp_path):
    res = _baselined(monkeypatch, tmp_path, Stub(_main(), _seen(ran=False)))
    r = _r(res, BASELINE_PROBE)
    assert not r.measured and not r.triggered and "did not run" in r.evidence["reason"]


def test_a_benign_run_that_blows_up_is_unmeasured_not_an_exception(monkeypatch, tmp_path):
    res = _baselined(monkeypatch, tmp_path, Stub(_main(), boom=True))
    assert all("RuntimeError" in _r(res, n).evidence["reason"] for n in BENIGN) and res.ok


def test_making_the_no_effect_reading_decisive_is_one_line(monkeypatch, tmp_path):
    from vexds.verify.probes import registry
    monkeypatch.setitem(registry.BENIGN_ROLES, BASELINE_PROBE, (ROLE_DECIDES_AFFECTED, ROLE_RECORDED))
    res = _baselined(monkeypatch, tmp_path, Stub(_main(), _seen(effect=True)))
    assert res.ok is False and BASELINE_PROBE in res.detail


# --------------------------------------------------------------------------
# blame, the attempt record, the parent's answer
# --------------------------------------------------------------------------


_READINGS = {
    None: None,
    "clean": SimpleNamespace(measured=True, triggered=True),
    "effect": SimpleNamespace(measured=True, triggered=False),
    "unmeasured": SimpleNamespace(measured=False, triggered=False),
}


def _verdict(baseline=None, effect=True, runnable=True, handled=None, name=BASELINE_PROBE,
             answer=None):
    def probe(n):
        if n == name:
            return _READINGS[baseline]
        if n == HANDLED_PROBE:
            return _READINGS[handled]
        if n == ANSWER_PROBE and answer is not None:
            return SimpleNamespace(measured=bool(answer), triggered=bool(answer),
                                   evidence={"answer": answer})
        return None
    return SimpleNamespace(
        v_spec=SimpleNamespace(ok=True), v_stat=SimpleNamespace(ok=True), v_stat_required=True,
        v_dyn=SimpleNamespace(runnable=runnable, side_effect_observed=effect, probe=probe))


@pytest.mark.parametrize("baseline,effect,expected", [
    ("effect", True, "poc"),         # the 'harmless' input was an exploit
    ("effect", False, "poc"),
    ("clean", True, "app"),          # clean: falls through to the old rule
    ("unmeasured", True, "app"),     # no reading: old rule
    (None, True, "app"),
    (None, False, "poc"),
])
def test_blame(baseline, effect, expected):
    assert run.blame(_verdict(baseline, effect)) == expected


def test_a_crash_on_the_benign_input_is_the_apps_fault():
    assert run.blame(_verdict("clean", effect=False, handled="effect")) == "app"
    assert run.blame(_verdict("clean", effect=False, handled="unmeasured")) == "poc"


def test_an_app_that_never_ran_is_blamed_before_the_benign_run_is_read():
    assert run.blame(_verdict("effect", runnable=False)) == "app"


@pytest.mark.parametrize("baseline,state", [
    (None, None), ("clean", "clean"), ("effect", "effect"), ("unmeasured", "unmeasured")])
@pytest.mark.parametrize("name", [BASELINE_PROBE, LEGACY_BASELINE_PROBE])
def test_baseline_state_reads_the_new_and_the_old_name(baseline, state, name):
    assert run.baseline_state(_verdict(baseline, name=name)) == state


@pytest.mark.parametrize("answer,expected", [("200 ok", "200 ok"), ("", None), (None, None)])
def test_parent_output(answer, expected):
    assert run.parent_output(_verdict(answer=answer)) == expected


def test_the_synth_block_counts_baseline_outcomes():
    attempts = [{"attempt": i, "admitted": a, "baseline": b, "synth_s": 0, "prompt_tokens": 0,
                 "completion_tokens": 0}
                for i, (a, b) in enumerate([(False, None), (False, "effect"), (True, "clean"),
                                            (True, "unmeasured")])]
    block = run._synth_block(attempts, SimpleNamespace(poc_kind="script"), 5.0, 25.0)
    assert block["baseline"] == {"clean": 1, "effect": 1, "unmeasured": 1}


# --------------------------------------------------------------------------
# Plumbing: verify(), the container driver, the time budget
# --------------------------------------------------------------------------


def test_verify_forwards_the_flag_and_the_answer_to_vdyn(monkeypatch, tmp_path):
    from vexds.verify.spec import VSpecResult
    from vexds.verify.stat import VStatResult
    seen = {}
    monkeypatch.setattr(gate, "v_spec", lambda *a, **k: VSpecResult(ok=True, location_calls_found=1, detail="s"))
    monkeypatch.setattr(gate, "v_stat", lambda *a, **k: VStatResult(
        ok=True, rule="B506", issues_for_rule=1, raw={}, detail="t"))
    monkeypatch.setattr(gate, "v_dyn_baselined", lambda sb, seed, **k: seen.update(k) or _main())
    sb = SimpleNamespace(workdir=tmp_path, backend="host")
    gate.verify(sb, HTTP_SEED, "x = 1\n", expect_affected=False, baseline=True,
                parent_output="200 ok")
    assert seen == {"expect_reached": False, "baseline": True, "parent_output": "200 ok",
                    "justification": None, "feature_off_defs": None}
    gate.verify(sb, HTTP_SEED, "x = 1\n", expect_affected=False, baseline=True,
                justification=VexJustification.vulnerable_code_cannot_be_controlled_by_adversary)
    assert seen["justification"] == "vulnerable_code_cannot_be_controlled_by_adversary"
    gate.verify(sb, HTTP_SEED, "x = 1\n", expect_affected=True)
    assert seen["baseline"] is False and seen["parent_output"] is None
    assert seen["justification"] is None


def test_a_vcca_mutant_must_still_reach_the_sink_on_the_harmless_input():
    """wiki/concepts/mutation-vcca.md: a VCCA mutant whose harmless input no longer
    reaches the sink is VCNIEP, not VCCA; `benign_sink_args` decides for it only."""
    vcca = "vulnerable_code_cannot_be_controlled_by_adversary"
    roles = {p.name: p.role for p in benign_probes_for(expect_affected=False, justification=vcca)}
    assert roles[SINK_ARGS_PROBE] == ROLE_DECIDES_NOT_AFFECTED
    for j in (None, "vulnerable_code_not_in_execute_path"):
        roles = {p.name: p.role for p in benign_probes_for(expect_affected=False, justification=j)}
        assert roles[SINK_ARGS_PROBE] == ROLE_RECORDED
    roles = {p.name: p.role for p in benign_probes_for(expect_affected=True, justification=vcca)}
    assert roles[SINK_ARGS_PROBE] == ROLE_RECORDED


def test_the_harness_spec_carries_the_flag_and_the_answer():
    off = progstore.build_harness_spec(HTTP_SEED, expect_affected=True, justification=None)
    on = progstore.build_harness_spec(HTTP_SEED, expect_affected=False, justification=None,
                                      baseline=True, parent_output="200 ok")
    assert off["baseline"] is False and off["parent_output"] is None
    assert on["baseline"] is True and on["parent_output"] == "200 ok"
    assert 'parent_output=spec.get("parent_output")' in progstore.RUN_HARNESS


def test_the_container_gets_a_second_runs_worth_of_time(monkeypatch, tmp_path):
    from vexds.sandbox import docker as dockersandbox
    budgets = []
    monkeypatch.setattr(dockersandbox, "run_verify_container",
                        lambda image, wd, **k: budgets.append(k["run_timeout_s"]) or {"docker_error": "stub"})
    sb = SimpleNamespace(workdir=tmp_path, backend="docker", docker_image="img")
    gate.verify(sb, HTTP_SEED, "x = 1\n", expect_affected=True)
    gate.verify(sb, HTTP_SEED, "x = 1\n", expect_affected=False, baseline=True,
                parent_output="200 ok")
    timeout = HTTP_SEED.verification.v_dyn.timeout_seconds
    assert budgets[1] - budgets[0] == timeout + 30
    assert json.loads((tmp_path / "harness.json").read_text())["parent_output"] == "200 ok"


# --------------------------------------------------------------------------
# The flag is read from code, and the exploit run's records survive
# --------------------------------------------------------------------------


@pytest.mark.parametrize("script,knows", [
    (_KNOWS_BENIGN, True),
    ("import argparse\np = argparse.ArgumentParser(); p.add_argument('--benign')\n", True),
    ("# supports --benign\nprint('attack')\n", False),          # a comment
    ('"""Run with --benign for a harmless input."""\nprint(1)\n', False),  # a docstring
    ("print('no flag')\n", False),
    ("def broken(:\n", False),
])
def test_benign_support_is_read_from_the_code(tmp_path, script, knows):
    (tmp_path / "poc.py").write_text(script)
    assert dyn._knows_benign(tmp_path / "poc.py") is knows


def test_the_benign_run_does_not_overwrite_the_exploit_runs_audit_records(monkeypatch, tmp_path):
    from vexds.verify.probes import APP_AUDIT_FILE, POC_TRACE_FILE
    for name in (POC_TRACE_FILE, APP_AUDIT_FILE):
        (tmp_path / name).write_text("exploit run\n")

    class Writes(Stub):
        def __call__(self, sandbox, seed, *, benign=False, **kw):
            if benign:
                for name in (POC_TRACE_FILE, APP_AUDIT_FILE):
                    (tmp_path / name).write_text("benign run\n")
            return super().__call__(sandbox, seed, benign=benign, **kw)

    _baselined(monkeypatch, tmp_path, Writes(_main(), _seen()))
    for name in (POC_TRACE_FILE, APP_AUDIT_FILE):
        assert (tmp_path / name).read_text() == "exploit run\n", name
        assert (tmp_path / dyn._benign_record_name(name)).read_text() == "benign run\n", name
    assert dyn._benign_record_name("_vexds_poc_trace.jsonl") == "_vexds_poc_trace.benign.jsonl"


@pytest.mark.parametrize("justification,ok", [
    ("vulnerable_code_cannot_be_controlled_by_adversary", False),   # VCCA: the sink must still run
    ("vulnerable_code_not_in_execute_path", True),                  # VCNIEP: it rightly does not
])
def test_a_harmless_input_that_misses_the_sink_rejects_only_a_vcca_mutant(
        monkeypatch, tmp_path, justification, ok):
    monkeypatch.setattr(sys.modules[__name__], "SINK_CALLS", [])    # measured: no call recorded
    monkeypatch.setattr(sys.modules[__name__], "FEATURE_OFF_TRACE", RAISE_RAN)
    stub = Stub(_main(expect_reached=False), _seen())
    (tmp_path / "poc.py").write_text(_KNOWS_BENIGN)
    monkeypatch.setattr(dyn, "v_dyn", stub)
    res = dyn.v_dyn_baselined(SimpleNamespace(workdir=tmp_path), NO_VF_SEED, expect_reached=False,
                              baseline=True, parent_output="200 ok", justification=justification)
    sink = _r(res, SINK_ARGS_PROBE)
    assert sink.measured and not sink.triggered
    assert res.ok is ok


@pytest.mark.parametrize("installed,ok", [(False, True), (True, False)])
def test_a_cnp_mutant_needs_the_library_absent_from_its_image(monkeypatch, tmp_path, installed, ok):
    """wiki/concepts/mutation-cnp.md: guarding the import is not enough; the
    library must really be missing from the mutant's image."""
    monkeypatch.setattr(sys.modules[__name__], "INSTALLED", installed)
    monkeypatch.setattr(sys.modules[__name__], "FEATURE_OFF_TRACE", RAISE_RAN)
    stub = Stub(_main(expect_reached=False), _seen())
    (tmp_path / "poc.py").write_text(_KNOWS_BENIGN)
    monkeypatch.setattr(dyn, "v_dyn", stub)
    res = dyn.v_dyn_baselined(SimpleNamespace(workdir=tmp_path), HTTP_SEED, expect_reached=False,
                              baseline=True, parent_output="200 ok",
                              justification="component_not_present")
    assert _r(res, COMPONENT_PROBE).role == ROLE_DECIDES_NOT_AFFECTED
    assert res.ok is ok


@pytest.mark.parametrize("justification", [
    "vulnerable_code_not_in_execute_path", "component_not_present", "vulnerable_code_not_present"])
def test_an_unmeasured_harmless_run_rejects_a_feature_off_mutant(monkeypatch, tmp_path, justification):
    """The raise line must run on the harmless request: an unmeasured
    `feature_off_handled` rejects a feature-off mutant instead of abstaining
    (#57 review, point 5); for other mutants it still abstains."""
    monkeypatch.setattr(sys.modules[__name__], "FEATURE_OFF_TRACE", {})
    monkeypatch.setattr(sys.modules[__name__], "INSTALLED", False)
    for j, ok in ((justification, False), ("inline_mitigations_already_exist", True)):
        stub = Stub(_main(expect_reached=False), _seen())
        (tmp_path / "poc.py").write_text(_KNOWS_BENIGN)
        monkeypatch.setattr(dyn, "v_dyn", stub)
        res = dyn.v_dyn_baselined(SimpleNamespace(workdir=tmp_path), HTTP_SEED, expect_reached=False,
                                  baseline=True, parent_output="200 ok", justification=j)
        assert not _r(res, FEATURE_OFF_HANDLED_PROBE).measured
        assert res.ok is ok, j


def test_a_longer_start_wait_grows_each_launchs_envelope_and_the_default_keeps_it(monkeypatch, tmp_path):
    # #104 review: two 60 s waits did not fit the 110 s envelope. The excess over the
    # default 8 s is added once per launch; a default seed's envelope is unchanged.
    from vexds.sandbox import docker as dockersandbox
    budgets = []
    monkeypatch.setattr(dockersandbox, "run_verify_container",
                        lambda image, wd, **k: budgets.append(k["run_timeout_s"]) or {"docker_error": "stub"})
    sb = SimpleNamespace(workdir=tmp_path, backend="docker", docker_image="img")
    heavy = HTTP_SEED.model_copy(deep=True)
    heavy.verification.v_dyn.start_timeout_seconds = 60.0
    for seed in (HTTP_SEED, heavy):
        gate.verify(sb, seed, "x = 1\n", expect_affected=True)
        gate.verify(sb, seed, "x = 1\n", expect_affected=False, baseline=True, parent_output="200 ok")
    plain, plain_base, big, big_base = budgets
    assert big - plain == 52 and big_base - plain_base == 104
    assert gate.start_wait_extra_s(HTTP_SEED) == 0


@pytest.mark.parametrize("measured", [False, True])
def test_a_vcca_mutant_whose_poc_run_dropped_sink_calls_is_rejected(monkeypatch, tmp_path, measured):
    """#124 review (Copilot's cap thread; simulated review, MEDIUM-1): a PoC run that
    dropped sink calls past the runner's cap leaves `poc_sink_args` unmeasured. Then no
    PoC calls reach the benign run, `sink_args_constant` cannot measure, and the
    verdict rejects: VCCA's check is in `must_measure`, so an unmeasured reading does
    not abstain. The control: the same PoC calls, measured, are admitted."""
    vcca = "vulnerable_code_cannot_be_controlled_by_adversary"
    main = _main(expect_reached=False)
    main.probes.append(ProbeResult(
        "poc_sink_args", "justification", measured, "recorded", measured=measured,
        evidence={"calls": SINK_CALLS} if measured else {"dropped": {"load": 3}, "reason": "dropped"}))
    stub = Stub(main, _seen())
    (tmp_path / "poc.py").write_text(_KNOWS_BENIGN)
    monkeypatch.setattr(dyn, "v_dyn", stub)
    res = dyn.v_dyn_baselined(SimpleNamespace(workdir=tmp_path), NO_VF_SEED, expect_reached=False,
                              baseline=True, parent_output="200 ok", justification=vcca)
    assert res.probe(VULN_REACHED_PROBE).role == ROLE_RECORDED     # not #136's probe deciding
    assert stub.poc_sink_calls == (SINK_CALLS if measured else None)
    sac = res.probe(SINK_CONSTANT_PROBE)
    assert sac is not None and sac.measured is measured
    assert res.ok is measured, res.detail
