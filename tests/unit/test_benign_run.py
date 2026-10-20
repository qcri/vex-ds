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
    SINK_ARGS_PROBE, VCNP_HANDLED_PROBE,
    ROLE_ATTRIBUTION, ROLE_LIVENESS, ROLE_SUPPORTING, NoEffectProbe, ProbeContext,
    ProbeResult, RequestHandledProbe, SameAnswerProbe, benign_probes_for, load_catalogue,
    probes_for)
from vexds.verify.probes.rerun import APP_BENIGN_STDOUT, POC_BENIGN_STDOUT

REPO = Path(__file__).resolve().parents[2]
HTTP_SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))
STDIN_SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cli_stdin_cve_2020_14343.yaml").read_text()))
BENIGN = (BASELINE_PROBE, HANDLED_PROBE, ANSWER_PROBE, SINK_ARGS_PROBE, COMPONENT_PROBE,
          VCNP_HANDLED_PROBE)


def _sandbox(tmp_path: Path) -> Sandbox:
    return Sandbox(library_purl="pkg:pypi/x", library_version="1",
                   venv_dir=Path(sys.prefix), workdir=tmp_path)


# --------------------------------------------------------------------------
# The menu: catalogue entries and roles per direction
# --------------------------------------------------------------------------


def test_the_catalogue_lists_the_benign_and_fixed_runs():
    cat = load_catalogue()
    assert cat["benign_run"] == list(BENIGN)
    assert cat["fixed_run"] == ["fixed_no_effect"]
    for name in (*BENIGN, "fixed_no_effect"):
        assert name in cat["probes"], name
    assert cat["probes"]["fixed_no_effect"]["check"] == cat["probes"][BASELINE_PROBE]["check"]


def test_the_follow_up_probes_are_not_part_of_the_exploit_run():
    exploit = {p.name for p in probes_for(HTTP_SEED)}
    assert not exploit & {*BENIGN, "fixed_no_effect"}


@pytest.mark.parametrize("expect_affected,roles", [
    (True, [ROLE_SUPPORTING, ROLE_ATTRIBUTION, ROLE_SUPPORTING, ROLE_SUPPORTING, ROLE_SUPPORTING,
            ROLE_SUPPORTING]),
    (False, [ROLE_SUPPORTING, ROLE_LIVENESS, ROLE_SUPPORTING, ROLE_SUPPORTING, ROLE_SUPPORTING,
             ROLE_SUPPORTING]),
])
def test_roles_per_direction(expect_affected, roles):
    probes = benign_probes_for(expect_affected=expect_affected)
    assert [p.name for p in probes] == list(BENIGN)
    assert [p.role for p in probes] == roles
    assert set(BENIGN_ROLES) == set(BENIGN)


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
    return RequestHandledProbe(HANDLED_PROBE, "availability", ROLE_LIVENESS).check(ctx)


def test_handled_http_clean(tmp_path):
    r = _handled(_ctx(tmp_path))
    assert r.measured and r.triggered


def test_handled_http_a_handler_that_raised(tmp_path):
    r = _handled(_ctx(tmp_path, trace={"unhandled_errors": ["NameError"]}))
    assert r.measured and not r.triggered and r.evidence["errors"] == ["NameError"]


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


# C1: a dead-guard mutant whose app catches the sentinel's TypeError and answers
# with its message raised nothing the runner could see.
SENTINEL_ANSWER = "error: 'object' object is not subscriptable"


@pytest.mark.parametrize("is_http,stdout", [(True, POC_BENIGN_STDOUT), (False, APP_BENIGN_STDOUT)])
def test_handled_fails_a_mutant_that_answers_with_a_misused_sentinel(tmp_path, is_http, stdout):
    (tmp_path / stdout).write_text(SENTINEL_ANSWER + "\n")
    r = _handled(_ctx(tmp_path, is_http=is_http, exit_code=0, expected="ok", mutant=True))
    assert r.measured and not r.triggered and "sentinel" in r.evidence["reason"]


def test_handled_ignores_the_sentinel_text_when_the_parent_says_it_too(tmp_path):
    (tmp_path / POC_BENIGN_STDOUT).write_text("schema: type 'object'\n")
    r = _handled(_ctx(tmp_path, expected="schema: type 'object'", mutant=True))
    assert r.measured and r.triggered


ERROR_PAGE = ("<!DOCTYPE HTML>\n<html><body>\n<h1>Error response</h1>\n"
              "<p>Message: schema error: expected type 'object'.</p>\n</body></html>\n")


def test_a_mutant_printing_the_parents_own_error_page_is_not_rejected(tmp_path):
    """#42 review, second round, point 2: the sentinel exemption compares with the
    parent's WHOLE output, not its last line (`</body></html>`)."""
    (tmp_path / POC_BENIGN_STDOUT).write_text(ERROR_PAGE)
    assert _handled(_ctx(tmp_path, expected=ERROR_PAGE.strip(), mutant=True)).triggered
    # The same page from a mutant whose parent answered something else is rejected.
    assert not _handled(_ctx(tmp_path, expected="200 ok", mutant=True)).triggered


def test_the_parent_records_its_whole_output_and_the_answer_is_taken_alike(tmp_path):
    (tmp_path / POC_BENIGN_STDOUT).write_text(ERROR_PAGE)
    parent = SameAnswerProbe(ANSWER_PROBE, "diagnostics", ROLE_SUPPORTING).check(_ctx(tmp_path))
    assert parent.evidence["output"] == ERROR_PAGE.strip()
    assert parent.evidence["answer"] == "</body></html>"
    mutant = SameAnswerProbe(ANSWER_PROBE, "diagnostics", ROLE_SUPPORTING).check(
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
    return SameAnswerProbe(ANSWER_PROBE, "availability", ROLE_SUPPORTING).check(ctx)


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
    r = NoEffectProbe(BASELINE_PROBE, "attribution").check(_ctx(tmp_path, effect=effect, ran=ran))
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
    required = ProbeResult("fs_region", "integrity", ok if expect_reached else False, "required")
    return VDynResult(ok=ok, location_reached=True, side_effect_observed=required.triggered,
                      runnable=True, server_exit_code=0, duration_s=0.1, detail="main run",
                      probes=[required, ProbeResult("runnable", "liveness", True, "liveness")])


def _seen(effect=False, ran=True, errors=(), answer="200 ok", connections=1, trace=True):
    """What the benign run observed."""
    return dict(effect=effect, ran=ran, errors=list(errors), answer=answer,
                connections=connections, trace=trace)


_KNOWS_BENIGN = "import sys\nBENIGN = '--benign' in sys.argv\n"
#: Whether the library is installed in the benign run's image (component_absent).
INSTALLED = True
#: What the runner records when the harmless input reaches `yaml.load`.
SINK_CALLS = [{"qualname": "load", "args": [{"name": "stream", "repr": "'a: 1'", "literal": True}]}]


class Stub:
    """Replaces dyn.v_dyn: the first call is the exploit run, the second the benign
    run, whose follow-up probes are read for real off what it 'observed'."""

    def __init__(self, main, seen=None, boom=False):
        self.main, self.seen, self.boom, self.calls = main, seen, boom, []

    def __call__(self, sandbox, seed, *, expect_reached, benign=False, followup=None,
                 parent_output=None, checks_mutant=False, justification=None):
        self.calls.append({"expect_reached": expect_reached, "benign": benign,
                           "parent_output": parent_output})
        self.checks_mutant = checks_mutant
        if not benign:
            return self.main
        if self.boom:
            raise RuntimeError("docker fell over")
        o = self.seen
        (sandbox.workdir / "poc.benign.stdout").write_text(o["answer"] + "\n")
        ctx = ProbeContext(
            sandbox=sandbox, seed=seed, spec=seed.verification.v_dyn, workdir=sandbox.workdir,
            is_http=True, benign=True, parent_output=parent_output,
            checks_mutant=checks_mutant,
            trace={"unhandled_errors": o["errors"], "sink_calls": SINK_CALLS,
                   "component_installed": INSTALLED} if o["trace"] else {},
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
    assert _r(res, VCNP_HANDLED_PROBE).role == ROLE_SUPPORTING   # decisive for VCNP only
    comp = _r(res, COMPONENT_PROBE)                 # the parent's library is installed
    assert comp.measured and not comp.triggered and comp.role == ROLE_SUPPORTING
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
    assert _r(res, HANDLED_PROBE).role == ROLE_LIVENESS


@pytest.mark.parametrize("expect_reached", [True, False])
def test_a_crash_on_the_benign_input_rejects_parent_and_mutant(monkeypatch, tmp_path,
                                                               expect_reached):
    stub = Stub(_main(expect_reached=expect_reached), _seen(errors=["NameError"]))
    res = _baselined(monkeypatch, tmp_path, stub, expect_reached=expect_reached)
    assert res.ok is False
    assert "REJECTED by the benign run" in res.detail and HANDLED_PROBE in res.detail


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
    monkeypatch.setitem(registry.BENIGN_ROLES, BASELINE_PROBE, (ROLE_ATTRIBUTION, ROLE_SUPPORTING))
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
                    "justification": None}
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
    assert roles[SINK_ARGS_PROBE] == ROLE_LIVENESS
    for j in (None, "vulnerable_code_not_in_execute_path"):
        roles = {p.name: p.role for p in benign_probes_for(expect_affected=False, justification=j)}
        assert roles[SINK_ARGS_PROBE] == ROLE_SUPPORTING
    roles = {p.name: p.role for p in benign_probes_for(expect_affected=True, justification=vcca)}
    assert roles[SINK_ARGS_PROBE] == ROLE_SUPPORTING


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
    stub = Stub(_main(expect_reached=False), _seen())
    (tmp_path / "poc.py").write_text(_KNOWS_BENIGN)
    monkeypatch.setattr(dyn, "v_dyn", stub)
    res = dyn.v_dyn_baselined(SimpleNamespace(workdir=tmp_path), HTTP_SEED, expect_reached=False,
                              baseline=True, parent_output="200 ok", justification=justification)
    sink = _r(res, SINK_ARGS_PROBE)
    assert sink.measured and not sink.triggered
    assert res.ok is ok


_MISUSES = {
    "json.dumps": lambda u: __import__("json").dumps({"r": u}),
    "u + str": lambda u: u + "s",
    "str + u": lambda u: "s" + u,
    "join": lambda u: "".join([u]),
    "subscript": lambda u: u["k"],
    "len": lambda u: len(u),
    "attr": lambda u: u.text,
    "call": lambda u: u(),
    "iter": lambda u: list(iter(u)),
    "format": lambda u: f"{u:>5}",
    "bytes": lambda u: bytes(u),
    "int": lambda u: int(u),
    "in": lambda u: "a" in u,
    # #42 review, second round: Cathrine's list, generated on 3.11.
    "open": lambda u: open(u),
    "%d": lambda u: "%d" % u,
    "replace": lambda u: "a".replace(u, "b"),
    "json.loads": lambda u: __import__("json").loads(u),
    "index": lambda u: [1][u],
    "unpack": lambda u: [a for a, b in [u]],
    "KeyError": lambda u: {}[u],
}


@pytest.mark.parametrize("misuse", sorted(_MISUSES))
def test_every_real_misuse_of_the_sentinel_is_recognised(misuse):
    """#42 review point 3: the messages come from Python itself, not a list typed
    by hand, so a new interpreter wording fails here."""
    from vexds.verify.probes.rerun import shows_sentinel_error
    with pytest.raises(Exception) as err:
        _MISUSES[misuse](object())
    assert shows_sentinel_error(str(err.value)), str(err.value)


@pytest.mark.parametrize("misuse", sorted(_MISUSES))
def test_a_misuse_is_recognised_inside_a_json_answer(misuse):
    """#42 review, second round: the likeliest app answers in JSON, and
    json.dumps escapes the message's double quotes."""
    import json
    from vexds.verify.probes.rerun import shows_sentinel_error
    with pytest.raises(Exception) as err:
        _MISUSES[misuse](object())
    answer = json.dumps({"error": str(err.value)})
    assert shows_sentinel_error(answer), answer


def test_ordinary_answers_are_not_sentinel_errors():
    from vexds.verify.probes.rerun import shows_sentinel_error
    for text in ("200 ok", "{'a': 1}", "rendered: Hello world", "Error: file not found",
                 "TypeError: unsupported operand type(s) for +: 'int' and 'str'",
                 # the near misses Cathrine checked: int/str, the NoneType variants, JSON errors
                 "can only concatenate str (not \"int\") to str",
                 "expected str, bytes or os.PathLike object, not NoneType",
                 "'NoneType' object is not subscriptable",
                 "argument of type 'NoneType' is not iterable",
                 "Expecting value: line 1 column 1 (char 0)",
                 "the JSON object must be str, bytes or bytearray, not int"):
        assert not shows_sentinel_error(text), text


def test_the_sentinel_check_reads_the_whole_capture_not_only_the_last_line(tmp_path):
    """#42 review (small): send_error's HTML page puts the message above the last line."""
    page = ("<html><body><h1>Error response</h1><p>Message: 'object' object is not "
            "subscriptable</p>\n</body></html>\n")
    (tmp_path / POC_BENIGN_STDOUT).write_text(page)
    r = _handled(_ctx(tmp_path, expected="200 ok", mutant=True))
    assert not r.triggered and "sentinel" in r.evidence["reason"]



@pytest.mark.parametrize("installed,ok", [(False, True), (True, False)])
def test_a_cnp_mutant_needs_the_library_absent_from_its_image(monkeypatch, tmp_path, installed, ok):
    """wiki/concepts/mutation-cnp.md: guarding the import is not enough; the
    library must really be missing from the mutant's image."""
    monkeypatch.setattr(sys.modules[__name__], "INSTALLED", installed)
    stub = Stub(_main(expect_reached=False), _seen())
    (tmp_path / "poc.py").write_text(_KNOWS_BENIGN)
    monkeypatch.setattr(dyn, "v_dyn", stub)
    res = dyn.v_dyn_baselined(SimpleNamespace(workdir=tmp_path), HTTP_SEED, expect_reached=False,
                              baseline=True, parent_output="200 ok",
                              justification="component_not_present")
    assert _r(res, COMPONENT_PROBE).role == ROLE_LIVENESS
    assert res.ok is ok
