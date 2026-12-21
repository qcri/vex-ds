"""V_dyn's bootstrap (src/vexds/verify/chain/bootstrap.py): P started under the chain tracer
with the launch wiring the coverage runner did (the CLI arguments, address reuse,
http.server's statuses and handle_error, SIGTERM). Each test runs a small app through the
real bootstrap and tracer in a subprocess, as `dyn.run_program` stages them, and reads the
chain trace. No Docker."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

from vexds.verify import dyn
from vexds.verify.chain.record import load_chain_events

CHAIN = Path(dyn.__file__).resolve().parent / "chain"


def _start(tmp_path: Path, app: str, *, argv=None, transport="stdin") -> tuple[subprocess.Popen, Path]:
    work = tmp_path / "work"
    work.mkdir(parents=True)
    shutil.copyfile(CHAIN / "tracer.py", work / dyn.TRACER_FILE)
    shutil.copyfile(CHAIN / "bootstrap.py", work / dyn.BOOT_FILE)
    (work / "app.py").write_text(app)
    out = work / "_vexds_chain.jsonl"
    (work / dyn.CHAIN_CONFIG_FILE).write_text(json.dumps({
        "out": str(out), "lib_top": "no_such_lib", "entry": {}, "root_cause": [], "sink": [],
        "site_files": [str(work / "app.py")]}))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "VIRTUAL_ENV"))}
    env.update(VEXDS_CHAIN_CONFIG=str(work / dyn.CHAIN_CONFIG_FILE), VEXDS_APP_PATH=str(work / "app.py"),
               VEXDS_TRANSPORT=transport)
    if argv is not None:
        env["VEXDS_APP_ARGV"] = json.dumps(argv)
    proc = subprocess.Popen([sys.executable, dyn.BOOT_FILE], cwd=work, env=env, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return proc, out


def _run(tmp_path, app, **kw):
    proc, out = _start(tmp_path, app, **kw)
    stdout, stderr = proc.communicate(timeout=60)
    return proc.returncode, stdout, stderr, load_chain_events(out)


def test_the_cli_arguments_and_the_start_of_ps_code(tmp_path):
    code, stdout, stderr, events = _run(
        tmp_path, "import sys\nprint(sys.argv[1:])\nsys.exit(3)\n", argv=["--yaml", "a: 1"])
    assert code == 3 and stdout.strip() == "['--yaml', 'a: 1']", stderr
    kinds = [e["ev"] for e in events]
    assert kinds[0] == "start" and "run" in kinds
    run = next(e for e in events if e["ev"] == "run")
    assert run["app"].endswith("app.py") and run["transport"] == "stdin"


def test_an_error_escaping_p_is_recorded_with_its_raising_frame(tmp_path):
    code, _, stderr, events = _run(tmp_path, "def f():\n    raise KeyError('k')\nf()\n")
    assert code == 1 and "KeyError" in stderr
    (err,) = [e for e in events if e["ev"] == "error"]
    assert (err["exc"], err["line"], err["via"]) == ("KeyError", 2, "excepthook")
    assert err["file"].endswith("app.py")


def test_a_client_hanging_up_is_not_an_error_and_an_app_losing_its_upstream_is(tmp_path):
    """#42 review: BrokenPipeError / ConnectionResetError reach socketserver's handle_error
    when the client hangs up, and P did not fail; http.client.RemoteDisconnected subclasses
    ConnectionResetError, but there P (as a client) lost a connection: an error."""
    app = ("import http.client, socketserver\n"
           "class S(socketserver.BaseServer):\n"
           "    def __init__(self):\n        pass\n"
           "for exc in (BrokenPipeError(), ConnectionResetError(), ValueError(),\n"
           "            http.client.RemoteDisconnected('gone')):\n"
           "    try:\n        raise exc\n"
           "    except Exception:\n        S().handle_error(None, ('x', 0))\n")
    code, _, _, events = _run(tmp_path, app)
    assert code == 0
    errors = [e for e in events if e["ev"] == "error"]
    assert [e["exc"] for e in errors] == ["ValueError", "RemoteDisconnected"]
    assert {e["via"] for e in errors} == {"handler"}


def test_the_statuses_p_sends_and_address_reuse(tmp_path):
    app = ("import http.server, io, socketserver\n"
           "assert socketserver.TCPServer.allow_reuse_address is True\n"
           "class H(http.server.BaseHTTPRequestHandler):\n"
           "    def log_message(self, *a):\n        pass\n"
           "h = H.__new__(H)\n"
           "h.request_version, h.requestline, h.client_address = 'HTTP/1.0', 'GET /', ('x', 0)\n"
           "h.wfile = io.BytesIO()\n"
           "h.send_response(200)\nh.send_response(500)\nh.send_response(501)\n")
    code, _, stderr, events = _run(tmp_path, app, transport="http")
    assert code == 0, stderr
    assert [e["code"] for e in events if e["ev"] == "status"] == [200, 500, 501]
    from vexds.verify.chain import observe
    assert observe.statuses(events) == (200, 500, 501)


def test_sigterm_ends_the_trace_and_exits_zero(tmp_path):
    proc, out = _start(tmp_path, "import time\nprint('up', flush=True)\nwhile True:\n    time.sleep(0.05)\n")
    assert proc.stdout.readline().strip() == "up"
    time.sleep(0.2)
    proc.send_signal(signal.SIGTERM)
    proc.communicate(timeout=30)
    assert proc.returncode == 0
    assert [e["ev"] for e in load_chain_events(out)][-1] == "end"


def test_a_feature_off_raise_in_ps_files_is_a_site(tmp_path):
    app = ("def f():\n    raise NotImplementedError(\"feature disabled\")\n"
           "try:\n    f()\nexcept NotImplementedError:\n    pass\n")
    code, _, _, events = _run(tmp_path, app)
    assert code == 0
    (site,) = [e for e in events if e["ev"] == "line" and e["role"] == "site"]
    assert site["line"] == 2 and site["file"].endswith("app.py")


def test_site_files_are_ps_files_with_the_raise_and_a_vcnp_stub(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "guard.py").write_text("raise NotImplementedError('feature disabled')\n")
    (tmp_path / dyn.BOOT_FILE).write_text("raise NotImplementedError('feature disabled')\n")   # harness, not P
    got = dyn.site_files(tmp_path, stubs=["yaml/__init__.py"])
    assert got == [str((tmp_path / "pkg" / "guard.py").resolve()), "yaml/__init__.py"]



def test_an_app_that_replaces_the_excepthook_still_has_its_error_recorded_once(tmp_path):
    """rich.traceback.install and typer replace sys.excepthook: the error escaping P is
    still in Err, written once (the bootstrap's and the hook's copy are one exception)."""
    app = ("import sys\n"
           "sys.excepthook = lambda *a: sys.stderr.write('pretty traceback\\n')\n"
           "raise ValueError('boom')\n")
    code, _, stderr, events = _run(tmp_path, app)
    assert code == 1 and "pretty traceback" in stderr
    (err,) = [e for e in events if e["ev"] == "error"]
    assert (err["exc"], err["line"], err["via"]) == ("ValueError", 3, "excepthook")


def test_an_error_with_the_tracers_hook_in_place_is_written_once(tmp_path):
    code, _, _, events = _run(tmp_path, "raise KeyError('k')\n")
    assert code == 1 and len([e for e in events if e["ev"] == "error"]) == 1


def test_a_clean_or_explicit_exit_is_no_error(tmp_path):
    for i, app in enumerate(("import sys\nsys.exit(0)\n", "import sys\nsys.exit(4)\n")):
        _, _, _, events = _run(tmp_path / str(i), app)
        assert not [e for e in events if e["ev"] == "error"]
