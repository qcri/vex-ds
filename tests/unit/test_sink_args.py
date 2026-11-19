"""D5: the benign run records the arguments the library's sink received.

The coverage runner's profile hook records them (`sink_calls` in the trace) and
the `benign_sink_args` probe reads them. Run against the real runner with a
small library under a `site-packages` folder, no Docker needed.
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
from vexds.verify.probes import ROLE_RECORDED, ProbeContext, SinkArgsProbe

REPO = Path(__file__).resolve().parents[2]

FAKELIB = '''
class Client:
    def __init__(self, url, timeout=5):
        self.url = url

class Prompt:
    def __init__(self, text):
        self.t = text
    def text(self, data):
        return self.t + str(data)

def load(stream, Loader=None):
    return stream

class BaseLabeler:
    def __init__(self, cardinality=2):
        self.cardinality = cardinality
    def load(self, destination):
        return destination

class LabelModel(BaseLabeler):
    pass

def filesystem(protocol, **storage_options):
    return protocol
'''


def _run(tmp_path: Path, app_src: str, quals: str, pkg: str = "fakelib", keep_hash: bool = False,
         **extra: str) -> dict:
    site = tmp_path / "site-packages" / "fakelib"
    site.mkdir(parents=True, exist_ok=True)
    (site / "__init__.py").write_text(FAKELIB)
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    (work / "app.py").write_text(app_src)
    (work / "_runner.py").write_text(dyn._COVERAGE_RUNNER)
    trace = work / "trace.json"
    env = dict(os.environ)
    env.update({
        "VEXDS_APP_PATH": str(work / "app.py"), "VEXDS_TRACE_PATH": str(trace),
        "VEXDS_LOCATION_FILE_SUB": "app.py", "VEXDS_LOCATION_FUNC": "main",
        "PYTHONPATH": str(tmp_path / "site-packages"),
    })
    if quals:
        env.update({"VEXDS_SINK_QUALNAMES": quals, "VEXDS_SINK_PKG": pkg, **extra})
    subprocess.run([sys.executable, str(work / "_runner.py")], cwd=str(work), env=env,
                   capture_output=True, text=True, timeout=60)
    out = json.loads(trace.read_text())
    # Each call is timed (#109: VCCA's check leaves out the startup calls); the
    # tests below compare the rest.
    # Each argument carries the sha256 of its whole repr (#124 review); the tests
    # below compare the rest unless they ask for it.
    for call in out.get("sink_calls") or []:
        assert isinstance(call.pop("t"), float)
        for a in call["args"]:
            assert len(a["sha256"]) == 64
            if not keep_hash:
                del a["sha256"]
    return out


def test_a_function_sink_records_its_arguments(tmp_path):
    app = "import fakelib\ndef main():\n    fakelib.load('a: 1', Loader=None)\nmain()\n"
    calls = _run(tmp_path, app, "load,fakelib.load,load.__init__")["sink_calls"]
    assert calls == [{"qualname": "load", "args": [
        {"name": "stream", "repr": "'a: 1'", "literal": True},
        {"name": "Loader", "repr": "None", "literal": True}]}]


def test_a_method_and_a_constructor_sink(tmp_path):
    app = ("from fakelib import Client, Prompt\ndef main():\n"
           "    Prompt('hi ').text(b'x')\n    Client('http://127.0.0.1:9400/jwks.json')\nmain()\n")
    calls = _run(tmp_path, app, "text,Prompt.text,text.__init__")["sink_calls"]
    assert calls == [{"qualname": "Prompt.text",
                      "args": [{"name": "data", "repr": "b'x'", "literal": True}]}]
    calls = _run(tmp_path, app, "Client,fakelib.Client,Client.__init__")["sink_calls"]
    assert calls[0]["qualname"] == "Client.__init__"
    assert calls[0]["args"][0] == {"name": "url", "repr": "'http://127.0.0.1:9400/jwks.json'",
                                   "literal": True}


def test_a_call_from_a_thread_is_recorded_and_a_non_literal_is_flagged(tmp_path):
    app = ("import threading, fakelib\ndef main():\n"
           "    t = threading.Thread(target=fakelib.load, args=(object(),))\n"
           "    t.start(); t.join()\nmain()\n")
    calls = _run(tmp_path, app, "load")["sink_calls"]
    assert calls[0]["args"][0]["literal"] is False and calls[0]["args"][0]["repr"].startswith("<object")


def test_a_function_of_the_same_name_outside_the_library_is_ignored(tmp_path):
    app = "import fakelib\ndef load(stream):\n    return stream\ndef main():\n    load('x')\nmain()\n"
    assert _run(tmp_path, app, "load")["sink_calls"] == []


def test_without_the_env_nothing_is_captured(tmp_path):
    app = "import fakelib\ndef main():\n    fakelib.load('a: 1')\nmain()\n"
    assert "sink_calls" not in _run(tmp_path, app, "")


def test_the_sink_env_comes_from_fq_call():
    seed = load_seed(REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml")
    env = dyn.sink_capture_env(seed)
    assert env == {"VEXDS_SINK_PKG": "yaml",
                   "VEXDS_SINK_QUALNAMES": "load,yaml.load,load.__init__,yaml.__init__",
                   "VEXDS_SINK_HEAD": "yaml", "VEXDS_SINK_NAME": "load"}


def test_an_inherited_method_is_recorded_under_the_seeds_class(tmp_path):
    """snorkel's `LabelModel.load` is `BaseLabeler.load`'s code: recorded as
    `LabelModel.load` because `self` is a LabelModel (2026-10-22: VCCA found no
    recorded value for it)."""
    app = ("from fakelib import LabelModel, BaseLabeler\ndef main():\n"
           "    BaseLabeler().load('other.pkl')\n    LabelModel().load('m.pkl')\nmain()\n")
    calls = _run(tmp_path, app, "load,LabelModel.load,load.__init__,LabelModel.__init__",
                 VEXDS_SINK_HEAD="LabelModel", VEXDS_SINK_NAME="load")["sink_calls"]
    assert calls == [
        {"qualname": "LabelModel.__init__", "args": [{"name": "cardinality", "repr": "2", "literal": True}]},
        {"qualname": "LabelModel.load", "args": [{"name": "destination", "repr": "'m.pkl'", "literal": True}]}]


def test_each_name_keeps_its_first_fifty_calls_and_counts_the_rest(tmp_path):
    """A sink called on every request does not crowd out its constructor, and the calls
    past the cap are counted with the time of the last (#124 review: an unseen
    request-time call makes the VCCA check unmeasured)."""
    app = ("from fakelib import Prompt\ndef main():\n    p = Prompt('a')\n"
           "    for i in range(55):\n        p.text(i)\n    Prompt('b')\nmain()\n")
    out = _run(tmp_path, app, "text,Prompt.text,text.__init__,Prompt.__init__")
    names = [c["qualname"] for c in out["sink_calls"]]
    assert names.count("Prompt.text") == 50 and names.count("Prompt.__init__") == 2
    assert list(out["sink_calls_dropped"]) == ["Prompt.text"]
    assert out["sink_calls_dropped"]["Prompt.text"]["n"] == 5
    assert isinstance(out["sink_calls_dropped"]["Prompt.text"]["last_t"], float)


def test_the_hash_tells_apart_two_values_that_share_the_shown_repr(tmp_path):
    """#124 review: the repr is cut at 2000 characters; the hash is of all of it."""
    app = ("import fakelib\ndef main():\n    fakelib.load('a' * 2500)\n"
           "    fakelib.load('a' * 2500 + 'b')\nmain()\n")
    a, b = _run(tmp_path, app, "load", keep_hash=True)["sink_calls"]
    assert a["args"][0]["repr"] == b["args"][0]["repr"]
    assert a["args"][0]["sha256"] != b["args"][0]["sha256"]


def _probe(tmp_path, trace, ran=True):
    seed = load_seed(REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml")
    ctx = ProbeContext(sandbox=SimpleNamespace(), seed=seed, spec=seed.verification.v_dyn,
                       workdir=tmp_path, is_http=True, benign=True, trace=trace, app_ran=ran)
    return SinkArgsProbe("benign_sink_args", "justification", ROLE_RECORDED).check(ctx)


@pytest.mark.parametrize("trace,ran,measured,triggered", [
    ({"sink_calls": [{"qualname": "load", "args": []}]}, True, True, True),
    ({"sink_calls": []}, True, True, False),        # the harmless input never reached the sink
    ({"sink_calls": []}, False, False, False),      # the app did not run
    ({}, True, False, False),                       # the runner captured nothing
])
def test_the_probe_reading(tmp_path, trace, ran, measured, triggered):
    r = _probe(tmp_path, trace, ran)
    assert (r.measured, r.triggered) == (measured, triggered)


def test_the_hook_is_armed_only_after_the_library_has_imported(tmp_path):
    """Heavy imports (torch under monai) must not run under the profile hook, or
    the app could miss V_dyn's port wait: a call made while the package imports
    is not recorded, a call made after is."""
    lib = tmp_path / "site-packages" / "slowlib"
    lib.mkdir(parents=True)
    (lib / "__init__.py").write_text("def load(s):\n    return s\nload('during import')\n")
    app = "import slowlib\ndef main():\n    slowlib.load('after import')\nmain()\n"
    calls = _run(tmp_path, app, "load", pkg="slowlib")["sink_calls"]
    assert [c["args"][0]["repr"] for c in calls] == ["'after import'"]


def test_a_path_argument_saves_the_file_beside_the_trace(tmp_path):
    """D6: the file a path sink receives is saved under a name made from its hash,
    and only that name, its size and hash go into the trace."""
    data = b"\x80\x04benign pickle bytes"
    app = ("import tempfile, os, fakelib\ndef main():\n"
           "    fd, p = tempfile.mkstemp(suffix='.pkl')\n"
           f"    os.write(fd, {data!r}); os.close(fd)\n"
           "    fakelib.load(p)\n    fakelib.load('not a file')\nmain()\n")
    calls = _run(tmp_path, app, "load")["sink_calls"]
    f = calls[0]["args"][0]["file"]
    import hashlib
    assert f["sha256"] == hashlib.sha256(data).hexdigest() and f["size"] == len(data)
    assert f["ext"] == ".pkl" and f["saved_as"] == f"_vexds_sink_{f['sha256'][:16]}.pkl"
    assert (tmp_path / "work" / f["saved_as"]).read_bytes() == data
    assert "file" not in calls[1]["args"][0]


# M as a dependency (handoff/2026-11-05-transitive-m-as-dependency): VCCA rewrites
# app.py's call to the wrapper, so the benign run records that call's arguments too.
WRAPPER = ("def parse_config(raw):\n    import fakelib\n"
           "    return fakelib.load(raw.upper(), Loader=None)\n")


def test_the_installed_wrappers_arguments_are_recorded_beside_the_sinks(tmp_path):
    m = tmp_path / "site-packages" / "config_ingest"
    m.mkdir(parents=True)
    (m / "__init__.py").write_text(WRAPPER)      # imports L only inside the wrapper (snorkel's shape)
    app = "from config_ingest import parse_config\ndef main():\n    parse_config('a: 1')\nmain()\n"
    calls = _run(tmp_path, app, "load,fakelib.load,load.__init__",
                 VEXDS_WRAPPER_PKG="config_ingest", VEXDS_WRAPPER_QUALNAMES="parse_config")["sink_calls"]
    assert calls == [
        {"qualname": "parse_config", "args": [{"name": "raw", "repr": "'a: 1'", "literal": True}]},
        {"qualname": "load", "args": [{"name": "stream", "repr": "'A: 1'", "literal": True},
                                      {"name": "Loader", "repr": "None", "literal": True}]}]


def test_a_wrapper_in_the_workdir_is_not_recorded(tmp_path):
    """Today's layout, M next to app.py: not an installed package, so not recorded."""
    work = tmp_path / "work" / "config_ingest"
    work.mkdir(parents=True)
    (work / "__init__.py").write_text(WRAPPER)
    app = "from config_ingest import parse_config\ndef main():\n    parse_config('a: 1')\nmain()\n"
    calls = _run(tmp_path, app, "load,fakelib.load,load.__init__",
                 VEXDS_WRAPPER_PKG="config_ingest", VEXDS_WRAPPER_QUALNAMES="parse_config")["sink_calls"]
    assert [c["qualname"] for c in calls] == ["load"]


def test_the_wrapper_env_comes_from_reach_via():
    seed = load_seed(REPO / "datasets/paper10/spec/seeds/snorkel-cve-2026-31223-transitive")
    env = dyn.sink_capture_env(seed)
    assert env["VEXDS_WRAPPER_PKG"] == "model_vault"
    assert env["VEXDS_WRAPPER_QUALNAMES"] == "health_check,load_model"
    assert "VEXDS_WRAPPER_PKG" not in dyn.sink_capture_env(
        load_seed(REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml"))


def test_vcca_takes_the_wrappers_values_for_the_wrapper_call():
    from vexds.build.mutate import MutationContext, _apply_constant_arg
    from vexds.spec.models import VulnLocation
    loc = VulnLocation(module="utcp_cli", symbol="call_tool", fq_call="CliCommunicationProtocol.call_tool",
                       transitive=True,
                       reach_via=["tool_gateway.execute_tool"])
    app = ("import tool_gateway\n\ndef handle(body):\n"
           "    return tool_gateway.execute_tool(body)\n")
    calls = [{"qualname": "execute_tool", "args": [{"name": "raw_body", "repr": "'{\"tool\": \"echo\"}'",
                                                    "literal": True}]},
             {"qualname": "CliCommunicationProtocol.call_tool", "args": [{"name": "manual", "repr": "None", "literal": True}]}]
    out, n = _apply_constant_arg(app, loc, MutationContext(sink_calls=calls))
    assert n == 1 and "tool_gateway.execute_tool('{\"tool\": \"echo\"}')" in out, out


def test_vcca_finds_a_method_wrappers_values_under_its_class_relative_name():
    """The runner records `Registry.load` for a wrapper `pkg.Registry.load` (#108 review)."""
    from vexds.build.mutate import MutationContext, _apply_constant_arg
    from vexds.spec.models import VulnLocation
    loc = VulnLocation(module="yaml", symbol="load", fq_call="yaml.load", transitive=True,
                       reach_via=["pkg.Registry.load"])
    app = "from pkg import Registry\n\ndef handle(body):\n    return Registry.load(body)\n"
    calls = [{"qualname": "Registry.load", "args": [{"name": "raw", "repr": "'a: 1'", "literal": True}]}]
    out, n = _apply_constant_arg(app, loc, MutationContext(sink_calls=calls))
    assert n == 1 and "Registry.load('a: 1')" in out, out


# ---- P8 (#126 item 7): a loopback URL the sink takes is downloaded once ----

REF = b'{"version": 1, "refs": {".zgroup": "{}"}}'


@pytest.fixture
def poc_server():
    """The PoC's own file server, on 127.0.0.1: serves REF at /reference.json, 404
    elsewhere, and counts the GETs."""
    import http.server
    import threading
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            if self.path != "/reference.json":
                self.send_error(404)
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(REF)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", hits
    srv.shutdown()


def test_a_loopback_url_is_downloaded_once_and_saved_like_a_file(tmp_path, poc_server):
    """The harmless run's URL on this machine: its bytes are saved beside the trace
    (D6's name and record, plus the URL), once for two calls; the same URL inside
    a `**kwargs` dict is recorded under its key (fsspec's `fo`)."""
    base, hits = poc_server
    url = base + "/reference.json"
    app = ("import fakelib\ndef main():\n"
           f"    fakelib.load({url!r})\n"
           f"    fakelib.filesystem('reference', fo={url!r}, remote_options={{'anon': True}})\n"
           "main()\n")
    calls = _run(tmp_path, app, "load,filesystem", VEXDS_SINK_FETCH_URLS="1")["sink_calls"]
    import hashlib
    digest = hashlib.sha256(REF).hexdigest()
    f = calls[0]["args"][0]["file"]
    assert f == {"url": True, "source_url": url, "saved_as": f"_vexds_sink_{digest[:16]}.json",
                 "size": len(REF), "sha256": digest, "ext": ".json"}
    assert (tmp_path / "work" / f["saved_as"]).read_bytes() == REF
    storage = calls[1]["args"][1]
    assert storage["name"] == "storage_options" and storage["entry_files"] == {"fo": f}
    assert "remote_options" not in storage["entry_files"]
    assert hits == ["/reference.json"]


def test_a_url_on_another_host_is_not_downloaded(tmp_path):
    app = ("import fakelib\ndef main():\n"
           "    fakelib.load('https://example.com/.well-known/jwks.json')\n"
           "    fakelib.filesystem('reference', fo='http://10.0.0.5/r.json')\nmain()\n")
    calls = _run(tmp_path, app, "load,filesystem", VEXDS_SINK_FETCH_URLS="1")["sink_calls"]
    assert "file" not in calls[0]["args"][0] and "entry_files" not in calls[1]["args"][1]


def test_only_the_benign_run_downloads(tmp_path, poc_server):
    """Without VEXDS_SINK_FETCH_URLS (a VCCA mutant's PoC run) nothing is fetched."""
    base, hits = poc_server
    app = f"import fakelib\ndef main():\n    fakelib.load({base + '/reference.json'!r})\nmain()\n"
    calls = _run(tmp_path, app, "load")["sink_calls"]
    assert "file" not in calls[0]["args"][0] and hits == []


def test_a_failed_download_records_no_file(tmp_path, poc_server):
    import socket
    base, _ = poc_server
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed = f"http://127.0.0.1:{s.getsockname()[1]}/r.json"      # nothing listens
    app = ("import fakelib\ndef main():\n"
           f"    fakelib.load({base + '/missing.json'!r})\n    fakelib.load({closed!r})\nmain()\n")
    calls = _run(tmp_path, app, "load", VEXDS_SINK_FETCH_URLS="1")["sink_calls"]
    for c, why in zip(calls, ("HTTPError", "URLError")):
        f = c["args"][0]["file"]
        assert f["fetch_failed"] == why and "saved_as" not in f and f["url"] is True
    assert not list((tmp_path / "work").glob("_vexds_sink_*"))


def test_a_sink_call_on_another_thread_during_a_download_is_recorded(tmp_path):
    """The reentrancy guard is per thread (#145 review): while the main thread's
    hook downloads the URL, the PoC server's thread calls the sink too, and that
    call is recorded, not skipped unseen."""
    app = ("import threading, http.server, fakelib\n"
           "class H(http.server.BaseHTTPRequestHandler):\n"
           "    def do_GET(self):\n"
           "        fakelib.load('from the server thread')\n"
           "        self.send_response(200); self.end_headers(); self.wfile.write(b'{}')\n"
           "    def log_message(self, *a):\n        pass\n"
           "def main():\n"
           "    srv = http.server.HTTPServer(('127.0.0.1', 0), H)\n"
           "    threading.Thread(target=srv.serve_forever, daemon=True).start()\n"
           "    fakelib.load(f'http://127.0.0.1:{srv.server_address[1]}/r.json')\n"
           "    srv.shutdown()\nmain()\n")
    calls = _run(tmp_path, app, "load", VEXDS_SINK_FETCH_URLS="1")["sink_calls"]
    reprs = sorted(c["args"][0]["repr"] for c in calls)
    assert len(calls) == 2 and reprs[0] == "'from the server thread'", calls
    url_call = next(c for c in calls if c["args"][0]["repr"].startswith("'http"))
    assert url_call["args"][0]["file"]["size"] == 2
