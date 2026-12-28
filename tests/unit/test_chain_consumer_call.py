"""The consumer call c_P and D6/P8 in the tracer (decision page 12-22).

c_P is the call P itself makes: api_c for a direct seed, the `reach_via` wrapper M.f for a
transitive one. Args(P,x) (VCCA's x_h `Args_eq_x_a`) and VCCA's constant are read there;
"api_c in/not in Exec" stay on api_c. At c_P, on the harmless run, an argument that is an
existing file (D6) or a loopback URL (P8) has its bytes saved beside the trace.

The real tracer runs in a subprocess over the toy P -> chainwrap (M) -> chainlib (Lib)
(tests/fixtures/chain_tracer)."""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import shutil
import subprocess
import sys
import threading
from dataclasses import replace
from pathlib import Path

import pytest

from vexds.verify.chain import observe as O
from vexds.verify.chain import steps as S
from vexds.verify.chain import rows as R
from vexds.verify.chain.record import DriverRecord, RunRecord, load_chain_events
from vexds.verify.chain.seedchain import Chain, ChainFunction, tracer_config

from test_chain_tracer import py  # noqa: F401  (the fixture: each Python 3.8 to 3.13 found)

ROOT = Path(__file__).resolve().parents[2]
TRACER = ROOT / "src" / "vexds" / "verify" / "chain" / "tracer.py"
FIX = ROOT / "tests" / "fixtures" / "chain_tracer"

DIRECT = Chain(entry="chainlib.entry", lib_top="chainlib",
               root_cause=(ChainFunction("chainlib/core.py", "entry"),), sink="entry",
               witness="filesystem", fq_call="chainlib.entry")
TRANSITIVE = replace(DIRECT, consumer_call=("chainwrap.read_config", "chainwrap.read_path",
                                            "chainwrap.read_url", "chainwrap.read_opts"))


def _trace(py: str, tmp_path: Path, chain: Chain, app: str, *argv: str, capture: bool = False,
           name: str = "work", source: str | None = None, **extra) -> tuple[list[dict], Path]:
    work = tmp_path / name
    work.mkdir(exist_ok=True)
    shutil.copy(TRACER, work / "tracer.py")
    (work / app).write_text(source if source is not None else (FIX / "apps" / app).read_text())
    out = work / "_vexds_chain.jsonl"
    out.unlink(missing_ok=True)
    cfg = {"out": str(out), **tracer_config(chain), "site_files": [], "capture_args": capture, **extra}
    (work / "cfg.json").write_text(json.dumps(cfg))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "VIRTUAL_ENV"))}
    env.update(PYTHONPATH=str(FIX / "site-packages"), PYTHONDONTWRITEBYTECODE="1",
               VEXDS_CHAIN_CONFIG=str(work / "cfg.json"), NO_PROXY="*")
    proc = subprocess.run([py, "tracer.py", app, *argv], cwd=work, env=env,
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    return load_chain_events(out), work


def _run(name: str, events: list[dict]) -> RunRecord:
    return RunRecord(name, "vuln", DriverRecord("http", True, True, (200,), request_t=0), events, [], [])


def _calls(events, role):
    return [e for e in events if e["ev"] == "call" and e["role"] == role]


# ---- c_P ---------------------------------------------------------------------------------

def test_a_direct_seeds_c_p_is_api_c_recorded_once(py, tmp_path):
    (work := tmp_path / "w").mkdir()
    (work / "a.txt").write_text("x")
    events, _ = _trace(py, tmp_path, DIRECT, "app_chain.py", "entry", str(work / "a.txt"))
    assert tracer_config(DIRECT)["consumer_call"] == ["chainlib.entry"]
    assert len(_calls(events, "entry")) == 1 and not _calls(events, "consumer_call")
    assert not [e for e in events if e["ev"] == "resolve" and e["role"] == "consumer_call"]
    assert DIRECT.consumer_role == "entry" and DIRECT.c_p == ("chainlib.entry",)


def test_a_transitive_seeds_c_p_is_the_wrapper(py, tmp_path):
    events, _ = _trace(py, tmp_path, TRANSITIVE, "app_wrap.py", "text", "name: demo")
    res = {e["fn"]: e for e in events if e["ev"] == "resolve" and e["role"] == "consumer_call"}
    assert res["chainwrap.read_config"]["found"] is True
    assert res["chainwrap.read_config"]["how"] == "static"
    (wrap,) = _calls(events, "consumer_call")
    assert wrap["fn"] == "chainwrap.read_config" and wrap["args"] == {"text": "'name: demo'",
                                                                       "label": "'cfg'"}
    assert set(wrap["arg_sha"]) == {"text", "label"} and wrap["args_short"] == []
    (api_c,) = _calls(events, "entry")                  # api_c is still traced, apart
    assert api_c["t"] > wrap["t"] and api_c["args"]["path"].endswith(".cfg'")


def test_args_eq_compares_the_wrappers_arguments_not_api_cs(py, tmp_path):
    """The wrapper spools P's text to a fresh temp file: api_c's argument differs between
    the runs, M.f's does not, and Args_eq reads M.f. A different text fails it, naming c_P."""
    xa_events, _ = _trace(py, tmp_path, TRANSITIVE, "app_wrap.py", "text", "name: demo", name="a")
    xh_events, _ = _trace(py, tmp_path, TRANSITIVE, "app_wrap.py", "text", "name: demo", name="h")
    other, _ = _trace(py, tmp_path, TRANSITIVE, "app_wrap.py", "text", "name: other", name="o")
    xa, xh = _run("x_a", xa_events), _run("x_h", xh_events)
    assert _calls(xa_events, "entry")[0]["arg_sha"] != _calls(xh_events, "entry")[0]["arg_sha"]
    args_eq = R.PREDICATES[R.ARGS_EQ]
    assert args_eq(xh, xa, TRANSITIVE, R.VCCA) is None
    why = args_eq(_run("x_h", other), xa, TRANSITIVE, R.VCCA)
    assert why and "c_P's (chainwrap.read_config" in why and "arguments differ" in why
    # The same runs read at api_c, as a direct seed would: the temp paths differ.
    assert "differ" in args_eq(xh, xa, DIRECT, R.VCCA)
    # Pass(api_c) reads api_c, after c_P
    assert S.passes(xa, TRANSITIVE, S.API_C).holds


def test_an_unlocated_c_p_with_no_call_is_not_measured(py, tmp_path):
    missing = replace(TRANSITIVE, consumer_call=("chainwrap.no_such_fn",))
    events, _ = _trace(py, tmp_path, missing, "app_wrap.py", "text", "a: 1")
    with pytest.raises(O.NotMeasured, match="c_P not located: consumer_call chainwrap.no_such_fn"):
        R.PREDICATES[R.ARGS_EQ](_run("x_h", events), _run("x_a", events), missing, R.VCCA)


# ---- D6 ----------------------------------------------------------------------------------

def test_d6_a_file_argument_of_c_p_is_saved_on_the_harmless_run(py, tmp_path):
    data = b"config: 1\n" * 10
    (tmp_path / "in").mkdir()
    f = tmp_path / "in" / "tables.yml"
    f.write_bytes(data)
    events, work = _trace(py, tmp_path, TRANSITIVE, "app_wrap.py", "path", str(f), capture=True)
    (rec,) = [e for e in events if e["ev"] == "arg_file"]
    digest = hashlib.sha256(data).hexdigest()
    assert rec["saved_as"] == f"_vexds_arg_{digest}.yml" and rec["size"] == len(data)
    assert (rec["role"], rec["fn"], rec["arg"]) == ("consumer_call", "chainwrap.read_path", "path")
    (wrap,) = _calls(events, "consumer_call")
    assert rec["id"] == wrap["id"] and rec["pid"] == wrap["pid"]
    assert (work / rec["saved_as"]).read_bytes() == data
    # api_c (not c_P) took the same path: no copy for it
    assert all(e["role"] == "consumer_call" for e in events if e["ev"] == "arg_file")
    # observe.args carries the copy on the call
    (call,) = O.args(_run("x_h", events))["chainwrap.read_path"]["calls"]
    assert call["files"]["path"]["saved_as"] == rec["saved_as"]


def test_d6_only_on_the_harmless_run_and_never_the_effects_own_files(py, tmp_path):
    (tmp_path / "in").mkdir()
    f = tmp_path / "in" / "a.yml"
    f.write_text("a: 1")
    canary = tmp_path / "in" / "secret.txt"
    canary.write_text("canary")
    big = tmp_path / "in" / "big.bin"
    big.write_bytes(b"x" * ((1 << 20) + 1))
    events, _ = _trace(py, tmp_path, TRANSITIVE, "app_wrap.py", "path", str(f), name="attack")
    assert not [e for e in events if e["ev"] == "arg_file"]
    events, work = _trace(py, tmp_path, TRANSITIVE, "app_wrap.py", "path", str(canary), str(big),
                          capture=True, read_canary=[str(canary)])
    (rec,) = [e for e in events if e["ev"] == "arg_file"]
    assert rec["too_big"] is True and rec["size"] == (1 << 20) + 1 and "saved_as" not in rec
    assert not list(work.glob("_vexds_arg_*"))


def test_d6_at_a_direct_seeds_api_c(py, tmp_path):
    (tmp_path / "in").mkdir()
    f = tmp_path / "in" / "m.cfg"
    f.write_bytes(b"model: 1")
    events, work = _trace(py, tmp_path, DIRECT, "app_chain.py", "entry", str(f), capture=True)
    (rec,) = [e for e in events if e["ev"] == "arg_file"]
    assert (rec["role"], rec["arg"], rec["ext"]) == ("entry", "path", ".cfg")
    assert (work / rec["saved_as"]).read_bytes() == b"model: 1"


# ---- P8 ----------------------------------------------------------------------------------

BODY = b'{"version": 1}'


@pytest.fixture
def poc_server():
    """The PoC's own file server on loopback: /ref.json, a redirect to it, one off loopback."""
    hits = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            if self.path == "/ref.json":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(BODY)
            elif self.path == "/to-loopback":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/ref.json")
                self.end_headers()
            elif self.path == "/off-loopback":
                self.send_response(302)
                self.send_header("Location", "http://192.0.2.1/ref.json")
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", hits
    srv.shutdown()


def test_p8_a_loopback_url_is_downloaded_once_and_saved_like_a_file(py, tmp_path, poc_server):
    base, hits = poc_server
    url = f"{base}/ref.json"
    events, work = _trace(py, tmp_path, TRANSITIVE, "app_wrap.py", "url", url, url, capture=True)
    recs = [e for e in events if e["ev"] == "arg_file"]
    assert len(recs) == 2 and hits == ["/ref.json"]        # two calls, one download
    digest = hashlib.sha256(BODY).hexdigest()
    assert {k: recs[0][k] for k in ("url", "source_url", "saved_as", "size", "sha256", "ext")} == \
        {"url": True, "source_url": url, "saved_as": f"_vexds_arg_{digest}.json", "size": len(BODY),
         "sha256": digest, "ext": ".json"}
    assert (work / recs[0]["saved_as"]).read_bytes() == BODY


def test_p8_redirects_are_followed_only_on_loopback(py, tmp_path, poc_server):
    base, _ = poc_server
    events, _ = _trace(py, tmp_path, TRANSITIVE, "app_wrap.py", "url", f"{base}/to-loopback",
                       f"{base}/off-loopback", "http://example.com/x.json", capture=True)
    recs = {e["source_url"]: e for e in events if e["ev"] == "arg_file"}
    assert recs[f"{base}/to-loopback"]["sha256"] == hashlib.sha256(BODY).hexdigest()
    assert recs[f"{base}/off-loopback"]["fetch_failed"] == "redirect_off_loopback"
    assert "http://example.com/x.json" not in recs             # not loopback: the URL is the input


def test_p8_a_failed_download_is_recorded(py, tmp_path):
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    events, _ = _trace(py, tmp_path, TRANSITIVE, "app_wrap.py", "url", f"http://localhost:{port}/x",
                       capture=True)
    (rec,) = [e for e in events if e["ev"] == "arg_file"]
    assert rec["url"] is True and rec["fetch_failed"] == "URLError" and "saved_as" not in rec


def test_p8_a_dict_arguments_entries_are_saved_by_key(py, tmp_path, poc_server):
    """titiler's `**storage_options`: the string-keyed entry `fo` is a loopback URL."""
    base, _ = poc_server
    url = f"{base}/ref.json"
    events, _ = _trace(py, tmp_path, TRANSITIVE, "app_wrap.py", "opts", url, capture=True)
    (rec,) = [e for e in events if e["ev"] == "arg_file"]
    assert (rec["arg"], rec["key"], rec["source_url"]) == ("opts", "fo", url)
    (call,) = O.args(_run("x_h", events))["chainwrap.read_opts"]["calls"]
    assert call["entry_files"]["opts"]["fo"]["sha256"] == hashlib.sha256(BODY).hexdigest()


# ---- CNP when M imports Lib inside M.f ----------------------------------------------------

APP_LAZY = """\
import sys

import lazywrap


def handle(text):
    return lazywrap.read_config(text)


try:
    print(handle(sys.argv[1]))
except NotImplementedError as e:
    print(e)
"""


def test_a_cnp_mutant_whose_wrapper_imports_lib_inside_m_f_is_blocked(py, tmp_path, monkeypatch):
    """Mohannad's #189 review, 3a: M (pandas, snorkel's model_registry) imports Lib inside
    M.f, so without Lib P's call of M.f starts, fails there, and the site is the `except
    ImportError` around the call. M is present: its running is no step of Lib's, so Halt
    after a CNP site forbids only api_c, F_c and H_c."""
    from vexds.build.mutate import _apply_uninstall_from_image
    from vexds.spec.models import VulnLocation
    loc = VulnLocation(module="chainlib", symbol="chainlib.entry", fq_call="chainlib.entry",
                       reach_via=["lazywrap.read_config"], transitive=True)
    mutant, _n = _apply_uninstall_from_image(APP_LAZY, loc)
    assert "except ImportError:" in mutant
    chain = replace(TRANSITIVE, consumer_call=("lazywrap.read_config",))
    fix = tmp_path / "fix"
    (fix / "apps").mkdir(parents=True)
    (fix / "apps" / "app_lazy.py").write_text(mutant)
    shutil.copytree(FIX / "no-lib" / "site-packages", fix / "site-packages")
    monkeypatch.setattr(sys.modules[__name__], "FIX", fix)
    runs = {}
    for name in ("x_a", "x_h"):
        site = str(tmp_path / name / "app_lazy.py")
        events, _ = _trace(py, tmp_path, chain, "app_lazy.py", name, name=name, site_files=[site])
        assert next(e for e in events if e["ev"] == "start")["lib_found"] is False
        assert _calls(events, "consumer_call") and [e for e in events if e["ev"] == "line"]
        runs[name] = _run(name, events)
    v = R.check(R.CNP, runs["x_a"], runs["x_h"], chain)
    assert v.holds, v.detail


# ---- VCNIEP: the guard inside a loose M, or in app.py ---------------------------------------

LOOSE = FIX / "loose-m"
LOOSE_CHAIN = replace(DIRECT, consumer_call=("loosewrap.read_config",))
LOOSE_APP = (LOOSE / "app_loose.py").read_text()


def _dead_guarded(source: str, fq_call: str) -> str:
    """`source` as the VCNIEP mutator writes it: every call of `fq_call` under `if False:`."""
    from vexds.build.mutate import _apply_dead_guard
    from vexds.spec.models import VulnLocation
    top = fq_call.split(".")[0]
    mutant, n = _apply_dead_guard(source, VulnLocation(module=top, symbol=fq_call, fq_call=fq_call))
    assert n == 1 and "if False:" in mutant
    return mutant


def _vcniep(py, tmp_path, chain, app: str, m: str | None, *mode: str):
    """Table 2's VCNIEP row on the mutant's two runs: `app` is app.py, `m` a wrapper in a folder
    beside it."""
    runs = {}
    for name in ("x_a", "x_h"):
        work = tmp_path / name
        work.mkdir()
        (work / "in.txt").write_text(name)
        sites = [str(work / "app.py")]
        if m is not None:
            (work / "loosewrap").mkdir()
            (work / "loosewrap" / "__init__.py").write_text(m)
            sites.append(str(work / "loosewrap" / "__init__.py"))
        events, _ = _trace(py, tmp_path, chain, "app.py", str(work / "in.txt"), *mode, name=name,
                           source=app, site_files=sites)
        assert next(e for e in events if e["ev"] == "start")["lib_found"] is True
        assert [e for e in events if e["ev"] == "line" and e["role"] == "site"]
        runs[name] = _run(name, events)
    return runs, R.check(R.VCNIEP, runs["x_a"], runs["x_h"], chain)


def test_a_vcniep_mutant_guarded_inside_a_loose_m_is_blocked(py, tmp_path):
    """Mohannad's approving #189 review, 1: M is a folder beside app.py, so the guard is around
    api_c inside M.f. M.f starts before the site; api_c never runs (Table 2)."""
    m = _dead_guarded((LOOSE / "loosewrap" / "__init__.py").read_text(), "chainlib.entry")
    runs, v = _vcniep(py, tmp_path, LOOSE_CHAIN, LOOSE_APP, m)
    for r in runs.values():
        assert _calls(r.chain, "consumer_call") and not _calls(r.chain, "entry")
    assert v.holds, v.detail


def test_api_c_after_the_site_of_a_loose_m_is_still_rejected(py, tmp_path):
    m = _dead_guarded((LOOSE / "loosewrap" / "__init__.py").read_text(), "chainlib.entry")
    _runs, v = _vcniep(py, tmp_path, LOOSE_CHAIN, LOOSE_APP, m, "again")
    assert v.causes == ["x_a:Blocked_halt_api_c", "x_h:Blocked_halt_api_c"]


@pytest.mark.parametrize("chain,c_p", [
    (replace(DIRECT, consumer_call=("chainwrap.read_path",)), "chainwrap.read_path"),
    (DIRECT, "chainlib.entry"),
], ids=["packaged M", "direct"])
def test_a_vcniep_guard_in_app_py_is_judged_as_before(py, tmp_path, chain, c_p):
    """M installed, or no M: the guard is around P's own call, and neither c_P nor api_c runs."""
    top = c_p.split(".")[0]
    app = _dead_guarded(LOOSE_APP.replace("loosewrap.read_config", c_p)
                        .replace("import loosewrap", f"import {top}")
                        .replace("chainlib.entry(sys", "getattr(chainlib, 'entry')(sys"), c_p)
    (tmp_path / "ok").mkdir()
    (tmp_path / "again").mkdir()
    runs, v = _vcniep(py, tmp_path / "ok", chain, app, None)
    assert v.holds, v.detail
    assert not any(_calls(r.chain, role) for r in runs.values() for role in ("consumer_call", "entry"))
    _runs, v = _vcniep(py, tmp_path / "again", chain, app, None, "again")
    assert v.causes == ["x_a:Blocked_halt_api_c", "x_h:Blocked_halt_api_c"]
