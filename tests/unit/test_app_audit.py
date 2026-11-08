"""The app audit (coverage runner hook + the `app_audit` probe).

DIAGNOSTICS ONLY: the probe is `supporting`, recorded and never deciding
(decision 3 of wiki/decisions/2026-09-29-vdyn-rework.md). The tests that matter
most are the ones proving it cannot change a verdict, because the hook lives in
the coverage runner -- the part of V_dyn every verdict depends on.

The runner is exercised for real (a subprocess with coverage), no Docker.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from vexds.spec.models import Seed, load_seed, seed_paths
from vexds.verify import dyn
from vexds.verify.probes import (
    APP_AUDIT_FILE, ROLE_RECORDED, AppAuditProbe, ProbeResult, load_catalogue, probes_for)

pytest.importorskip("coverage")

REPO = Path(__file__).resolve().parents[2]


def _launch(tmp_path: Path, app_src: str, *, audit: bool = True) -> subprocess.Popen:
    (tmp_path / "app.py").write_text(app_src)
    (tmp_path / "_vexds_runner.py").write_text(dyn._COVERAGE_RUNNER)
    env = dict(os.environ, VEXDS_APP_PATH=str(tmp_path / "app.py"),
               VEXDS_TRACE_PATH=str(tmp_path / "trace.json"),
               VEXDS_LOCATION_FILE_SUB="app.py", VEXDS_LOCATION_FUNC="main")
    if audit:
        env["VEXDS_APP_AUDIT_PATH"] = str(tmp_path / APP_AUDIT_FILE)
    return subprocess.Popen([sys.executable, str(tmp_path / "_vexds_runner.py")], cwd=tmp_path,
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def _run(tmp_path: Path, app_src: str, *, audit: bool = True):
    p = _launch(tmp_path, app_src, audit=audit)
    p.communicate(timeout=60)
    trace = json.loads((tmp_path / "trace.json").read_text())
    return p.returncode, trace


def _probe(tmp_path: Path) -> ProbeResult:
    ctx = SimpleNamespace(workdir=tmp_path, workdir_text=lambda n: (
        (tmp_path / n).read_text() if (tmp_path / n).exists() else ""))
    return AppAuditProbe("app_audit", "diagnostic", role=ROLE_RECORDED).check(ctx)


def _events(r: ProbeResult) -> set[str]:
    return {e["event"] for e in r.evidence["events"]}


SPAWNS = "import os, subprocess\ndef main():\n    os.system('true'); subprocess.run(['true'])\nmain()\n"


# --------------------------------------------------------------------------
# What it records
# --------------------------------------------------------------------------


def test_an_app_that_does_nothing_notable_is_measured_and_untriggered(tmp_path):
    _run(tmp_path, "def main():\n    return 1\nmain()\n")
    r = _probe(tmp_path)
    assert r.measured and not r.triggered and r.evidence["finished"] is True
    assert r.evidence["n_events"] == 0


def test_spawns_are_recorded(tmp_path):
    _run(tmp_path, SPAWNS)
    r = _probe(tmp_path)
    assert r.triggered and {"os.system", "subprocess.Popen"} <= _events(r)


def test_unpickling_is_recorded_with_the_class_it_resolves(tmp_path):
    _run(tmp_path, "import pickle, collections\ndef main():\n"
                   "    pickle.loads(pickle.dumps(collections.OrderedDict()))\nmain()\n")
    r = _probe(tmp_path)
    assert "pickle.find_class" in _events(r)
    assert any(e["target"] == "collections.OrderedDict" for e in r.evidence["events"])


def test_a_network_connection_is_recorded_with_its_address(tmp_path):
    _run(tmp_path, "import socket\ndef main():\n    try: socket.create_connection(('127.0.0.1', 9), timeout=1)\n"
                   "    except OSError: pass\nmain()\n")
    r = _probe(tmp_path)
    assert any(e["event"] == "socket.connect" and "127.0.0.1" in e["target"]
               for e in r.evidence["events"])


def test_events_are_capped_but_still_counted(tmp_path):
    _run(tmp_path, "import os\ndef main():\n    for _ in range(80):\n        os.system('true')\nmain()\n")
    r = _probe(tmp_path)
    assert len(r.evidence["events"]) <= 20 and r.evidence["n_events"] == 80
    assert len((tmp_path / APP_AUDIT_FILE).read_text().splitlines()) <= 52   # started + 50 + finished


def test_a_server_killed_on_its_timeout_still_leaves_its_record(tmp_path):
    """Every HTTP app ends by SIGTERM; the record must already be on disk."""
    p = _launch(tmp_path, "import os, time\ndef main():\n    os.system('true')\n    time.sleep(60)\nmain()\n")
    audit = tmp_path / APP_AUDIT_FILE
    deadline = time.time() + 30
    while time.time() < deadline:
        if audit.exists() and "os.system" in audit.read_text():
            break
        time.sleep(0.1)
    else:
        p.kill()
        pytest.fail("the app never reached os.system")
    assert p.poll() is None, "the app must still be running when it is killed"
    p.send_signal(signal.SIGTERM)
    p.communicate(timeout=30)
    r = _probe(tmp_path)
    assert r.measured and "os.system" in _events(r)
    assert (tmp_path / "trace.json").exists()          # and the coverage trace still landed


def test_no_record_means_unmeasured_and_cannot_trigger(tmp_path):
    r = _probe(tmp_path)
    assert not r.measured and not r.triggered


def test_a_stale_record_is_cleared_before_launch(tmp_path):
    """v_dyn removes the previous program's file, so a runner that never starts
    reads as unmeasured rather than inheriting the last program's events."""
    src = (REPO / "src/vexds/verify/dyn.py").read_text()
    assert "(sandbox.workdir / APP_AUDIT_FILE).unlink(missing_ok=True)" in src


# --------------------------------------------------------------------------
# It must not change what the runner already reported
# --------------------------------------------------------------------------


@pytest.mark.parametrize("name,src", [
    ("plain", "def main():\n    return 1\nmain()\n"),
    ("spawns", SPAWNS),
    ("exits-2", "import sys\ndef main():\n    sys.exit(2)\nmain()\n"),
    ("crashes", "def main():\n    raise RuntimeError('boom')\nmain()\n"),
    ("import-error", "import not_a_real_module_xyz\ndef main():\n    pass\nmain()\n"),
])
def test_the_coverage_trace_and_exit_code_are_the_same_with_and_without_the_hook(tmp_path, name, src):
    a, b = tmp_path / "off", tmp_path / "on"
    a.mkdir(); b.mkdir()
    rc_off, trace_off = _run(a, src, audit=False)
    rc_on, trace_on = _run(b, src, audit=True)
    for t in (trace_off, trace_on):
        t.pop("library_files_covered", None)
        for o in t.get("unhandled_origins", []):    # the two runs sit in different dirs
            o["file"] = Path(o["file"]).name
    assert (rc_off, trace_off) == (rc_on, trace_on), name
    assert not (a / APP_AUDIT_FILE).exists()           # hook off: nothing written at all


def test_a_runner_started_without_the_path_behaves_as_before(tmp_path):
    rc, trace = _run(tmp_path, SPAWNS, audit=False)
    assert rc == 0 and trace["location_reached"] is True and trace["app_started"] is True


def test_an_unwritable_audit_path_does_not_stop_the_app(tmp_path):
    (tmp_path / "app.py").write_text(SPAWNS)
    (tmp_path / "_vexds_runner.py").write_text(dyn._COVERAGE_RUNNER)
    env = dict(os.environ, VEXDS_APP_PATH=str(tmp_path / "app.py"),
               VEXDS_TRACE_PATH=str(tmp_path / "trace.json"),
               VEXDS_LOCATION_FILE_SUB="app.py", VEXDS_LOCATION_FUNC="main",
               VEXDS_APP_AUDIT_PATH=str(tmp_path / "no_such_dir" / "audit.jsonl"))
    p = subprocess.run([sys.executable, str(tmp_path / "_vexds_runner.py")], cwd=tmp_path,
                       env=env, capture_output=True, text=True, timeout=60)
    assert p.returncode == 0
    assert json.loads((tmp_path / "trace.json").read_text())["location_reached"] is True


# --------------------------------------------------------------------------
# Supporting: it can never decide
# --------------------------------------------------------------------------


def _res(name, role, triggered, measured=True):
    return ProbeResult(name, "x", triggered, role, measured=measured)


@pytest.mark.parametrize("expect_reached", [True, False])
@pytest.mark.parametrize("audit_triggered", [True, False])
@pytest.mark.parametrize("audit_measured", [True, False])
def test_the_audit_never_changes_a_verdict(expect_reached, audit_triggered, audit_measured):
    base = [_res("fs_region", "decides_both", expect_reached),
            _res("runnable", "decides_not_affected", True)]
    audit = _res("app_audit", ROLE_RECORDED, audit_triggered and audit_measured, audit_measured)
    assert dyn._probe_verdict(base + [audit], expect_reached=expect_reached) == \
        dyn._probe_verdict(base, expect_reached=expect_reached)


def test_every_committed_seed_gets_it_as_supporting():
    seen = 0
    for d in ("datasets/paper10-direct/spec/seeds", "datasets/paper10/spec/seeds", "tests/fixtures/seeds"):
        for f in seed_paths(REPO / d):
            seed = load_seed(f)
            roles = {p.name: p.role for p in probes_for(seed)}
            assert roles.get("app_audit") == ROLE_RECORDED, f.name
            seen += 1
    assert seen >= 20


def test_the_catalogue_entry_declares_no_role():
    entry = load_catalogue()["probes"]["app_audit"]
    assert "role" not in entry and entry["check"] == "app_audit"


# --------------------------------------------------------------------------
# Events raised from inside the seed's library (decision 2026-11-05-poc-native-lib)
# --------------------------------------------------------------------------


def _seedlib(site: Path) -> None:
    """An installed distribution `seedlib` whose reader unpickles, as pyarrow 13 does."""
    pkg = site / "seedlib"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text(
        "import pickle, collections\n"
        "def read():\n    return pickle.loads(pickle.dumps(collections.OrderedDict()))\n")
    info = site / "seedlib-1.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: seedlib\nVersion: 1.0\n")
    (info / "RECORD").write_text("seedlib/__init__.py,,\nseedlib-1.0.dist-info/METADATA,,\n")


def _via_records(tmp_path: Path, dist: str) -> list[dict]:
    site = tmp_path / "site"
    _seedlib(site)
    work = tmp_path / "work"
    work.mkdir()
    (work / "app.py").write_text(
        "import subprocess, seedlib\ndef main():\n"
        "    subprocess.run(['true'])\n    seedlib.read()\nmain()\n")
    (work / "_vexds_runner.py").write_text(dyn._COVERAGE_RUNNER)
    env = dict(os.environ, VEXDS_APP_PATH=str(work / "app.py"), VEXDS_TRACE_PATH=str(work / "trace.json"),
               VEXDS_LOCATION_FILE_SUB="app.py", VEXDS_LOCATION_FUNC="main",
               VEXDS_APP_AUDIT_PATH=str(work / APP_AUDIT_FILE), VEXDS_APP_SEED_DIST=dist,
               PYTHONPATH=str(site))
    subprocess.run([sys.executable, str(work / "_vexds_runner.py")], cwd=work, env=env,
                   capture_output=True, timeout=60)
    return [json.loads(l) for l in (work / APP_AUDIT_FILE).read_text().splitlines()
            if l.strip() and "event" in l]


def test_an_event_raised_from_inside_the_seed_library_is_marked(tmp_path):
    recs = _via_records(tmp_path, "seedlib")
    unpickle = [r for r in recs if r["event"] == "pickle.find_class"]
    spawn = [r for r in recs if r["event"] == "subprocess.Popen"]
    assert unpickle and all(r.get("via_lib") for r in unpickle)
    assert spawn and not any(r.get("via_lib") for r in spawn)   # the app's own helper process


def test_without_the_seed_library_nothing_is_marked(tmp_path):
    recs = _via_records(tmp_path, "")
    assert recs and not any(r.get("via_lib") for r in recs)


def _frameless_records(tmp_path: Path, in_lib: bool) -> tuple[list[dict], dict]:
    """An event raised from a thread with no Python frame, as Arrow's C++ pool raises
    pyarrow's unpickle (openml.org, evidently, 2026-11-05). `_thread.start_new_thread`
    on a builtin runs it with no Python frame. `in_lib`: the starting thread waits
    inside the seed library's code (as the request waits in read_table) or outside it."""
    site = tmp_path / "site"
    pkg = site / "seedlib"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text(
        "import _thread, sys, time\n"
        "def fire():\n"
        "    _thread.start_new_thread(sys.audit, ('pickle.find_class', 'posix', 'system'))\n"
        "def read():\n    fire(); time.sleep(0.5)\n")
    info = site / "seedlib-1.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: seedlib\nVersion: 1.0\n")
    (info / "RECORD").write_text("seedlib/__init__.py,,\nseedlib-1.0.dist-info/METADATA,,\n")
    work = tmp_path / "work"
    work.mkdir()
    body = "    seedlib.read()\n" if in_lib else "    seedlib.fire(); time.sleep(0.5)\n"
    (work / "app.py").write_text("import time, seedlib\ndef main():\n" + body + "main()\n")
    (work / "_vexds_runner.py").write_text(dyn._COVERAGE_RUNNER)
    env = dict(os.environ, VEXDS_APP_PATH=str(work / "app.py"), VEXDS_TRACE_PATH=str(work / "trace.json"),
               VEXDS_LOCATION_FILE_SUB="app.py", VEXDS_LOCATION_FUNC="main",
               VEXDS_APP_AUDIT_PATH=str(work / APP_AUDIT_FILE), VEXDS_APP_SEED_DIST="seedlib",
               PYTHONPATH=str(site))
    subprocess.run([sys.executable, str(work / "_vexds_runner.py")], cwd=work, env=env,
                   capture_output=True, timeout=60)
    lines = [json.loads(l) for l in (work / APP_AUDIT_FILE).read_text().splitlines() if l.strip()]
    return [r for r in lines if "event" in r], next((r for r in lines if "finished" in r), {})


def test_an_event_from_a_frameless_thread_is_written_and_marked_when_the_library_runs(tmp_path):
    recs, _ = _frameless_records(tmp_path, in_lib=True)
    hits = [r for r in recs if r["event"] == "pickle.find_class"]
    assert hits and all(r.get("via_lib") for r in hits)


def test_a_frameless_event_outside_the_library_is_written_but_not_marked(tmp_path):
    recs, _ = _frameless_records(tmp_path, in_lib=False)
    hits = [r for r in recs if r["event"] == "pickle.find_class"]
    assert hits and not any(r.get("via_lib") for r in hits)


def test_another_distribution_in_the_seed_librarys_namespace_is_not_marked(tmp_path):
    # #105 review: `nsother` shares the namespace folder `ns/` with the seed library
    # `nsseed`; its unpickle is not the seed library's doing, the seed's own one is.
    site = tmp_path / "site"
    for name, sub in (("nsseed", "seed"), ("nsother", "other")):
        pkg = site / "ns" / sub
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text(
            "import pickle, collections\n"
            "def read():\n    return pickle.loads(pickle.dumps(collections.Counter() if %r == 'seed' else collections.OrderedDict()))\n" % sub)
        info = site / f"{name}-1.0.dist-info"
        info.mkdir()
        (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n")
        (info / "RECORD").write_text(f"ns/{sub}/__init__.py,,\n{name}-1.0.dist-info/METADATA,,\n")
    work = tmp_path / "work"
    work.mkdir()
    (work / "app.py").write_text("import ns.seed, ns.other\ndef main():\n    ns.other.read()\n    ns.seed.read()\nmain()\n")
    (work / "_vexds_runner.py").write_text(dyn._COVERAGE_RUNNER)
    env = dict(os.environ, VEXDS_APP_PATH=str(work / "app.py"), VEXDS_TRACE_PATH=str(work / "trace.json"),
               VEXDS_LOCATION_FILE_SUB="app.py", VEXDS_LOCATION_FUNC="main",
               VEXDS_APP_AUDIT_PATH=str(work / APP_AUDIT_FILE), VEXDS_APP_SEED_DIST="nsseed",
               PYTHONPATH=str(site))
    subprocess.run([sys.executable, str(work / "_vexds_runner.py")], cwd=work, env=env,
                   capture_output=True, timeout=60)
    recs = [json.loads(l) for l in (work / APP_AUDIT_FILE).read_text().splitlines() if l.strip() and "event" in l]
    other = [r for r in recs if r["event"] == "pickle.find_class" and r["target"] == "collections.OrderedDict"]
    seed = [r for r in recs if r["event"] == "pickle.find_class" and r["target"] == "collections.Counter"]
    assert other and not any(r.get("via_lib") for r in other)
    assert seed and all(r.get("via_lib") for r in seed)
