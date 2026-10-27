"""The PoC audit runner and the `poc_client` probe (decision 16 of
wiki/decisions/2026-09-30-synth-targets.md).

These run real subprocesses with the test interpreter -- no Docker -- because the
point is to prove what Python's audit hook does and does not see.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.sandbox import Sandbox
from vexds.verify import dyn
from vexds.verify.probes import ROLE_DECIDES_AFFECTED, ProbeContext, PocClientProbe


def _sandbox(tmp_path: Path) -> Sandbox:
    return Sandbox(library_purl="pkg:pypi/x", library_version="1",
                   venv_dir=Path(sys.prefix), workdir=tmp_path)


def _run(tmp_path: Path, source: str, *, args=None, deny_ports=()):
    """Run `source` as poc.py through the audit runner; return the probe result."""
    sb = _sandbox(tmp_path)
    script = tmp_path / "poc.py"
    script.write_text(source)
    proc = sb.popen_python(dyn._stage_audit_runner(sb), args=args, cwd=tmp_path,
                           env=dyn._audit_env(sb, script, deny_ports=deny_ports))
    out, err = proc.communicate(timeout=30)
    probe = PocClientProbe("poc_client", "attribution", role=ROLE_DECIDES_AFFECTED)
    ctx = SimpleNamespace(workdir=tmp_path, workdir_text=lambda n: _read(tmp_path / n))
    return probe.check(ctx), out, err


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
                           env=dyn._audit_env(sb, script))
    import time; time.sleep(1.0)
    proc.kill(); proc.communicate()
    ctx = SimpleNamespace(workdir=tmp_path, workdir_text=lambda n: _read(tmp_path / n))
    r = PocClientProbe("poc_client", "attribution", role=ROLE_DECIDES_AFFECTED).check(ctx)
    assert r.measured and not r.triggered and r.evidence["finished"] is False


def test_no_trace_is_unmeasured_and_cannot_admit(tmp_path):
    ctx = SimpleNamespace(workdir=tmp_path, workdir_text=lambda n: _read(tmp_path / n))
    r = PocClientProbe("poc_client", "attribution", role=ROLE_DECIDES_AFFECTED).check(ctx)
    assert not r.measured and not r.triggered


def test_a_stale_trace_from_the_previous_program_is_cleared(tmp_path):
    sb = _sandbox(tmp_path)
    (tmp_path / dyn.POC_TRACE_FILE).write_text('{"started": true}\n')
    dyn._audit_env(sb, tmp_path / "poc.py")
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
    import yaml
    from vexds.spec.models import Seed
    from vexds.verify.probes import poc_forbidden_ports
    seeds = Path(__file__).resolve().parents[2] / "datasets" / "paper10-direct" / "spec" / "seeds"
    load = lambda n: Seed.model_validate(yaml.safe_load((seeds / n).read_text()))
    pyjwt = load("pyjwt_cve_2026_48522.yaml")
    assert poc_forbidden_ports(pyjwt) == [9301]          # the catalogue's, not the seed's (P5)
    assert poc_forbidden_ports(load("pyyaml_cve_2020_14343.yaml")) == []


def test_an_app_on_the_canary_port_is_refused():
    import yaml
    from vexds.spec.models import Seed
    from vexds.verify.probes import ProbeCatalogueError, poc_forbidden_ports
    path = (Path(__file__).resolve().parents[2] / "datasets" / "paper10-direct" / "spec"
            / "seeds" / "pyjwt_cve_2026_48522.yaml")
    seed = Seed.model_validate(yaml.safe_load(path.read_text()))
    seed.synth.expected_port = 9301
    with pytest.raises(ProbeCatalogueError, match="canary"):
        poc_forbidden_ports(seed)
