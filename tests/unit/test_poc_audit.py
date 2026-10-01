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
from vexds.verify.probes import ROLE_ATTRIBUTION, ProbeContext, PocClientProbe


def _sandbox(tmp_path: Path) -> Sandbox:
    return Sandbox(library_purl="pkg:pypi/x", library_version="1",
                   venv_dir=Path(sys.prefix), workdir=tmp_path)


def _run(tmp_path: Path, source: str, *, args=None):
    """Run `source` as poc.py through the audit runner; return the probe result."""
    sb = _sandbox(tmp_path)
    script = tmp_path / "poc.py"
    script.write_text(source)
    proc = sb.popen_python(dyn._stage_audit_runner(sb), args=args, cwd=tmp_path,
                           env=dyn._audit_env(sb, script))
    out, err = proc.communicate(timeout=30)
    probe = PocClientProbe("poc_client", "attribution", role=ROLE_ATTRIBUTION)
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
    r = PocClientProbe("poc_client", "attribution", role=ROLE_ATTRIBUTION).check(ctx)
    assert r.measured and not r.triggered and r.evidence["finished"] is False


def test_no_trace_is_unmeasured_and_cannot_admit(tmp_path):
    ctx = SimpleNamespace(workdir=tmp_path, workdir_text=lambda n: _read(tmp_path / n))
    r = PocClientProbe("poc_client", "attribution", role=ROLE_ATTRIBUTION).check(ctx)
    assert not r.measured and not r.triggered


def test_a_stale_trace_from_the_previous_program_is_cleared(tmp_path):
    sb = _sandbox(tmp_path)
    (tmp_path / dyn.POC_TRACE_FILE).write_text('{"started": true}\n')
    dyn._audit_env(sb, tmp_path / "poc.py")
    assert not (tmp_path / dyn.POC_TRACE_FILE).exists()


def test_the_generated_template_is_clean(tmp_path):
    """The template reads poc.body and makes one request: never flagged."""
    r, out, _ = _run(tmp_path, dyn._GENERATED_POC_CLIENT)
    assert r.measured and r.triggered, r.evidence
    assert "no-op" in out


def test_the_trace_file_is_not_flagged_by_its_own_runner(tmp_path):
    r, _, _ = _run(tmp_path, "pass")
    assert r.triggered and r.evidence["n_violations"] == 0
