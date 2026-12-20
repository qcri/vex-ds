"""Sink by side effects: the tracer and the affected/fixed comparison, without venvs."""
import json
import subprocess
import sys

from vexds.harvest import sinkrun as SR

LIB_V1 = '''
import os
def save(root, name, data):
    path = os.path.join(root, name)            # v1: no check
    with open(path, "w") as f:
        f.write(data)
'''
LIB_V2 = '''
import os
def save(root, name, data):
    path = os.path.realpath(os.path.join(root, name))
    if not path.startswith(os.path.realpath(root) + os.sep):
        raise ValueError("outside")
    with open(path, "w") as f:
        f.write(data)
'''
DRIVER = '''
import os, sys
import demo
w = sys.argv[1]
os.makedirs(os.path.join(w, "root"))
open(os.path.join(w, "driver-own.txt"), "w").write("not the library's")
try:
    demo.save(os.path.join(w, "root"), "ok.txt", "fine")
    demo.save(os.path.join(w, "root"), "../VEXMARK", "VEXMARK")
except ValueError as e:
    print("refused", e)
'''


def _trace(tmp_path, lib, tag):
    site = tmp_path / f"site-{tag}"
    (site / "demo").mkdir(parents=True)
    (site / "demo" / "__init__.py").write_text(lib)
    work = tmp_path / f"work-{tag}"
    work.mkdir()
    (tmp_path / "t.py").write_text(SR.TRACER)
    (tmp_path / "d.py").write_text(DRIVER)
    out = tmp_path / f"out-{tag}.json"
    subprocess.run([sys.executable, str(tmp_path / "t.py"), str(out), "demo", str(tmp_path / "d.py"), str(work)],
                   check=True, cwd=work, env={"PYTHONPATH": str(site), "VEXDS_TRACER_SITE": str(site),
                                              "PATH": "/usr/bin:/bin"})
    d = json.loads(out.read_text())
    for e in d["events"]:
        e["args"] = [a.replace(str(work.resolve()), "$W") for a in e["args"]]
    return SR.Run(tag, d["status"], d["events"])


def test_only_the_package_s_effects_are_recorded_with_their_frame(tmp_path):
    r = _trace(tmp_path, LIB_V1, "v1")
    paths = [e["args"][0] for e in r.events if e["event"] == "open"]
    assert "$W/root/ok.txt" in paths and "$W/VEXMARK" in paths
    assert "$W/driver-own.txt" not in paths                     # the driver's own write: no package frame
    e = next(e for e in r.events if e["args"][0] == "$W/VEXMARK")
    assert e["sink"][1] == "save" and 'open(path, "w")' in e["sink"][3]


def test_the_effect_only_the_affected_release_has_is_the_cve_s(tmp_path):
    res = SR.compare("demo", _trace(tmp_path, LIB_V1, "v1"), _trace(tmp_path, LIB_V2, "v2"))
    assert [(e.event, e.args, e.marked, e.witness) for e in res.only_affected] == \
        [("open", ["$W/VEXMARK", "write"], True, "filesystem")]
    assert res.both >= 1                                         # ok.txt is written by both: not the CVE's


def test_witness_by_effect_kind():
    assert SR.witness_of("open", ["x", "read"], "") == "file_read"
    assert SR.witness_of("subprocess.Popen", [], "") == "exec"
    assert SR.witness_of("socket.connect", [], "") == "ssrf_canary"
    assert SR.witness_of("pickle.find_class", [], "") == "deserialization"
