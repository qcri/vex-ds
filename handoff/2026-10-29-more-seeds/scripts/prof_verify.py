"""Time each verifier, and each wait inside V_dyn, for one stored attempt (2026-11-01).

This found the ~20 s of idle waiting per http verify that #93 removes: a 10 s
Popen.wait for a server that never exits, and a 10 s wait_for_port_free that
TIME_WAIT always runs out.

usage (from a worktree, PYTHONPATH=src):
  python3 prof_verify.py <seed dir | seed.json> <attempt dir (code/app.py, poc.py)> <work dir> <image tag>
The image is the per-CVE image (sandbox.docker.ensure_cve_image). Prints TIMING lines and the verdict,
and writes the verdict next to the work dir as <work dir>.verdict.json.

(Recreated 2026-11-03 from the session record; the run used the same code.)
"""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from vexds.sandbox.docker import HARNESS_PYTHON, isolation_args
from vexds.spec.models import Seed, load_seed
from vexds.store.progstore import RUN_HARNESS, build_harness_spec

src = Path(sys.argv[1])
seed = Seed.model_validate_json(src.read_text()) if src.suffix == ".json" else load_seed(src)
att, wd, img = Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
shutil.rmtree(wd, ignore_errors=True)
wd.mkdir(parents=True)
(wd / "app.py").write_text((att / "code" / "app.py").read_text())
poc = (att / "poc.py").read_text() if (att / "poc.py").exists() else ""
(wd / "poc.py").write_text(poc)
(wd / "seed.json").write_text(seed.model_dump_json())
(wd / "run_harness.py").write_text(RUN_HARNESS)
(wd / "harness.json").write_text(json.dumps(build_harness_spec(seed, expect_affected=True, justification=None)))

# Runs inside the container: wrap the verifiers and V_dyn's waits with timers, then run the harness.
(wd / "prof.py").write_text('''
import time, runpy
import subprocess as sp
_ow = sp.Popen.wait
def pw(self, timeout=None):
    t = time.monotonic()
    try:
        return _ow(self, timeout)
    finally:
        dt = time.monotonic() - t
        if dt > 0.5:
            print("TIMING Popen.wait(timeout=%s) %s" % (timeout, round(dt, 2)), flush=True)
sp.Popen.wait = pw
import vexds.verify.dyn as d
for n in ("v_dyn", "v_dyn_baselined", "_run_poc_client", "wait_for_port", "wait_for_port_free", "_check_all"):
    f = getattr(d, n)
    def w(*a, _f=f, _n=n, **k):
        t = time.monotonic(); r = _f(*a, **k)
        print("TIMING dyn." + _n, round(time.monotonic() - t, 2), flush=True); return r
    setattr(d, n, w)
import vexds.verify.gate as g
for n in ("v_spec", "v_stat", "v_dyn_baselined"):
    f = getattr(g, n)
    def w(*a, _f=f, _n=n, **k):
        t = time.monotonic(); r = _f(*a, **k)
        print("TIMING", _n, round(time.monotonic() - t, 2), flush=True); return r
    setattr(g, n, w)
t = time.monotonic()
runpy.run_path("run_harness.py", run_name="__main__")
print("TIMING total-in-container", round(time.monotonic() - t, 2))
''')
t = time.monotonic()
r = subprocess.run(["docker", "run", "--rm", *isolation_args(user=f"{os.getuid()}:{os.getgid()}"),
                    "-v", f"{wd}:/app", "-w", "/app", img, HARNESS_PYTHON, "prof.py"],
                   capture_output=True, text=True)
print("\n".join(line for line in r.stdout.splitlines() if line.startswith("TIMING")))
print("TIMING docker-run wall", round(time.monotonic() - t, 2))
print(r.stderr[-800:])
v = json.loads([line for line in r.stdout.splitlines() if line.startswith("{")][-1])
print("VERDICT", {k: v.get(k) for k in ("v_spec_ok", "v_stat_ok", "v_dyn_ok", "admitted")})
json.dump(v, open(wd.parent / (wd.name + ".verdict.json"), "w"))
