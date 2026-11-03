"""Re-verify every admitted affected program of direct seeds WITH the benign run (baseline),
as the build does; replay never takes that run. Prints one JSON line per program."""
import json, os, shutil, subprocess, sys, time
from multiprocessing import Pool
from pathlib import Path
from vexds.spec.models import Seed
from vexds.store.progstore import RUN_HARNESS, build_harness_spec
from vexds.sandbox.docker import ensure_cve_image, isolation_args, HARNESS_PYTHON

ROOT, WORK, WORKERS = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
DONE = set(sys.argv[4].split(",")) if len(sys.argv) > 4 else set()

def _image(seed):
    return ensure_cve_image(seed.library.purl, seed.library.version, extra_reqs=seed.library.extra_reqs,
                            python_version=seed.library.python_version, build_timeout_s=3600)

def jobs():
    for sd in sorted(p for p in ROOT.glob("*/*") if (p / "seed.json").is_file()):
        seed = Seed.model_validate_json((sd / "seed.json").read_text())
        if seed.app is not None or seed.cve.location.transitive:
            continue
        for prog in sorted(sd.glob("synth*")):
            if (prog / "sample.json").is_file() and (sd / "shared" / "poc.py").is_file():
                yield sd, prog

def one(job):
    sd, prog = job
    seed = Seed.model_validate_json((sd / "seed.json").read_text())
    wd = WORK / f"{sd.parent.name}__{sd.name}__{prog.name}"
    shutil.rmtree(wd, ignore_errors=True)
    shutil.copytree(prog / "code", wd)
    shutil.copy(sd / "shared" / "poc.py", wd / "poc.py")
    (wd / "seed.json").write_text(seed.model_dump_json())
    (wd / "run_harness.py").write_text(RUN_HARNESS)
    (wd / "harness.json").write_text(json.dumps(build_harness_spec(
        seed, expect_affected=True, justification=None, baseline=True)))
    try:
        img = _image(seed)
    except Exception as e:
        out = {"prog": wd.name, "error": repr(e)[:200]}
        print(json.dumps(out), flush=True)
        return out
    t = time.monotonic()
    r = subprocess.run(["docker", "run", "--rm", *isolation_args(user=f"{os.getuid()}:{os.getgid()}"),
                        "-v", f"{wd}:/app", "-w", "/app", img, HARNESS_PYTHON, "run_harness.py"],
                       capture_output=True, text=True, timeout=600)
    dur = round(time.monotonic() - t, 2)
    try:
        v = json.loads([l for l in r.stdout.splitlines() if l.startswith("{")][-1])
    except Exception:
        v = {"parse_error": r.stderr[-300:]}
    out = {"prog": wd.name, "dur": dur, **{k: v.get(k) for k in
           ("admitted", "v_spec_ok", "v_stat_ok", "v_dyn_ok", "location_reached", "parse_error")},
           "benign": {k: x for k, x in (v.get("app_output") or {}).items() if k.startswith("benign_")} and True}
    print(json.dumps(out), flush=True)
    return out

if __name__ == "__main__":
    WORK.mkdir(parents=True, exist_ok=True)
    js = [j for j in jobs() if f"{j[0].parent.name}__{j[0].name}__{j[1].name}" not in DONE]
    print(json.dumps({"n_jobs": len(js)}), flush=True)
    for sd in sorted({j[0] for j in js}):  # one build per image, before the pool
        try:
            _image(Seed.model_validate_json((sd / "seed.json").read_text()))
        except Exception as e:
            print(json.dumps({"image_error": sd.name, "error": repr(e)[:200]}), flush=True)
    with Pool(WORKERS) as p:
        p.map(one, js, chunksize=1)
