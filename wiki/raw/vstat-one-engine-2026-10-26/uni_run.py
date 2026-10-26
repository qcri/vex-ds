"""python uni_run.py <out.jsonl> <dataset> <seed_dir> <module> <fq_call> [variant-substring ...]"""
import json, shutil, subprocess, sys, tempfile, time
from pathlib import Path
sys.argv, rest = sys.argv[:1], sys.argv[1:]
out, ds, sd, module, fq = rest[:5]; pick = rest[5:]
sys.path.insert(0, "/exp"); import unified
C = "/opt/codeql/codeql"
base = Path(sd) if ds == "-" else Path("/data") / ds / sd
import os; SAN = [x for x in os.environ.get("SAN", "").split(",") if x]
qd = Path(tempfile.mkdtemp()); (qd / "qlpack.yml").write_text('name: vexds/u\nversion: 0.0.1\ndependencies:\n  codeql/python-all: "*"\n')
(qd / "v.ql").write_text(unified.query(module, fq, sanitizers=SAN))
with open(out, "a") as fh:
    for d in sorted(base.iterdir()):
        if not (d / "code/app.py").exists() or (pick and not any(p in d.name for p in pick)): continue
        s = json.loads((d / "sample.json").read_text()); label = s["vex"]["statements"][0]["status"]
        wd = Path(tempfile.mkdtemp()); src = wd / "src"; shutil.copytree(d / "code", src, ignore=shutil.ignore_patterns("__pycache__", "requirements*.txt", "*.lock"))
        t0 = time.time()
        subprocess.run([C, "database", "create", str(wd/"db"), "--language=python", f"--source-root={src}", "--overwrite", "--threads=2"], capture_output=True)
        r = subprocess.run([C, "query", "run", str(qd/"v.ql"), f"--database={wd/'db'}", f"--output={wd/'o.bqrs'}", "--threads=2"], capture_output=True, text=True)
        n = json.loads(subprocess.run([C, "bqrs", "info", "--format=json", str(wd/"o.bqrs")], capture_output=True, text=True).stdout or "{}").get("result-sets", [{}])[0].get("rows") if r.returncode == 0 else "ERR " + r.stderr[-300:]
        row = dict(seed=Path(sd).name, san=SAN, variant=d.name, label=label, unified=n, s=round(time.time()-t0, 1), transitive="transitive" in sd)
        fh.write(json.dumps(row) + "\n"); fh.flush(); print(row, flush=True)
        shutil.rmtree(wd, ignore_errors=True)
