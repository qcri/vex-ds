"""Replay every admitted sample of the copied datasets; report verdicts that differ."""
import json, sqlite3, sys, time
from multiprocessing import Pool
from pathlib import Path
ROOT = Path(sys.argv[1]); WORKERS = int(sys.argv[2])

def one(job):
    ds, pid = job
    from vexds.store import replay as r
    conn = sqlite3.connect(ROOT / ds / "vexds.db", timeout=120); conn.row_factory = sqlite3.Row
    try:
        res = r.replay_program(conn, pid, base_dir=ROOT / ds); conn.commit()
    except Exception as e:
        res = {"error": repr(e)[:300]}
    keys = ("admitted", "v_spec_ok", "v_stat_ok", "v_dyn_ok", "location_reached", "duration_s", "error", "exit_code")
    out = {"ds": ds, "pid": pid, **{k: res.get(k) for k in keys}}
    print(json.dumps(out), flush=True)
    return out

jobs = []
for ds in sorted(p.name for p in ROOT.iterdir() if (p / "vexds.db").exists()):
    c = sqlite3.connect(ROOT / ds / "vexds.db")
    jobs += [(ds, p) for (p,) in c.execute("select program_id from samples order by program_id")]
t = time.monotonic()
with Pool(WORKERS) as pool:
    res = pool.map(one, jobs, chunksize=1)
bad = [x for x in res if x.get("admitted") is not True]
print(json.dumps({"total": len(res), "admitted": len(res) - len(bad), "not_admitted": len(bad), "wall_min": round((time.monotonic() - t) / 60, 1)}))
