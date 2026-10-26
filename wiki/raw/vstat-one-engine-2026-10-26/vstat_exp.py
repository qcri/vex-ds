"""V_stat one-engine experiment: run Semgrep presence, CodeQL VstatTaint.ql and the
CodeQL boundary query on the same app variants, and record counts and timings.

Run inside the harness image:  python vstat_exp.py <seed_dir> <spec_yaml> <out.jsonl> [--regen]
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from vexds.spec.models import MutationSpec, VexJustification, load_seed
from vexds.verify.boundary import boundary_query
from vexds.verify.stat import _v_stat_semgrep, _vstat_codeql_rules_dir

CODEQL = "/opt/codeql/codeql"
seed_dir, spec_yaml, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
regen = "--regen" in sys.argv
import yaml as _y
_raw = _y.safe_load(spec_yaml.read_text())
_l = _raw["cve"]["location"]
if "." not in str(_l["fq_call"]):  # P8: the 09-28 specs predate the two-part form
    _l["fq_call"] = f'{_l["module"].split(".")[-1]}.{_l["fq_call"]}'
_tmp_spec = Path(tempfile.mkdtemp()) / spec_yaml.name
_tmp_spec.write_text(_y.safe_dump(_raw))
seed = load_seed(_tmp_spec)
loc = seed.cve.location


def variants():
    """(name, expected_label, origin, code_dir) for the dataset's variants."""
    for d in sorted(seed_dir.iterdir()):
        sj = d / "sample.json"
        if not sj.exists():
            continue
        s = json.loads(sj.read_text())
        status = ((s.get("vex") or {}).get("statements") or [{}])[0].get("status")
        yield d.name, status, "dataset-09-28", d / "code"


def regenerated(tmp: Path):
    """Current main's mutations applied to the dataset's affected app."""
    synth = seed_dir / "synth" / "code"
    src = (synth / "app.py").read_text()
    manifest = (synth / "requirements.txt").read_text() if (synth / "requirements.txt").exists() else ""
    for j in VexJustification:
        spec = MutationSpec(id=f"regen-{j.value}", target_justification=j, description="exp")
        name = f"regen-{j.value}"
        try:
            from vexds.build.mutate import apply_mutation
            res = apply_mutation(src, spec, seed, manifest=manifest or "x==1\n",
                                 sink_calls=[], sink_files={}, installed=None)
        except Exception as e:  # noqa: BLE001 -- record why a form was not built
            yield name, "not_affected", f"skip: {type(e).__name__}: {str(e)[:160]}", None
            continue
        d = tmp / name
        shutil.copytree(synth, d)
        (d / "app.py").write_text(res.new_source)
        yield name, "not_affected", "regen-main", d


def stage(code: Path, dst: Path) -> None:
    dst.mkdir(parents=True)
    shutil.copy(code / "app.py", dst / "app.py")
    for e in code.iterdir():
        if e.is_dir() and e.name != "__pycache__" and (e / "__init__.py").exists():
            shutil.copytree(e, dst / e.name, ignore=shutil.ignore_patterns("__pycache__"))


def bqrs_rows(bqrs: Path) -> int:
    info = subprocess.run([CODEQL, "bqrs", "info", "--format=json", str(bqrs)],
                          capture_output=True, text=True)
    rs = json.loads(info.stdout).get("result-sets", [])
    return int(rs[0]["rows"]) if rs else 0


def codeql(code: Path, wd: Path) -> dict:
    src, db = wd / "src", wd / "db"
    stage(code, src)
    t0 = time.time()
    c = subprocess.run([CODEQL, "database", "create", str(db), "--language=python",
                        f"--source-root={src}", "--overwrite", "--threads=2", "--ram=3000"],
                       capture_output=True, text=True, timeout=900)
    r = {"db_s": round(time.time() - t0, 1)}
    if c.returncode:
        r["error"] = c.stderr[-300:]
        return r
    # (1) the direct query, VstatTaint.ql, with the sink bound through seedSink
    sink = wd / "sink.csv"
    sink.write_text(f'"{loc.fq_call}"\n')
    t0 = time.time()
    q = subprocess.run([CODEQL, "query", "run", str(_vstat_codeql_rules_dir() / "VstatTaint.ql"),
                        f"--database={db}", f"--external=seedSink={sink}",
                        f"--output={wd/'t.bqrs'}", "--threads=2", "--ram=3000"],
                       capture_output=True, text=True, timeout=900)
    r["taintql_s"] = round(time.time() - t0, 1)
    r["taintql"] = bqrs_rows(wd / "t.bqrs") if q.returncode == 0 else f"ERR {q.stderr[-200:]}"
    # (2) the boundary query (transitive V_stat today), app-only DB
    qd = wd / "bq"
    qd.mkdir()
    (qd / "qlpack.yml").write_text('name: vexds/boundary\nversion: 0.0.1\n'
                                   'dependencies:\n  codeql/python-all: "*"\n')
    (qd / "boundary.ql").write_text(boundary_query(loc.fq_call, loc.module or "", seed.cve.cwe))
    t0 = time.time()
    q = subprocess.run([CODEQL, "query", "run", str(qd / "boundary.ql"), f"--database={db}",
                        f"--output={wd/'b.bqrs'}", "--threads=2", "--ram=3000"],
                       capture_output=True, text=True, timeout=900)
    r["boundary_s"] = round(time.time() - t0, 1)
    r["boundary"] = bqrs_rows(wd / "b.bqrs") if q.returncode == 0 else f"ERR {q.stderr[-200:]}"
    return r


with tempfile.TemporaryDirectory() as td, out.open("a") as fh:
    tmp = Path(td)
    vs = list(variants()) + (list(regenerated(tmp / "regen")) if regen else [])
    for i, (name, label, origin, code) in enumerate(vs):
        row = {"seed": seed.seed_id, "fq_call": loc.fq_call, "module": loc.module,
               "transitive": bool(loc.transitive), "variant": name, "label": label,
               "origin": origin, "engine_in_seed": seed.verification.v_stat.engine}
        if code is None:
            fh.write(json.dumps(row) + "\n"); fh.flush()
            continue
        if origin == "regen-main":
            row["app_diff_lines"] = sum(
                1 for a, b in zip((seed_dir / "synth/code/app.py").read_text().splitlines(),
                                  (code / "app.py").read_text().splitlines()) if a != b)
        t0 = time.time()
        sg = _v_stat_semgrep(code / "app.py", loc.fq_call, expect_alert=True)
        row["semgrep"] = sg.issues_for_rule if "error" not in sg.detail and "not on PATH" not in sg.detail else sg.detail
        row["semgrep_s"] = round(time.time() - t0, 1)
        # semgrep over the wrapper too (transitive: the sink lives in M)
        pk = [e for e in code.iterdir() if e.is_dir() and (e / "__init__.py").exists()]
        if pk:
            row["semgrep_with_pkgs"] = sum(
                _v_stat_semgrep(p, loc.fq_call, expect_alert=True).issues_for_rule for p in pk
            ) + (sg.issues_for_rule if isinstance(row["semgrep"], int) else 0)
        wd = tmp / f"w{i}"
        wd.mkdir()
        try:
            row.update(codeql(code, wd))
        except subprocess.TimeoutExpired:
            row["error"] = "timeout"
        fh.write(json.dumps(row) + "\n"); fh.flush()
        shutil.rmtree(wd, ignore_errors=True)
