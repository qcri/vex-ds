"""Convert a dataset built by vexds 0.2 to the lineage layout (store/progstore.py).

Old layout:
    <dataset>/programs/<run_id>/<program_id>/   one full Docker build context per program
    <dataset>/<seed_id>/vexds-<sample_id>.json  the samples
    <dataset>/<seed_id>/_app/                   the LLM-written closure (transitive seeds)

New layout:
    <dataset>/<seed_id>/{seed.json, shared/, <lineage>/{code/, sample.json}, rejected/}

Everything is derived from vexds.db (lineage from programs.parent_program_id +
transform); no LLM or Docker call. The new tree is written next to the old one,
the DB is updated in one transaction, every program's code is checked against
its recorded source sha, and only then are the old folders removed.

While at it, each sample.json gains `provenance.origin` and records the V_stat
engine that actually ran (vexds 0.2 hard-coded Bandit).

Usage:
    vexds migrate-layout --dataset datasets/paper10 --dry-run
    vexds migrate-layout --dataset datasets/paper10
"""

from __future__ import annotations

import argparse
import filecmp
import json
import shutil
from pathlib import Path

from vexds.build.writer import vstat_tool
from vexds.paths import REPO_ROOT
from vexds.sandbox.docker import harness_base_tag
from vexds.spec.models import load_stored_seed
from vexds.store import db as dbmod
from vexds.store import progstore as ps

# Files every 0.2 program folder carried that the new layout derives or keeps
# once per seed instead of per program.
_OLD_SCAFFOLDING = frozenset({
    "poc.txt", "poc.body", "seed.json", "harness.json", "run_harness.py",
    "Dockerfile", "requirements.txt", ps.LOCK_FILE,
})



#: The payload-string file of a v0.2 dataset. The framework no longer reads or
#: writes it (the PoC is a `poc.py` script now); this tool carries it through
#: verbatim so an old dataset's data is not lost by the layout migration.
_LEGACY_POC_FILE = "poc.txt"

def _repo_rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path.resolve())


def _lineage_names(progs: dict[str, dict]) -> dict[str, str]:
    names: dict[str, str] = {}

    def name(pid: str) -> str:
        if pid not in names:
            r = progs[pid]
            parent = name(r["parent_program_id"]) if r["parent_program_id"] else None
            names[pid] = ps.lineage_name(r["step"], r["transform"], parent)
        return names[pid]

    for pid in progs:
        name(pid)
    if len(set(names.values())) != len(names):
        raise SystemExit(f"lineage names collide: {sorted(names.values())}")
    return names


def _origin(row: dict, run: dict) -> str:
    if row["step"] == "mutate":
        return "mutation"
    if row["step"] == "obfuscate":
        return "obfuscation"
    return "fixture" if run["synth_backend"] == "staged" else "llm"


def _fix_sample(sample: dict, *, origin: str, engine: str) -> dict:
    # A vexds 0.2 dataset predates #78: its V_stat ran the seed's engine alone, never Pysa.
    tool = vstat_tool(engine, before_78=True)
    prov = sample.setdefault("provenance", {})
    prov = {"origin": origin, **{k: v for k, v in prov.items() if k != "origin"}}
    prov.setdefault("verifier_versions", {})["V_stat"] = f"{tool['name']}@{tool['version']}"
    sample["provenance"] = prov
    if sample.get("witness", {}).get("kind") == "static_analysis_evidence":
        sample["witness"]["tool"] = tool
    return sample


def _copy_code(old: Path, code: Path, shared_lock: Path | None) -> None:
    code.mkdir(parents=True)
    for entry in sorted(old.iterdir()):
        if entry.name in ("__pycache__", ".git") or entry.name in ps.POC_SCRIPTS:
            continue
        if entry.name == ps.LOCK_FILE and shared_lock is not None \
                and not filecmp.cmp(entry, shared_lock, shallow=False):
            shutil.copy2(entry, code / entry.name)   # this program's own manifest (e.g. CNP)
            continue
        if entry.name in _OLD_SCAFFOLDING:
            continue
        if entry.is_dir():
            shutil.copytree(entry, code / entry.name, ignore=shutil.ignore_patterns("__pycache__"))
        else:
            shutil.copy2(entry, code / entry.name)


def _migrate_seed(ds: Path, conn, run: dict, default_pyver: str, dry: bool) -> dict:
    seed_id = run["seed_id"]
    seed_dir = ds / seed_id
    progs = {r["program_id"]: dict(r) for r in conn.execute(
        "SELECT * FROM programs WHERE run_id = ?", (run["run_id"],))}
    names = _lineage_names(progs)
    synth = [r for r in progs.values() if r["step"] == "synth"]
    if len(synth) != 1:
        raise SystemExit(f"{seed_id}: expected one synth program, found {len(synth)}")
    old_synth = ds / synth[0]["repo_path"]

    seed = load_stored_seed((old_synth / "seed.json").read_text())
    app_dir = seed_dir / "_app"
    # The 0.2 build retargeted an LLM-written closure's seed at <out>/<seed>/_app/.
    # Match on the path's tail so a dataset copied elsewhere still migrates.
    llm_closure = seed.app is not None and \
        Path(seed.app.source.rstrip("/")).parts[-2:] == (seed_id, "_app")
    if llm_closure and not app_dir.is_dir():
        raise SystemExit(f"{seed_id}: seed points at {seed.app.source} but {app_dir} is missing")
    if llm_closure:
        # _app/ must be exactly the synth program's closure, or we would drop code.
        for entry in app_dir.iterdir():
            if entry.name in ("poc.body", ps.LOCK_FILE):
                continue
            other = old_synth / entry.name
            same = (filecmp.dircmp(entry, other).diff_files == [] if entry.is_dir()
                    else filecmp.cmp(entry, other, shallow=False))
            if not other.exists() or not same:
                raise SystemExit(f"{seed_id}: _app/{entry.name} differs from the synth program")
        seed.app.source = _repo_rel(seed_dir / "synth" / ps.CODE_DIR) + "/"
        seed.app.lockfile = _repo_rel(seed_dir / ps.SHARED_DIR / ps.LOCK_FILE)
    seed.library.python_version = seed.library.python_version or default_pyver
    engine = seed.verification.v_stat.engine
    plan = {"seed": seed_id, "programs": {names[p]: progs[p]["repo_path"] for p in progs}}
    if dry:
        return plan

    # ---- write the new tree ----
    shared = seed_dir / ps.SHARED_DIR
    shared.mkdir(parents=True, exist_ok=True)
    (seed_dir / ps.SEED_FILE).write_text(seed.model_dump_json(indent=2))
    if (old_synth / "poc.txt").is_file():
        shutil.copy2(old_synth / "poc.txt", shared / _LEGACY_POC_FILE)
    shared_lock = None
    if seed.app is not None and (old_synth / ps.LOCK_FILE).is_file():
        shared_lock = shared / ps.LOCK_FILE
        shutil.copy2(old_synth / ps.LOCK_FILE, shared_lock)
    for script in ps.POC_SCRIPTS:
        if (old_synth / script).is_file():
            shutil.copy2(old_synth / script, shared / script)

    updates = []
    for pid, row in progs.items():
        new_dir = seed_dir / names[pid]
        if new_dir.exists():
            raise SystemExit(f"{new_dir} already exists")
        _copy_code(ds / row["repo_path"], ps.code_dir(new_dir), shared_lock)
        srow = conn.execute("SELECT * FROM samples WHERE program_id = ?", (pid,)).fetchone()
        new_json_path = None
        if srow is not None:
            old_json = seed_dir / Path(srow["json_path"]).name
            sample = _fix_sample(json.loads(old_json.read_text()),
                                 origin=_origin(row, run), engine=engine)
            (new_dir / ps.SAMPLE_FILE).write_text(json.dumps(sample, indent=2))
            new_json_path = str(Path(srow["json_path"]).parent / names[pid] / ps.SAMPLE_FILE)
        updates.append((pid, new_dir, new_json_path))
    return {**plan, "updates": updates, "seed_obj": seed, "llm_closure": llm_closure}


def _migrate_failed_seed(seed_dir: Path, dry: bool) -> str | None:
    """A seed whose synth never admitted kept only _app/ (its last attempt)."""
    app_dir = seed_dir / "_app"
    if not app_dir.is_dir():
        return None
    n = 1
    try:
        n = json.loads((seed_dir / "metrics.json").read_text())["synth"]["n_attempts"] or 1
    except (OSError, KeyError, json.JSONDecodeError):
        pass
    if dry:
        return f"{seed_dir.name}: _app/ -> rejected/attempt-{n - 1}/"
    files = {}
    for f in app_dir.rglob("*"):
        rel = f.relative_to(app_dir)
        if f.is_file() and rel.parts[0] not in ("poc.body", ps.LOCK_FILE, "__pycache__"):
            files[rel.as_posix()] = f.read_text()
    poc = app_dir / "poc.body"
    rejected = ps.write_rejected(
        seed_dir, n - 1, files=files,
        verdict=None, error="migrated from _app/ (the last attempt); verdict not recorded")
    if poc.is_file():
        (rejected / _LEGACY_POC_FILE).write_text(poc.read_text())
    shutil.rmtree(app_dir)
    return f"{seed_dir.name}: _app/ -> rejected/attempt-{n - 1}/"


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--python-version", default="3.11",
                    help="interpreter to record for seeds that declare none: the one "
                         "the 0.2 build ran them under (default 3.11)")
    ap.add_argument("--dry-run", action="store_true", help="print the plan, change nothing")
    args = ap.parse_args(argv)
    ds = args.dataset
    if not (ds / "programs").is_dir():
        ap.error(f"{ds} has no programs/ folder: nothing to migrate")
    conn = dbmod.connect(ds / "vexds.db")
    runs = [dict(r) for r in conn.execute("SELECT * FROM runs ORDER BY started_at")]
    if len({r["seed_id"] for r in runs}) != len(runs):
        ap.error("a seed has more than one run; the lineage layout holds one build per seed")

    results = [_migrate_seed(ds, conn, r, args.python_version, args.dry_run) for r in runs]
    built = {r["seed_id"] for r in runs}
    failed = [_migrate_failed_seed(d, args.dry_run) for d in sorted(ds.iterdir())
              if d.is_dir() and d.name not in built and (d / "_app").is_dir()]
    if args.dry_run:
        for res in results:
            print(f"{res['seed']}: {len(res['programs'])} programs -> "
                  f"{', '.join(sorted(res['programs']))}")
        for line in filter(None, failed):
            print(line)
        return

    # ---- point the DB at the new tree (one transaction) ----
    with conn:
        for res in results:
            seed = res["seed_obj"]
            runtime = harness_base_tag(seed.library.python_version)
            for pid, new_dir, json_path in res["updates"]:
                rel = new_dir.relative_to(ds).as_posix()
                row = conn.execute("SELECT poc_path FROM programs WHERE program_id = ?",
                                   (pid,)).fetchone()
                poc = (f"{res['seed']}/{ps.SHARED_DIR}/{_LEGACY_POC_FILE}"
                       if row["poc_path"] else None)
                conn.execute("UPDATE programs SET repo_path = ?, runtime = ?, poc_path = ? "
                             "WHERE program_id = ?", (rel, runtime, poc, pid))
                if json_path is not None:
                    conn.execute("UPDATE samples SET json_path = ? WHERE program_id = ?",
                                 (json_path, pid))
            conn.execute("UPDATE seeds SET raw_yaml = ? WHERE seed_id = ?",
                         (seed.model_dump_json(), res["seed"]))

    # ---- verify, then remove the old layout ----
    bad = []
    for r in conn.execute("SELECT program_id, repo_path, source_sha FROM programs"):
        app = ds / r["repo_path"] / ps.CODE_DIR / "app.py"
        if not app.is_file() or ps.content_sha(app.read_text()) != r["source_sha"]:
            bad.append(r["program_id"])
    for r in conn.execute("SELECT sample_id, program_id FROM samples"):
        prow = conn.execute("SELECT repo_path FROM programs WHERE program_id = ?",
                            (r["program_id"],)).fetchone()
        if not (ds / prow["repo_path"] / ps.SAMPLE_FILE).is_file():
            bad.append(r["sample_id"])
    if bad:
        raise SystemExit(f"verification failed for {len(bad)} entries (old layout kept): {bad[:5]}")
    for res in results:
        seed_dir = ds / res["seed"]
        for old_json in seed_dir.glob("vexds-*.json"):
            old_json.unlink()
        if res["llm_closure"]:
            shutil.rmtree(seed_dir / "_app")
    shutil.rmtree(ds / "programs")
    n_prog = sum(len(res["updates"]) for res in results)
    print(f"migrated {ds}: {len(results)} seeds, {n_prog} programs; "
          f"{len([f for f in failed if f])} failed seeds archived under rejected/")


if __name__ == "__main__":
    main()
