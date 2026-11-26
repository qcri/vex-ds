"""Convert a dataset built before the stores to the store layout (store/progstore.py,
wiki/decisions/2026-11-25-separate-stores.md).

Old layout:
    <dataset>/<seed_id>/{seed.json, metrics.json, shared/, <lineage>/, rejected/attempt-<n>/}

New layout:
    <dataset>/<seed_id>/{seed.json, metrics.json, shared/,
                         D/, D_obf/, D_rej/, refused/}

The new dataset is a copy (OLD is not changed):
  - each program folder moves to its store: an admitted parent or mutant to D, an
    admitted variant to D_obf, a program V rejected (under_investigation) to D_rej;
    `programs.store`, `repo_path` and `samples.json_path` follow;
  - `rejected/attempt-<n>/` becomes `D_rej/synth.attempt-<n>/` with a program and a
    verdict row (a seed SYNTH never admitted gets a run, status `rejected`);
  - a refused rewrite, which only metrics.json `obfuscations[]` recorded, gets a
    `refused/<parent>.obf-<id>/reason.json` and a program row without code (its code
    was never kept). An infrastructure error is not a refused rewrite and stays in
    metrics.json only.
With `--attempts-from FREEZE`, a seed's rejected SYNTH attempts are taken from the
same seed in FREEZE (old or new layout), for a build that reused its apps
(`vexds build --reuse-app`) and so made no attempts of its own. A dataset already in
the store layout (a --reuse-app build on the current code) is accepted for this. With
`--add-unbuilt`, a seed of FREEZE that NEW does not have (SYNTH never admitted it, so
the rebuild had no app to reuse) also gets a folder in NEW holding only its attempts:
they are rejected candidates too. Its metrics.json is not copied, so the seed rows of
`report paper` do not change. `--skip-seed GLOB` leaves FREEZE's matching seeds out
(a seed rebuilt in another part). Each copied attempt records where it came from in
`origin.json`.

No LLM, Docker or analyzer call.

Usage:
    vexds migrate-stores --dataset OLD --out NEW [--attempts-from FREEZE [--add-unbuilt]
                         [--skip-seed GLOB ...]]
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import shutil
import sqlite3
import stat
from pathlib import Path

from vexds.spec.models import VexJustification, load_stored_seed
from vexds.store import db as dbmod
from vexds.store import progstore as ps

#: metrics.json `refused` text of a variant whose verify failed twice on Docker:
#: nothing is known about it, so it is not a refused rewrite.
INFRA_REFUSAL = "infrastructure error"


def _copy_ignore(directory: str, names: list[str]) -> set[str]:
    """What the copy leaves out: the DB (copied by sqlite's backup) and special files
    (a NAT run's container rootfs holds pipes and device nodes, which a copy would
    block on). Symlinks are copied as links, never followed: that rootfs also links
    to absolute host paths."""
    skip = {"vexds.db", "vexds.db-wal", "vexds.db-shm"} & set(names)
    for name in names:
        mode = os.lstat(os.path.join(directory, name)).st_mode
        if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
            skip.add(name)
    return skip


def _seed_dirs(root: Path) -> list[Path]:
    """Seed folders: with metrics or seed.json, or (--add-unbuilt) rejected attempts only."""
    return sorted(p for p in root.iterdir()
                  if p.is_dir() and ((p / "metrics.json").is_file() or (p / ps.SEED_FILE).is_file()
                                     or any((p / ps.STORE_REJ).glob("synth.attempt-*"))))


def _attempts(seed_dir: Path) -> list[Path]:
    """A seed's rejected-attempt folders, in either layout."""
    old = list((seed_dir / ps.REJECTED_DIR).glob("attempt-*"))
    new = list((seed_dir / ps.STORE_REJ).glob("synth.attempt-*"))
    return sorted(old + new, key=lambda p: dbmod._attempt_no(p.name))


def _seed_of(seed_dir: Path):
    path = seed_dir / ps.SEED_FILE
    return load_stored_seed(path.read_text()) if path.is_file() else None


def _run_of(conn: sqlite3.Connection, rec: dbmod.Recorder, seed_dir: Path, seed) -> str:
    """The seed's (latest) run, or a new one closed as `rejected` for a seed SYNTH
    never admitted (the build opened no run for it)."""
    row = conn.execute("SELECT run_id FROM runs WHERE seed_id = ? ORDER BY started_at DESC",
                       (seed_dir.name,)).fetchone()
    if row is not None:
        return row["run_id"]
    if seed is not None:
        run_id = rec.start_run(seed, synth_model=None, synth_backend=None)
    else:
        run_id = dbmod._new_run_id()
        conn.execute("INSERT OR IGNORE INTO seeds (seed_id, created_at) VALUES (?, ?)",
                     (seed_dir.name, dbmod._now()))
        conn.execute("INSERT INTO runs (run_id, seed_id, started_at, status) VALUES (?,?,?,?)",
                     (run_id, seed_dir.name, dbmod._now(), "rejected"))
    rec.finish_run(run_id, "rejected")
    return run_id


def _store_programs(conn: sqlite3.Connection, new: Path) -> None:
    """Move every program folder into its store and update its rows."""
    rows = conn.execute(
        "SELECT p.program_id, p.step, p.repo_path, "
        "(SELECT admitted FROM verdicts v WHERE v.program_id = p.program_id "
        " ORDER BY v.verdict_id DESC LIMIT 1) AS admitted "
        "FROM programs p WHERE p.store IS NULL").fetchall()
    for r in rows:
        old_rel = Path(r["repo_path"])
        store = ps.store_of(bool(r["admitted"]), held_out=r["step"] == "obfuscate")
        new_rel = old_rel.parent / store / old_rel.name
        src, dst = new / old_rel, new / new_rel
        if src.is_dir():
            dst.parent.mkdir(parents=True, exist_ok=True)
            src.rename(dst)
        conn.execute("UPDATE programs SET store = ?, repo_path = ? WHERE program_id = ?",
                     (store, new_rel.as_posix(), r["program_id"]))
    # Every sample points into NEW, also those of programs already in a store (OLD in the
    # store layout, with --attempts-from), whose json_path still names OLD.
    for r in conn.execute("SELECT s.sample_id, p.repo_path FROM samples s "
                          "JOIN programs p ON p.program_id = s.program_id").fetchall():
        conn.execute("UPDATE samples SET json_path = ? WHERE sample_id = ?",
                     (str(new / r["repo_path"] / ps.SAMPLE_FILE), r["sample_id"]))


def _move_attempts(seed_dir: Path, freeze: Path | None, skip: tuple[str, ...] = ()) -> None:
    """`rejected/attempt-<n>/` -> `D_rej/synth.attempt-<n>/`; with `freeze`, the same
    seed's attempts there are copied in (refused when the seed has its own)."""
    rej = seed_dir / ps.STORE_REJ
    for d in (seed_dir / ps.REJECTED_DIR).glob("attempt-*"):
        rej.mkdir(exist_ok=True)
        d.rename(rej / ps.lineage_name("synth", d.name))
    if (seed_dir / ps.REJECTED_DIR).is_dir():
        (seed_dir / ps.REJECTED_DIR).rmdir()
    if freeze is not None and (freeze / seed_dir.name).is_dir() and not _skipped(seed_dir.name, skip):
        _copy_attempts(freeze / seed_dir.name, seed_dir)


def _skipped(seed_id: str, skip: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatch(seed_id, g) for g in skip)


def _copy_attempts(src_seed: Path, seed_dir: Path) -> None:
    """Copy the rejected attempts of `src_seed` (either layout) into `seed_dir`'s D_rej."""
    rej = seed_dir / ps.STORE_REJ
    theirs = _attempts(src_seed)
    if theirs and list(rej.glob("synth.attempt-*")):
        raise SystemExit(f"{seed_dir.name}: rejected attempts both here and in {src_seed.parent}; "
                         f"not merging them")
    for d in theirs:
        n = dbmod._attempt_no(d.name)
        dst = rej / ps.lineage_name("synth", f"attempt-{n}")
        shutil.copytree(d, dst, symlinks=True, ignore=shutil.ignore_patterns("__pycache__"))
        (dst / "origin.json").write_text(json.dumps({"copied_from": str(d.resolve())}, indent=2))


def _refusals(seed_dir: Path) -> list[dict]:
    """The refused rewrites a seed's metrics.json recorded (infrastructure errors left out)."""
    mj = seed_dir / "metrics.json"
    obfs = (json.loads(mj.read_text()).get("obfuscations") or []) if mj.is_file() else []
    return [o for o in obfs if o.get("refused") and o["refused"] != INFRA_REFUSAL]


def _refused(conn: sqlite3.Connection, rec: dbmod.Recorder, seed_dir: Path, seed,
             run_id: str) -> None:
    """The refused rewrites metrics.json recorded, as `refused/` folders and rows."""
    for o in _refusals(seed_dir):
        parent = conn.execute(
            "SELECT p.program_id, p.repo_path, p.expect_affected, p.justification "
            "FROM samples s JOIN programs p ON s.program_id = p.program_id "
            "WHERE s.sample_id = ?", (o.get("parent"),)).fetchone()
        if parent is None:
            raise SystemExit(f"{seed_dir.name}: refused variant of unknown parent {o.get('parent')}")
        pdir = ps.store_path(seed_dir, ps.STORE_REFUSED, ps.lineage_name(
            "obfuscate", o["obfuscator"], parent=Path(parent["repo_path"]).name))
        if (pdir / ps.REASON_FILE).is_file():
            continue                     # recorded by the build, or by an earlier run of this
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / ps.REASON_FILE).write_text(json.dumps(
            {"refused": o["refused"], **({"detail": o["detail"]} if o.get("detail") else {})}, indent=2))
        just = parent["justification"]
        rec.index_program(run_id, "obfuscate", seed=seed, program_dir=pdir, store=ps.STORE_REFUSED,
                          source_sha=None, has_poc=False,
                          expect_affected=bool(parent["expect_affected"]),
                          justification=VexJustification(just) if just else None,
                          parent_program_id=parent["program_id"], transform=o["obfuscator"])


def migrate(old: Path, new: Path, freeze: Path | None = None, *, add_unbuilt: bool = False,
            skip: tuple[str, ...] = ()) -> dict:
    """Write `new`, the store-layout copy of `old`, with the attempts of `freeze`
    (see the module docstring). Returns the programs per store."""
    if new.exists() and any(new.iterdir()):
        raise SystemExit(f"{new} exists and is not empty")
    if new.resolve().is_relative_to(old.resolve()):
        raise SystemExit(f"{new} is inside {old}, which is left unchanged")
    if not (old / "vexds.db").is_file():
        raise SystemExit(f"{old}: no vexds.db")
    # Read-only still makes empty -wal/-shm files beside a WAL database, which would change
    # OLD (a freeze); with no WAL content the file is complete and opened as immutable.
    wal = old / "vexds.db-wal"
    immutable = "" if wal.is_file() and wal.stat().st_size else "&immutable=1"
    src = sqlite3.connect(f"file:{old / 'vexds.db'}?mode=ro{immutable}", uri=True)
    try:
        if "store" in {r[1] for r in src.execute("PRAGMA table_info(programs)")} and \
                src.execute("SELECT COUNT(*) FROM programs WHERE store IS NOT NULL").fetchone()[0]:
            if freeze is None:
                raise SystemExit(f"{old} is already in the store layout (nothing to do without "
                                 f"--attempts-from)")
        shutil.copytree(old, new, symlinks=True, dirs_exist_ok=True, ignore=_copy_ignore)
        dst = sqlite3.connect(new / "vexds.db")
        src.backup(dst)                  # a consistent copy, WAL included
        dst.close()
    finally:
        src.close()
    conn = dbmod.connect(new / "vexds.db")
    rec = dbmod.Recorder(conn, new)
    _store_programs(conn, new)
    conn.commit()
    seed_dirs = _seed_dirs(new)
    for seed_dir in seed_dirs:
        _move_attempts(seed_dir, freeze, skip)
    if freeze is not None and add_unbuilt:
        for src_seed in _seed_dirs(freeze):
            if _attempts(src_seed) and not (new / src_seed.name).exists() \
                    and not _skipped(src_seed.name, skip):
                _copy_attempts(src_seed, new / src_seed.name)
                seed_dirs.append(new / src_seed.name)
    for seed_dir in seed_dirs:
        seed = _seed_of(seed_dir)
        if not (any((seed_dir / ps.STORE_REJ).glob("synth.attempt-*")) or _refusals(seed_dir)):
            continue
        run_id = _run_of(conn, rec, seed_dir, seed)
        rec.record_attempts(run_id, seed, seed_dir)
        _refused(conn, rec, seed_dir, seed, run_id)
    conn.commit()
    counts = {r["store"]: r["c"] for r in conn.execute(
        "SELECT store, COUNT(*) AS c FROM programs GROUP BY store")}
    conn.close()
    return counts


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dataset", required=True, type=Path, help="dataset built before the stores")
    ap.add_argument("--out", required=True, type=Path, help="where to write the converted copy")
    ap.add_argument("--attempts-from", type=Path, default=None,
                    help="take each seed's rejected SYNTH attempts from this dataset "
                         "(the build that made them, e.g. the freeze a --reuse-app rebuild goes back to)")
    ap.add_argument("--add-unbuilt", action="store_true",
                    help="also add the attempts of --attempts-from's seeds this dataset does not have")
    ap.add_argument("--skip-seed", action="append", default=[], metavar="GLOB",
                    help="leave --attempts-from's seeds matching GLOB out (repeatable)")
    args = ap.parse_args(argv)
    if (args.add_unbuilt or args.skip_seed) and args.attempts_from is None:
        ap.error("--add-unbuilt and --skip-seed need --attempts-from")
    counts = migrate(args.dataset, args.out, args.attempts_from,
                     add_unbuilt=args.add_unbuilt, skip=tuple(args.skip_seed))
    print(f"wrote {args.out}: " + ", ".join(f"{k} {counts.get(k, 0)}" for k in ps.STORES))


if __name__ == "__main__":
    main()
