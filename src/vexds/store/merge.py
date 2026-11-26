"""Merge several built datasets into one folder: `vexds dataset merge`.

    vexds dataset merge --out ../rebuild/all \\
        --dataset ../rebuild/synthetic-direct --dataset ../rebuild/realworld-p150 ... \\
        --skip-seed 'realworld-p150:app-x-*'

Everything is copied, nothing is moved, and the sources are only read:

  * every table row of every <dataset>/vexds.db goes into <out>/vexds.db. Text ids
    (seed, run, program, sample) are kept as they are; the same id in two datasets
    is an error, never renamed. Integer row ids (verdict_id, gen_verdict_id, ...)
    are numbered per DB, so a dataset's ids are shifted by an offset (the first
    dataset keeps its own) and the columns that reference them (samples.verdict_id)
    are shifted with them. The offsets are in MERGE.json.
  * every top-level folder (one per seed) is copied; a folder name in two datasets
    is an error. nat3_runs/<run>/ folders are copied into <out>/nat3_runs/ and the
    absolute paths into them that generator_verdicts.raw_output records (run_dir)
    are pointed at the copy. A run_dir left pointing outside the copy (a dataset moved
    after its NAT run) is counted in MERGE.json and warned about.
  * --skip-seed DATASET:GLOB leaves out, in that dataset only, every seed whose id
    matches GLOB: its folder, its seeds/runs/programs rows and every row of those
    programs (verdicts, samples, generator verdicts, ...). A GLOB that matches
    nothing is an error.
  * <out>/MERGE.json lists the sources, what was copied from each (samples,
    canonical, twins, rows per table), what was skipped and the id offsets.

Top-level files of a dataset (rq1_metrics.json, FROZEN.json, RUN.txt) describe that
dataset only and are not copied; MERGE.json names them. `vexds reaggregate
--dataset <out>` writes the merged rq1_metrics.json.

The DATASET in --skip-seed and the run folder names use each dataset's folder name,
so the folder names must differ. <out> must not exist or be empty, and must not lie
inside a --dataset folder; the merge is built next to it and moved in at the end, so a failed merge leaves nothing behind.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from fnmatch import fnmatch
from pathlib import Path

from vexds.store import db as dbmod

DB_FILE = "vexds.db"
NAT_RUNS = "nat3_runs"
PROVENANCE = "MERGE.json"


class MergeError(Exception):
    """A merge that cannot be done as asked (collision, bad option, unreadable source)."""


# ---- reading a source ----------------------------------------------------------

def open_ro(db_path: Path) -> sqlite3.Connection:
    """Open a source DB without writing anything beside it (no -wal/-shm files).

    immutable=1 skips the WAL, so a -wal file holding pages is refused: those rows
    would be missed. An empty -wal (a reader left it) holds nothing."""
    wal = db_path.with_name(db_path.name + "-wal")
    if wal.is_file() and wal.stat().st_size > 0:
        raise MergeError(f"{wal} is not empty: a writer has pages not yet in {db_path.name}; "
                         "let it finish (or checkpoint the DB) and merge again")
    # as_uri() escapes '#', '?' and '%': raw in a URI they would end the path, drop
    # mode=ro&immutable=1 and let SQLite create an empty DB at the cut path.
    conn = sqlite3.connect(db_path.absolute().as_uri() + "?mode=ro&immutable=1", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def table_info(conn: sqlite3.Connection) -> dict[str, dict]:
    """table -> {sql, columns, int_pk (the INTEGER PRIMARY KEY column or None),
    text_pk (a non-integer primary key column or None), int_refs {column: table}}."""
    out = {}
    for name, sql in conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"):
        cols = conn.execute(f'PRAGMA table_info("{name}")').fetchall()
        pks = [c for c in cols if c["pk"]]
        int_pk = pks[0]["name"] if len(pks) == 1 and pks[0]["type"].upper() == "INTEGER" else None
        text_pk = pks[0]["name"] if len(pks) == 1 and not int_pk else None
        refs = {fk["from"]: fk["table"]
                for fk in conn.execute(f'PRAGMA foreign_key_list("{name}")')}
        out[name] = dict(sql=sql, columns=[c["name"] for c in cols], int_pk=int_pk,
                         text_pk=text_pk, refs=refs)
    for t in out.values():   # keep only references to an integer key: those get shifted
        t["int_refs"] = {c: rt for c, rt in t.pop("refs").items()
                         if rt in out and out[rt]["int_pk"]}
    return out


def skipped_ids(conn: sqlite3.Connection, globs: list[str]) -> dict[str, set]:
    """The seed, run, program and sample ids a dataset's --skip-seed globs leave out."""
    seeds = {r[0] for r in conn.execute("SELECT seed_id FROM seeds")
             if any(fnmatch(r[0] or "", g) for g in globs)} if globs else set()

    def ids(sql: str, keys: set) -> set:
        if not keys:
            return set()
        q = ",".join("?" * len(keys))
        return {r[0] for r in conn.execute(sql.format(q=q), sorted(keys))}

    runs = ids("SELECT run_id FROM runs WHERE seed_id IN ({q})", seeds)
    programs = ids("SELECT program_id FROM programs WHERE run_id IN ({q})", runs)
    samples = ids("SELECT sample_id FROM samples WHERE program_id IN ({q})", programs)
    return {"seed_id": seeds, "run_id": runs, "program_id": programs, "sample_id": samples}


def _row_skipped(row: sqlite3.Row, cols: list[str], skip: dict[str, set]) -> bool:
    """A row belongs to a skipped seed when its own id, or the seed/run/program/sample
    it hangs off, is skipped. `runs.seed_id` and `programs.run_id` are the links up."""
    for col in ("seed_id", "run_id", "program_id", "sample_id"):
        if col in cols and row[col] is not None and row[col] in skip[col]:
            return True
    return False


class Source:
    def __init__(self, path: Path, globs: list[str]):
        self.path = path.resolve()
        # run_dir paths were recorded through the path NAT was given, which may be a symlink
        self.prefixes = sorted({f"{p}/{NAT_RUNS}/" for p in (self.path, path.absolute())})
        self.name = self.path.name
        self.globs = globs
        db = self.path / DB_FILE
        if not db.is_file():
            raise MergeError(f"--dataset {path}: no {DB_FILE}")
        self.conn = open_ro(db)
        self.tables = table_info(self.conn)
        if "seeds" not in self.tables or "samples" not in self.tables:
            raise MergeError(f"{db}: not a vexds DB (no seeds/samples table)")
        self.skip = skipped_ids(self.conn, globs)
        entries = sorted(p for p in self.path.iterdir() if p.name != DB_FILE
                         and not p.name.startswith(DB_FILE + "-"))
        self.skipped_dirs = [p.name for p in entries if p.is_dir() and p.name != NAT_RUNS
                             and any(fnmatch(p.name, g) for g in globs)]
        self.dirs = [p.name for p in entries if p.is_dir() and p.name != NAT_RUNS
                     and p.name not in self.skipped_dirs]
        self.runs = sorted(p.name for p in (self.path / NAT_RUNS).iterdir()) \
            if (self.path / NAT_RUNS).is_dir() else []
        self.files_left = [p.name for p in entries if not p.is_dir()]
        for g in globs:
            if not (any(fnmatch(s, g) for s in self.skip["seed_id"])
                    or any(fnmatch(d, g) for d in self.skipped_dirs)):
                raise MergeError(f"--skip-seed {self.name}:{g} matches no seed in {self.path}")

    def rows(self, table: str):
        """(kept rows, number skipped) of one table, in rowid order."""
        cols = self.tables[table]["columns"]
        kept, skipped = [], 0
        for r in self.conn.execute(f'SELECT * FROM "{table}" ORDER BY rowid'):
            if _row_skipped(r, cols, self.skip):
                skipped += 1
            else:
                kept.append(r)
        return kept, skipped


# ---- checks before anything is written ------------------------------------------

def parse_skips(values: list[str], names: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {n: [] for n in names}
    for v in values:
        name, sep, glob = v.partition(":")
        if not sep or not name or not glob:
            raise MergeError(f"--skip-seed {v!r}: expected DATASET:GLOB, e.g. "
                             "realworld-p150:app-x-*")
        if name not in out:
            raise MergeError(f"--skip-seed {v!r}: {name!r} is not the folder name of a --dataset "
                             f"({', '.join(names)})")
        out[name].append(glob)
    return out


def check_sources(sources: list[Source]) -> None:
    """Same schema everywhere, and no id or folder name in two datasets."""
    first = sources[0]
    for s in sources[1:]:
        a = {t: v["columns"] for t, v in first.tables.items()}
        b = {t: v["columns"] for t, v in s.tables.items()}
        if a != b:
            diff = sorted(t for t in set(a) | set(b) if a.get(t) != b.get(t))
            raise MergeError(f"{s.path}/{DB_FILE} and {first.path}/{DB_FILE} differ in the "
                             f"tables or columns of: {', '.join(diff)}")
    problems = []
    for table, info in first.tables.items():
        if not info["text_pk"]:
            continue
        seen: dict[str, str] = {}
        for s in sources:
            for r in s.rows(table)[0]:
                key = r[info["text_pk"]]
                if key in seen:
                    problems.append(f"{table}.{info['text_pk']} {key!r} is in both "
                                    f"{seen[key]} and {s.name}")
                seen[key] = s.name
    for what, attr in (("folder", "dirs"), (f"{NAT_RUNS} folder", "runs")):
        seen = {}
        for s in sources:
            for d in getattr(s, attr):
                if d in seen:
                    problems.append(f"{what} {d!r} is in both {seen[d]} and {s.name}")
                seen[d] = s.name
    reserved = {DB_FILE, NAT_RUNS, PROVENANCE}
    for s in sources:
        problems += [f"{s.name}/{d} would clash with the merge's own {d}"
                     for d in s.dirs if d in reserved]
    if problems:
        raise MergeError("cannot merge: nothing was renamed or written\n  " + "\n  ".join(problems))


# ---- writing --------------------------------------------------------------------

def _create_schema(out_conn: sqlite3.Connection, src: sqlite3.Connection) -> None:
    for (sql,) in src.execute(
            "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' "
            "ORDER BY CASE type WHEN 'table' THEN 0 ELSE 1 END, rowid"):
        out_conn.execute(sql)


def _rewrite_paths(text, old: str, new: str) -> tuple[str, int]:
    """Point every JSON string that starts with <old> at <new> instead."""
    if not isinstance(text, str):
        return text, 0
    needle = json.dumps(old)[:-1]           # '"<old>' : a JSON string starting with old
    n = text.count(needle)
    return (text.replace(needle, json.dumps(new)[:-1]) if n else text), n


def _run_dir(text):
    """raw_output's run_dir, or None (no run, or not a JSON object)."""
    if not isinstance(text, str) or '"run_dir"' not in text:
        return None
    try:
        v = json.loads(text)
    except ValueError:
        return None
    return v.get("run_dir") if isinstance(v, dict) else None


def _sample_counts(conn: sqlite3.Connection, skip: dict[str, set]) -> dict:
    rows = [r for r in conn.execute("SELECT sample_id, held_out FROM samples")
            if r[0] not in skip["sample_id"]]
    twins = sum(1 for r in rows if r[1])
    return {"samples": len(rows), "canonical": len(rows) - twins, "twins": twins}


def merge(datasets: list[Path], out: Path, skip_values: list[str] = (),
          argv: list[str] | None = None) -> dict:
    """Merge `datasets` into `out` and return the provenance written to MERGE.json."""
    if not datasets:
        raise MergeError("give at least one --dataset")
    names = [Path(d).resolve().name for d in datasets]
    dup = sorted(n for n, k in Counter(names).items() if k > 1)
    if dup:
        raise MergeError(f"two --dataset folders have the same name: {', '.join(dup)}")
    out = Path(out).resolve()
    for d in datasets:      # the copy would hold its own staging folder, and the source be written
        src = Path(d).resolve()
        if out == src or src in out.parents:
            raise MergeError(f"--out {out} is inside --dataset {src}: the sources are only read; "
                             "put --out outside every --dataset folder")
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise MergeError(f"--out {out} exists and is not empty")
    skips = parse_skips(list(skip_values), names)
    sources = [Source(Path(d), skips[n]) for d, n in zip(datasets, names)]
    check_sources(sources)

    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".{out.name}-merge-", dir=out.parent))
    try:
        conn = sqlite3.connect(tmp / DB_FILE)
        _create_schema(conn, sources[0].conn)
        tables = sources[0].tables
        next_id = {t: 0 for t, v in tables.items() if v["int_pk"]}
        report = []
        for s in sources:
            offsets = dict(next_id)
            rewritten = run_rows = outside = 0
            rows_kept, rows_skipped = {}, {}
            for table, info in tables.items():
                kept, n_skip = s.rows(table)
                cols = info["columns"]
                q = f'INSERT INTO "{table}" ({", ".join(cols)}) VALUES ({", ".join("?" * len(cols))})'
                for r in kept:
                    vals = dict(r)
                    if info["int_pk"] and vals[info["int_pk"]] is not None:
                        vals[info["int_pk"]] += offsets[table]
                        next_id[table] = max(next_id[table], vals[info["int_pk"]])
                    for col, ref in info["int_refs"].items():
                        if vals[col] is not None:
                            vals[col] += offsets[ref]
                    if "raw_output" in vals:
                        for old in s.prefixes:
                            vals["raw_output"], n = _rewrite_paths(
                                vals["raw_output"], old, f"{out}/{NAT_RUNS}/")
                            rewritten += n
                        run_dir = _run_dir(vals["raw_output"])
                        if run_dir:
                            run_rows += 1
                            outside += not run_dir.startswith(f"{out}/{NAT_RUNS}/")
                    conn.execute(q, [vals[c] for c in cols])
                rows_kept[table], rows_skipped[table] = len(kept), n_skip
            for d in s.dirs:
                shutil.copytree(s.path / d, tmp / d, symlinks=True)
            for d in s.runs:
                src, dst = s.path / NAT_RUNS / d, tmp / NAT_RUNS / d
                dst.parent.mkdir(exist_ok=True)
                if src.is_dir():
                    shutil.copytree(src, dst, symlinks=True)
                else:
                    shutil.copy2(src, dst)
            if outside:
                # A warning, not an error: a dataset moved after its NAT run already pointed
                # nowhere; its run folders are copied all the same.
                print(f"WARNING: {s.name}: {outside} of {run_rows} raw_output run_dir paths do not "
                      f"start with {' or '.join(s.prefixes)} and still point outside the merge "
                      "(the dataset was moved or copied after its NAT run?)", file=sys.stderr)
            counts = _sample_counts(s.conn, s.skip)
            report.append({
                "name": s.name, "path": str(s.path), **counts,
                "rows": rows_kept,
                "seed_folders": len(s.dirs), "nat3_runs": s.runs,
                "skipped": {"globs": s.globs, "seeds": sorted(s.skip["seed_id"]),
                            "folders": s.skipped_dirs,
                            "samples": len(s.skip["sample_id"]),
                            "rows": {t: n for t, n in rows_skipped.items() if n}},
                "id_offsets": {t: o for t, o in offsets.items()},
                "raw_output_paths_rewritten": rewritten,
                "raw_output_run_dirs": run_rows,
                "raw_output_run_dirs_outside_merge": outside,
                "files_not_copied": s.files_left,
            })
        conn.commit()
        totals = {k: sum(r[k] for r in report) for k in ("samples", "canonical", "twins")}
        totals["rows"] = {t: sum(r["rows"][t] for r in report) for t in tables}
        prov = {
            "merged_at": datetime.now(timezone.utc).isoformat(),
            "command": "vexds dataset merge " + " ".join(argv) if argv is not None else None,
            "vexds_git_rev": dbmod.current_git_rev(),
            "out": str(out), "sources": report, "total": totals,
        }
        got = _sample_counts(conn, {"sample_id": set()})
        if got != {k: totals[k] for k in ("samples", "canonical", "twins")}:
            raise MergeError(f"merged DB holds {got}, the sources add up to {totals}")
        conn.close()
        (tmp / PROVENANCE).write_text(json.dumps(prov, indent=1) + "\n")
        if out.exists():
            out.rmdir()
        os.replace(tmp, out)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    finally:
        for s in sources:
            s.conn.close()
    return prov


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, action="append", required=True,
                    help="a built dataset folder (vexds.db, seed folders, nat3_runs/); repeat")
    ap.add_argument("--skip-seed", action="append", default=[], metavar="DATASET:GLOB",
                    help="leave out the seeds of DATASET (a --dataset folder name) whose id "
                         "matches GLOB; repeatable")
    ap.add_argument("--out", type=Path, required=True,
                    help="the merged dataset folder; must not exist or be empty")
    raw = sys.argv[1:] if argv is None else argv
    args = ap.parse_args(raw)
    try:
        prov = merge(args.dataset, args.out, args.skip_seed, argv=raw)
    except MergeError as e:
        print(f"vexds dataset merge: {e}", file=sys.stderr)
        return 2
    for s in prov["sources"]:
        sk = s["skipped"]
        extra = f", skipped {len(sk['seeds'])} seeds / {sk['samples']} samples" if sk["globs"] else ""
        print(f"{s['name']}: {s['samples']} samples ({s['canonical']} canonical, "
              f"{s['twins']} twins){extra}")
    t = prov["total"]
    print(f"merged {t['samples']} samples ({t['canonical']} canonical, {t['twins']} twins) "
          f"into {prov['out']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
