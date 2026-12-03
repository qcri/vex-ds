"""Convert a dataset built before the stores to the store layout (store/progstore.py,
wiki/decisions/2026-11-25-separate-stores.md).

Old layout:
    <dataset>/<seed_id>/{seed.json, metrics.json, shared/, <lineage>/, rejected/attempt-<n>/}

New layout:
    <dataset>/<seed_id>/{seed.json, metrics.json, shared/, D/, D_obf/, D_rej/}

The new dataset is a copy (OLD is not changed):
  - each program folder moves to its store: an admitted parent or mutant to D, an
    admitted variant to D_obf, a program V rejected (under_investigation) to D_rej;
    `programs.store`, `repo_path` and `samples.json_path` follow;
  - `rejected/attempt-<n>/` becomes `D_rej/synth.attempt-<n>/` with a program and a
    verdict row (a seed SYNTH never admitted gets a run, status `rejected`). An
    attempt whose verify errored (no verify run, not a PoC without --benign) is not a
    rejected candidate and is left out (counted as `infra_dropped`);
  - a refused rewrite, which only metrics.json `obfuscations[]` recorded, gets a
    `D_rej/<parent>.obf-<id>/` folder with only its rejection.json and a program row
    without code (its code was never kept). An infrastructure error is not a refused
    rewrite and stays in metrics.json only.
Every D_rej program gets its kind, cause and blame (store/rejection.py) in its row
and in rejection.json. An attempt's come from the metrics.json of the build that made
it (`synth.attempts[].blame`, `synth.rejected_by`; a `reused_from` parent is
`rej_reused`), its cause otherwise from its verdict.json; the fixed run blames the seed, the comment
strip the consumer, and a reused parent with no blame its cause's (`rejection.BLAMED_BY_CAUSE`). A
dataset typed before that (#169 review) is completed by migrating it again. A dataset in the store layout written before the
rejection columns (D_rej rows without `rej_kind` or `rej_reused`, a `refused/` store,
the `reuse_gate` cause dropped on 2026-11-26) is typed the same way, its `refused/`
folders moved into D_rej.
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
from vexds.store import rejection as rej

#: metrics.json `refused` text of a variant whose verify failed twice on Docker:
#: nothing is known about it, so it is not a refused rewrite.
INFRA_REFUSAL = "infrastructure error"
#: The store refused rewrites had before they went into D_rej (2026-11-26), and
#: the file their reason was in.
LEGACY_REFUSED = "refused"
LEGACY_REASON = "reason.json"
#: The cause a --reuse-app parent the gate rejected had until Jawed dropped it
#: (2026-11-26): it is now the check that failed, with `rej_reused`.
LEGACY_REUSE_GATE = "reuse_gate"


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


def _infra_error(attempt_dir: Path) -> bool:
    """An attempt whose verify errored: no verify run and not a PoC without --benign."""
    vj = attempt_dir / "verdict.json"
    return vj.is_file() and rej.is_infra_error(json.loads(vj.read_text()))


def _attempt_records(src_seed: Path) -> tuple[dict, dict]:
    """(the metrics.json synth block, its attempt records by number) of the build that
    made a seed's attempts."""
    mj = src_seed / "metrics.json"
    synth = (json.loads(mj.read_text()).get("synth") or {}) if mj.is_file() else {}
    return synth, {a.get("attempt"): a for a in synth.get("attempts") or []}


def _retyped(pdir: Path) -> tuple[dict, str | None] | None:
    """(record, detail) of the rejection.json a folder has, or None. One written before
    `rej_reused` reads as not reused; a `reuse_gate` cause becomes the check that failed
    (from verdict.json, else the detail that named it) with rej_reused set."""
    f = pdir / rej.FILE
    if not f.is_file():
        return None
    stored = json.loads(f.read_text())
    cause, detail, reused = stored["rej_cause"], stored.get("detail"), bool(stored.get("rej_reused"))
    if cause == LEGACY_REUSE_GATE:
        vj = pdir / "verdict.json"
        verdict = json.loads(vj.read_text()) if vj.is_file() else {}
        cause = rej.synth_cause(verdict.get("verdict"), verdict.get("error"))
        if cause == rej.OTHER and detail in rej.SYNTH_CHECKS:
            cause = detail
        if detail in rej.SYNTH_CHECKS:      # the detail only named the check
            detail = None
        reused = True
    return rej.record(stored["rej_kind"], cause, stored.get("rej_blamed"), reused), detail


def copied_from(attempt_dir: Path) -> Path:
    """The folder an attempt was copied from, as its origin.json names it: an absolute
    path (written before 2026-12-03) or one relative to the attempt's own folder."""
    src = Path(json.loads((attempt_dir / "origin.json").read_text())["copied_from"])
    return src if src.is_absolute() else Path(os.path.normpath(attempt_dir.absolute() / src))


def _source_seed(attempt_dir: Path) -> Path | None:
    """The seed folder of the build that made an attempt in D_rej: the one its origin.json
    names (an attempt `--attempts-from` copied; None when that build is gone), else its own."""
    origin = attempt_dir / "origin.json"
    if not origin.is_file():
        return ps.seed_dir_of(attempt_dir)
    src = copied_from(attempt_dir)
    seed = src.parent.parent if src.parent.name in (*ps.STORES, ps.REJECTED_DIR) else src.parent
    return seed if seed.is_dir() else None


def _attempt_of(pdir: Path) -> dict:
    """The metrics.json record of the build that made a D_rej SYNTH program (`synth.attempt-<n>`;
    `vexds run`'s rejected parent `synth/` has none), or {}."""
    if not pdir.name.startswith("synth.attempt-"):
        return {}
    src_seed = _source_seed(pdir)
    return (_attempt_records(src_seed)[1].get(dbmod._attempt_no(pdir.name)) or {}) \
        if src_seed is not None else {}


def _completed(record: dict, a: dict) -> dict:
    """A SYNTH attempt's record with what an earlier build or migration left out:
    `rej_reused` for a parent a --reuse-app build took (its attempt has `reused_from`;
    also when the fixed run or the comment strip rejected it after the gate admitted it),
    and `rej_blamed`: the attempt's `blame`, else the cause's (`rej.BLAMED_BY_CAUSE`) for
    the fixed run (seed), the comment strip (consumer) and a reused parent."""
    if record["rej_kind"] != rej.SYNTH_REJECTED:
        return record
    cause = record["rej_cause"]
    reused = record["rej_reused"] or bool(a.get("reused_from"))
    blamed = record["rej_blamed"] or rej.blamed(a.get("blame"))
    if blamed is None and (cause in (rej.FIXED_RUN, rej.COMMENT_STRIP) or reused):
        blamed = rej.BLAMED_BY_CAUSE.get(cause)
    return rej.record(record["rej_kind"], cause, blamed, reused)


def _type_attempt(dst: Path, src_seed: Path | None) -> None:
    """rejection.json of an attempt copied or moved into D_rej (one it has is kept, brought
    up to date by `_retyped` and `_completed`): the fixed run or the comment strip when
    metrics.json says the admitted attempt was rejected by it, else the first failed check
    of its verdict; blamed and reused as `_completed` says, from the attempt's record in
    `src_seed`'s metrics.json (the build that made it)."""
    synth, by_no = _attempt_records(src_seed) if src_seed is not None else ({}, {})
    a = by_no.get(dbmod._attempt_no(dst.name)) or {}
    found = _retyped(dst)
    if found is not None:
        record, detail = found
        rej.write(dst, _completed(record, a), detail)
        return
    stored = json.loads((dst / "verdict.json").read_text())
    if a.get("admitted") and synth.get("rejected_by") in (rej.FIXED_RUN, rej.COMMENT_STRIP):
        cause = synth["rejected_by"]
    else:
        cause = rej.synth_cause(stored.get("verdict"), stored.get("error"))
    rej.write(dst, _completed(rej.record(rej.SYNTH_REJECTED, cause, rej.blamed(a.get("blame"))), a))


def _move_attempts(seed_dir: Path, freeze: Path | None, skip: tuple[str, ...] = ()) -> int:
    """`rejected/attempt-<n>/` -> `D_rej/synth.attempt-<n>/`; with `freeze`, the same
    seed's attempts there are copied in (refused when the seed has its own). Each gets
    its rejection.json; one whose verify errored is left out. Returns how many were."""
    dropped = 0
    rej_dir = seed_dir / ps.STORE_REJ
    for d in (seed_dir / ps.REJECTED_DIR).glob("attempt-*"):
        if _infra_error(d):
            shutil.rmtree(d)
            dropped += 1
            continue
        rej_dir.mkdir(exist_ok=True)
        dst = rej_dir / ps.lineage_name("synth", d.name)
        d.rename(dst)
        _type_attempt(dst, seed_dir)
    if (seed_dir / ps.REJECTED_DIR).is_dir():
        (seed_dir / ps.REJECTED_DIR).rmdir()
    if freeze is not None and (freeze / seed_dir.name).is_dir() and not _skipped(seed_dir.name, skip):
        dropped += _copy_attempts(freeze / seed_dir.name, seed_dir)
    return dropped


def _skipped(seed_id: str, skip: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatch(seed_id, g) for g in skip)


def _copy_attempts(src_seed: Path, seed_dir: Path) -> int:
    """Copy the rejected attempts of `src_seed` (either layout) into `seed_dir`'s D_rej,
    typed from `src_seed`'s metrics.json; one whose verify errored is left out. Returns
    how many were."""
    rej_dir = seed_dir / ps.STORE_REJ
    theirs = _attempts(src_seed)
    if theirs and list(rej_dir.glob("synth.attempt-*")):
        raise SystemExit(f"{seed_dir.name}: rejected attempts both here and in {src_seed.parent}; "
                         f"not merging them")
    dropped = 0
    for d in theirs:
        if _infra_error(d):
            dropped += 1
            continue
        n = dbmod._attempt_no(d.name)
        dst = rej_dir / ps.lineage_name("synth", f"attempt-{n}")
        shutil.copytree(d, dst, symlinks=True, ignore=shutil.ignore_patterns("__pycache__"))
        # Relative to the attempt's own folder: no host path (or user name) in the
        # dataset (wiki/decisions/2026-12-03-carry-provenance.md); `_source_seed` reads both.
        (dst / "origin.json").write_text(json.dumps(
            {"copied_from": os.path.relpath(d.resolve(), dst.resolve())}, indent=2))
        _type_attempt(dst, src_seed)
    return dropped


def _refusals(seed_dir: Path) -> list[dict]:
    """The refused rewrites a seed's metrics.json recorded (infrastructure errors left out)."""
    mj = seed_dir / "metrics.json"
    obfs = (json.loads(mj.read_text()).get("obfuscations") or []) if mj.is_file() else []
    return [o for o in obfs if o.get("refused") and o["refused"] != INFRA_REFUSAL]


def _refused(conn: sqlite3.Connection, rec: dbmod.Recorder, seed_dir: Path, seed,
             run_id: str) -> None:
    """The refused rewrites metrics.json recorded, as D_rej `obf_refused` folders (only
    rejection.json: the code was never kept) and rows. One with a row at its path
    already (recorded by the build, or by an earlier run of this) is not added again."""
    base = seed_dir.parent
    for o in _refusals(seed_dir):
        parent = conn.execute(
            "SELECT p.program_id, p.repo_path, p.expect_affected, p.justification "
            "FROM samples s JOIN programs p ON s.program_id = p.program_id "
            "WHERE s.sample_id = ?", (o.get("parent"),)).fetchone()
        if parent is None:
            raise SystemExit(f"{seed_dir.name}: refused variant of unknown parent {o.get('parent')}")
        pdir = ps.store_path(seed_dir, ps.STORE_REJ, ps.lineage_name(
            "obfuscate", o["obfuscator"], parent=Path(parent["repo_path"]).name))
        if conn.execute("SELECT 1 FROM programs WHERE repo_path = ?",
                        (pdir.relative_to(base).as_posix(),)).fetchone():
            continue
        record = rej.refused(o["refused"])
        rej.write(pdir, record, o["refused"] + (f": {o['detail']}" if o.get("detail") else ""))
        just = parent["justification"]
        rec.index_program(run_id, "obfuscate", seed=seed, program_dir=pdir, store=ps.STORE_REJ,
                          source_sha=None, has_poc=False,
                          expect_affected=bool(parent["expect_affected"]),
                          justification=VexJustification(just) if just else None,
                          parent_program_id=parent["program_id"], transform=o["obfuscator"],
                          rejection=record)


#: Rows a store-layout dataset written before the rejection columns still has to type:
#: the old `refused` store, D_rej rows without a kind or `rej_reused`, or with `reuse_gate`;
#: and a SYNTH attempt with no blame that has one (`_completed`): rejected by the fixed run
#: or the comment strip, or a reused parent (written so before #169's review fix).
_BLAMEABLE = tuple(rej.BLAMED_BY_CAUSE)
_UNTYPED = ("p.store = ? OR (p.store = ? AND (p.rej_kind IS NULL OR p.rej_reused IS NULL "
            "OR p.rej_cause = ? OR (p.rej_kind = ? AND p.rej_blamed IS NULL AND "
            "(p.rej_cause IN (?, ?) OR (p.rej_reused = 1 AND p.rej_cause IN "
            f"({', '.join('?' * len(_BLAMEABLE))}))))))")
_UNTYPED_ARGS = (LEGACY_REFUSED, ps.STORE_REJ, LEGACY_REUSE_GATE, rej.SYNTH_REJECTED,
                 rej.FIXED_RUN, rej.COMMENT_STRIP, *_BLAMEABLE)


def _untyped(conn: sqlite3.Connection) -> int:
    return conn.execute(f"SELECT COUNT(*) FROM programs p WHERE {_UNTYPED}",
                        _UNTYPED_ARGS).fetchone()[0]


def _type_rejections(conn: sqlite3.Connection, new: Path) -> int:
    """Give every D_rej row without a kind its rejection record (row and rejection.json),
    moving the old `refused/` store's folders into D_rej. A row already typed gets
    `rej_reused` and loses a `reuse_gate` cause (`_retyped`). A mutant or variant: the roles
    its latest verdict failed (V_stat only when the seed's mode is hard); a refused
    rewrite: its reason.json; an attempt: as `_type_attempt` (`vexds run`'s rejected
    parent, which has no verdict.json: its verdict row). An attempt row whose
    verify errored is removed with its folder (not a rejected candidate). Returns how
    many were removed."""
    dropped = 0
    rows = conn.execute(
        "SELECT p.program_id, p.step, p.repo_path, p.store, p.rej_kind, p.rej_cause, p.rej_blamed, "
        "v.v_spec_ok, v.v_stat_ok, v.v_dyn_ok, v.evidence "
        "FROM programs p LEFT JOIN verdicts v ON v.verdict_id = (SELECT MAX(verdict_id) "
        f"FROM verdicts WHERE program_id = p.program_id) WHERE {_UNTYPED}",
        _UNTYPED_ARGS).fetchall()
    for r in rows:
        rel = Path(r["repo_path"])
        pdir = new / rel
        detail = None
        if r["store"] == LEGACY_REFUSED:
            reason = json.loads((pdir / LEGACY_REASON).read_text()) \
                if (pdir / LEGACY_REASON).is_file() else {"refused": ""}
            record = rej.refused(reason["refused"])
            detail = reason["refused"] + (f": {reason['detail']}" if reason.get("detail") else "")
            rel = rel.parent.parent / ps.STORE_REJ / rel.name
            if pdir.is_dir():
                (new / rel).parent.mkdir(parents=True, exist_ok=True)
                pdir.rename(new / rel)
                (new / rel / LEGACY_REASON).unlink(missing_ok=True)
                if not any((new / rel.parent.parent / LEGACY_REFUSED).iterdir()):
                    (new / rel.parent.parent / LEGACY_REFUSED).rmdir()
            pdir = new / rel
        elif r["rej_kind"] is not None:
            record, detail = _retyped(pdir) or (rej.record(
                r["rej_kind"], r["rej_cause"], r["rej_blamed"]), None)
            if r["step"] == "synth":
                record = _completed(record, _attempt_of(pdir))
        elif r["step"] == "synth" and not (pdir / "verdict.json").is_file():
            # `vexds run`'s rejected parent (D_rej/synth/, a sample.json): its verdict row.
            record = rej.record(rej.SYNTH_REJECTED, rej.synth_cause(
                {k: None if r[k] is None else bool(r[k]) for k in ("v_spec_ok", "v_stat_ok", "v_dyn_ok")}
                | {"evidence": r["evidence"]}))
        elif r["step"] == "synth":
            if _infra_error(pdir):
                conn.execute("DELETE FROM verdicts WHERE program_id = ?", (r["program_id"],))
                conn.execute("DELETE FROM programs WHERE program_id = ?", (r["program_id"],))
                shutil.rmtree(pdir, ignore_errors=True)
                dropped += 1
                continue
            _type_attempt(pdir, _source_seed(pdir))
            record, detail = _retyped(pdir)
        else:
            seed = _seed_of(ps.seed_dir_of(pdir))
            hard = seed is None or seed.verification.v_stat.mode == "hard"
            record = rej.record(rej.KIND_OF_STEP[r["step"]], rej.failed_roles(
                r["v_spec_ok"], r["v_stat_ok"], r["v_dyn_ok"], hard))
        rej.write(pdir, record, detail)
        conn.execute("UPDATE programs SET store = ?, repo_path = ?, rej_kind = ?, rej_cause = ?, "
                     "rej_blamed = ?, rej_reused = ? WHERE program_id = ?",
                     (ps.STORE_REJ, rel.as_posix(), record["rej_kind"], record["rej_cause"],
                      record["rej_blamed"], int(record["rej_reused"]), r["program_id"]))
    return dropped


def _typed_store_layout(src: sqlite3.Connection) -> tuple[bool, bool]:
    """(in the store layout, with nothing to type) for OLD's DB."""
    cols = {r[1] for r in src.execute("PRAGMA table_info(programs)")}
    stores = "store" in cols and \
        src.execute("SELECT COUNT(*) FROM programs WHERE store IS NOT NULL").fetchone()[0] > 0
    typed = stores and "rej_reused" in cols and _untyped(src) == 0
    return stores, typed


def _make_writable(root: Path) -> None:
    """Give the owner write access to every folder and file under `root` (not following
    links): a copy of a read-only OLD (an extracted archive with `dr-x` folders) keeps
    its modes, and NEW must be changed in place."""
    for dirpath, dirnames, filenames in os.walk(root):
        for name in [*dirnames, *filenames, None]:
            p = Path(dirpath) if name is None else Path(dirpath) / name
            mode = os.lstat(p).st_mode
            if stat.S_ISLNK(mode):
                continue
            want = mode | stat.S_IRUSR | stat.S_IWUSR | (stat.S_IXUSR if stat.S_ISDIR(mode) else 0)
            if want != mode:
                os.chmod(p, stat.S_IMODE(want))


def _remove_partial(new: Path, existed: bool) -> None:
    """Remove what a failed migration wrote to NEW (NEW itself only if this run made it)."""
    if not new.exists():
        return
    _make_writable(new)
    if existed:
        for child in new.iterdir():
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child)
            else:
                child.unlink()
    else:
        shutil.rmtree(new)


def migrate(old: Path, new: Path, freeze: Path | None = None, *, add_unbuilt: bool = False,
            skip: tuple[str, ...] = ()) -> dict:
    """Write `new`, the store-layout copy of `old`, with the attempts of `freeze`
    (see the module docstring). Returns the programs per store, D_rej per kind
    (`by_kind`) and the SYNTH attempts left out as infrastructure errors (`infra_dropped`).
    NEW is made writable whatever OLD's modes; when the migration fails, what it wrote
    to NEW is removed (a rerun would refuse a non-empty NEW) and the error says so."""
    if new.exists() and any(new.iterdir()):
        raise SystemExit(f"{new} exists and is not empty")
    if new.resolve().is_relative_to(old.resolve()):
        raise SystemExit(f"{new} is inside {old}, which is left unchanged")
    if not (old / "vexds.db").is_file():
        raise SystemExit(f"{old}: no vexds.db")
    # OLD (a freeze) gets no -wal/-shm files: dbmod.open_readonly.
    src = dbmod.open_readonly(old / "vexds.db")
    try:
        in_stores, typed = _typed_store_layout(src)
    except BaseException:
        src.close()
        raise
    if typed and freeze is None:
        src.close()
        raise SystemExit(f"{old} is already in the store layout (nothing to do without "
                         f"--attempts-from)")
    existed = new.exists()
    try:
        try:
            shutil.copytree(old, new, symlinks=True, dirs_exist_ok=True, ignore=_copy_ignore)
            _make_writable(new)
            dst = sqlite3.connect(new / "vexds.db")
            src.backup(dst)                  # a consistent copy, WAL included
            dst.close()
        finally:
            src.close()
        return _migrate_copy(new, freeze, in_stores, add_unbuilt=add_unbuilt, skip=skip)
    except BaseException as exc:
        _remove_partial(new, existed)
        note = f"(the partial {new} was removed; OLD is unchanged)"
        if isinstance(exc, SystemExit):
            raise SystemExit(f"{exc}\n{note}") from exc
        if isinstance(exc, Exception):
            raise SystemExit(f"migrate-stores failed: {type(exc).__name__}: {exc}\n{note}") from exc
        raise


def _migrate_copy(new: Path, freeze: Path | None, in_stores: bool, *, add_unbuilt: bool,
                  skip: tuple[str, ...]) -> dict:
    """The migration proper, on NEW (a writable copy of OLD with its DB)."""
    conn = dbmod.connect(new / "vexds.db")
    try:
        return _migrate_db(conn, new, freeze, in_stores, add_unbuilt=add_unbuilt, skip=skip)
    finally:
        conn.close()


def _migrate_db(conn: sqlite3.Connection, new: Path, freeze: Path | None, in_stores: bool, *,
                add_unbuilt: bool, skip: tuple[str, ...]) -> dict:
    rec = dbmod.Recorder(conn, new)
    _store_programs(conn, new)
    dropped = _type_rejections(conn, new)
    conn.commit()
    seed_dirs = _seed_dirs(new)
    for seed_dir in seed_dirs:
        dropped += _move_attempts(seed_dir, freeze, skip)
    if freeze is not None and add_unbuilt:
        for src_seed in _seed_dirs(freeze):
            if _attempts(src_seed) and not (new / src_seed.name).exists() \
                    and not _skipped(src_seed.name, skip):
                dropped += _copy_attempts(src_seed, new / src_seed.name)
                if (new / src_seed.name).is_dir():           # not when every attempt was dropped
                    seed_dirs.append(new / src_seed.name)
    for seed_dir in seed_dirs:
        seed = _seed_of(seed_dir)
        # A store-layout build recorded its own refusals (one with no code is left out
        # on purpose, rule 3): only metrics.json of the old layout is imported.
        refusals = [] if in_stores else _refusals(seed_dir)
        if not (any((seed_dir / ps.STORE_REJ).glob("synth.attempt-*")) or refusals):
            continue
        run_id = _run_of(conn, rec, seed_dir, seed)
        rec.record_attempts(run_id, seed, seed_dir)
        if refusals:
            _refused(conn, rec, seed_dir, seed, run_id)
    conn.commit()
    counts = {r["store"]: r["c"] for r in conn.execute(
        "SELECT store, COUNT(*) AS c FROM programs GROUP BY store")}
    kinds = {r["rej_kind"]: r["c"] for r in conn.execute(
        "SELECT rej_kind, COUNT(*) AS c FROM programs WHERE store = ? GROUP BY rej_kind",
        (ps.STORE_REJ,))}
    return {**{k: counts.get(k, 0) for k in ps.STORES},
            "by_kind": {k: kinds.get(k, 0) for k in rej.KINDS}, "infra_dropped": dropped}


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
    kinds = ", ".join(f"{k} {n}" for k, n in counts["by_kind"].items())
    print(f"wrote {args.out}: " + ", ".join(f"{k} {counts[k]}" for k in ps.STORES) +
          f" ({kinds}); {counts['infra_dropped']} SYNTH attempts left out "
          f"(verify errored, no verify run)")


if __name__ == "__main__":
    main()
