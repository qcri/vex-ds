"""The stores D, D_obf, D_rej and refused (wiki/decisions/2026-11-25-separate-stores.md):
the folders, the `programs.store` rows, rejected attempts in the DB, and
`vexds migrate-stores`.

Pure Python: no Docker, no LLM.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
from pathlib import Path

import pytest

from vexds.build import run
from vexds.spec.models import VexJustification, VexStatus, load_seed
from vexds.store import db as dbmod
from vexds.store import progstore
from vexds.store.migrate_stores import _seed_dirs, migrate
from vexds.verify.gate import VDynResult, VerdictBreakdown, VSpecResult, VStatResult

DIRECT_SEED = Path(__file__).resolve().parents[1] / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"


def _verdict(admitted: bool) -> VerdictBreakdown:
    return VerdictBreakdown(
        v_spec=VSpecResult(ok=True, detail="spec", location_calls_found=1),
        v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=1, raw={}),
        v_dyn=VDynResult(ok=admitted, location_reached=True, side_effect_observed=admitted,
                         runnable=True, server_exit_code=0, duration_s=0.1, detail="dyn", probes=[]))


def _attempt(d: Path, verdict: dict | None, error: str | None = None) -> None:
    (d / "code").mkdir(parents=True)
    (d / "code" / "app.py").write_text("import yaml\n")
    (d / "poc.py").write_text("print('poc')\n")
    (d / "verdict.json").write_text(json.dumps({"verdict": verdict, "error": error}))


# ---- paths ----------------------------------------------------------------------

def test_store_of_a_verified_candidate():
    assert progstore.store_of(True, held_out=False) == "D"
    assert progstore.store_of(True, held_out=True) == "D_obf"
    assert progstore.store_of(False, held_out=False) == progstore.store_of(False, held_out=True) == "D_rej"


def test_seed_dir_and_programs_are_found_in_either_layout(tmp_path):
    seed_dir = tmp_path / "s"
    assert progstore.seed_dir_of(seed_dir / "D_rej" / "mut-x") == seed_dir
    assert progstore.seed_dir_of(seed_dir / "synth") == seed_dir           # before the stores
    assert progstore.find_program_dir(seed_dir, "synth") == seed_dir / "synth"
    (seed_dir / "D" / "synth").mkdir(parents=True)
    assert progstore.find_program_dir(seed_dir, "synth") == seed_dir / "D" / "synth"
    assert progstore.lineage_name("synth", "attempt-2") == "synth.attempt-2"
    with pytest.raises(ValueError, match="unknown store"):
        progstore.store_path(seed_dir, "rejected", "synth")


# ---- the DB ---------------------------------------------------------------------

def test_an_old_db_gains_the_store_column(tmp_path):
    db = tmp_path / "vexds.db"
    dbmod.connect(db).close()
    conn = sqlite3.connect(db)
    conn.execute("DROP INDEX idx_programs_store")
    conn.execute("ALTER TABLE programs DROP COLUMN store")
    conn.commit()
    conn.close()
    conn = dbmod.connect(db)
    assert "store" in {r["name"] for r in conn.execute("PRAGMA table_info(programs)")}


def test_rejected_attempts_get_a_program_and_a_verdict_row_once(tmp_path):
    seed = load_seed(DIRECT_SEED)
    seed_dir = tmp_path / seed.seed_id
    rec = dbmod.Recorder(dbmod.connect(tmp_path / "vexds.db"), tmp_path)
    run_id = rec.start_run(seed, synth_model="m", synth_backend=None)
    progstore.write_rejected(seed_dir, 0, files={"app.py": "a\n"}, poc_py="p\n",
                             verdict=dbmod.verdict_summary(_verdict(False)))
    progstore.write_rejected(seed_dir, 1, files={"app.py": "b\n"}, verdict=None,
                             error="the PoC does not take --benign")
    first = rec.record_attempts(run_id, seed, seed_dir)
    assert len(first) == 2 and rec.record_attempts(run_id, seed, seed_dir) == []
    rows = rec.conn.execute(
        "SELECT p.step, p.transform, p.store, p.repo_path, p.poc_path, p.source_sha, "
        "v.admitted, v.v_dyn_ok, v.evidence FROM programs p JOIN verdicts v USING (program_id) "
        "ORDER BY p.transform").fetchall()
    assert [(r["step"], r["transform"], r["store"]) for r in rows] == \
        [("synth", "attempt-0", "D_rej"), ("synth", "attempt-1", "D_rej")]
    assert rows[0]["repo_path"] == f"{seed.seed_id}/D_rej/synth.attempt-0"
    assert rows[0]["poc_path"] == f"{seed.seed_id}/D_rej/synth.attempt-0/poc.py"
    assert rows[0]["source_sha"] == progstore.content_sha("a\n")
    assert rows[1]["poc_path"] is None
    assert (rows[0]["admitted"], rows[0]["v_dyn_ok"]) == (0, 0)
    assert json.loads(rows[1]["evidence"]) == {"error": "the PoC does not take --benign"}
    assert dbmod.stats(rec.conn)["programs_by_store"] == {"D_rej": 2}


def test_a_seed_synth_never_admitted_gets_a_rejected_run_for_its_attempts(tmp_path):
    seed = load_seed(DIRECT_SEED)
    out = tmp_path / seed.seed_id
    rec = dbmod.Recorder(dbmod.connect(tmp_path / "vexds.db"), tmp_path)
    run._record_rejected_attempts(rec, None, seed, out, {"synth": {}})     # no attempt: no run
    assert rec.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0
    progstore.write_rejected(out, 0, files={"app.py": "a\n"},
                             verdict=dbmod.verdict_summary(_verdict(False)))
    run._record_rejected_attempts(rec, None, seed, out, {"synth": {"model": "m"}})
    (r,) = rec.conn.execute("SELECT run_id, status, synth_model FROM runs").fetchall()
    assert (r["status"], r["synth_model"]) == ("rejected", "m")
    assert rec.conn.execute("SELECT run_id, store FROM programs").fetchone()[:] == (r["run_id"], "D_rej")


def test_a_refused_rewrite_is_recorded_apart_and_is_not_a_sample(tmp_path):
    seed = load_seed(DIRECT_SEED)
    out = tmp_path / seed.seed_id
    rec = dbmod.Recorder(dbmod.connect(tmp_path / "vexds.db"), tmp_path)
    run_id = rec.start_run(seed, synth_model="m", synth_backend=None)
    pid = run._refuse_variant(rec, run_id, out, seed=seed, obf_id="rename_locals",
                              parent_name="mut-cnp", source="import yaml as y\n",
                              reason="not runnable", detail="boom", verdict=_verdict(False),
                              poc_py=None, expect_affected=False,
                              justification=VexJustification.component_not_present)
    pdir = out / "refused" / "mut-cnp.obf-rename_locals"
    assert (pdir / "code" / "app.py").read_text() == "import yaml as y\n"
    assert json.loads((pdir / "reason.json").read_text()) == {"refused": "not runnable", "detail": "boom"}
    assert not (pdir / "sample.json").exists()
    row = dbmod.get_program(rec.conn, pid)
    assert (row["store"], row["step"], row["justification"]) == \
        ("refused", "obfuscate", "component_not_present")
    assert rec.conn.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0] == 1
    assert rec.conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 0


# ---- vexds migrate-stores -----------------------------------------------------------

def _old_dataset(root: Path) -> Path:
    """A small dataset in the layout before the stores: a built seed (parent, an
    admitted and a rejected mutant, an admitted and a rejected variant, a rejected
    attempt, a refused rewrite and an infrastructure error in metrics.json) and a seed
    SYNTH never admitted (no seed.json, two attempts)."""
    seed = load_seed(DIRECT_SEED)
    sd = root / seed.seed_id
    progstore.write_shared(sd, seed, poc_py="print('poc')\n")
    conn = dbmod.connect(root / "vexds.db")
    rec = dbmod.Recorder(conn, root)
    run_id = rec.start_run(seed, synth_model="m", synth_backend=None)
    cnp = VexJustification.component_not_present

    def prog(step, lineage, admitted, *, parent=None, transform=None, held_out=False):
        expect = step == "synth" or (step == "obfuscate" and lineage.startswith("synth."))
        just = None if expect else cnp
        pid = rec.record_program(run_id, step, seed=seed, source=f"# {lineage}\n",
                                 program_dir=sd / lineage, poc_py="p", expect_affected=expect,
                                 justification=just, parent_program_id=parent, transform=transform)
        vid = rec.record_verdict(pid, expect_affected=expect, breakdown=_verdict(admitted))
        sid = f"s-{lineage}"
        (sd / lineage / "sample.json").write_text(json.dumps({"sample_id": sid}))
        status = (VexStatus.affected if expect else VexStatus.not_affected) if admitted \
            else VexStatus.under_investigation
        rec.record_sample(sid, program_id=pid, verdict_id=vid, status=status,
                          justification=just if admitted else None, held_out=held_out,
                          json_path=sd / lineage / "sample.json")
        return pid

    synth = prog("synth", "synth", True)
    mut = prog("mutate", "mut-cnp", True, parent=synth, transform="cnp")
    prog("mutate", "mut-vcca", False, parent=synth, transform="vcca")
    prog("obfuscate", "synth.obf-alias_imports", True, parent=synth, transform="alias_imports",
         held_out=True)
    prog("obfuscate", "mut-cnp.obf-alias_imports", False, parent=mut, transform="alias_imports",
         held_out=True)
    conn.execute("UPDATE programs SET store = NULL")
    conn.commit()
    conn.close()
    _attempt(sd / "rejected" / "attempt-0", dbmod.verdict_summary(_verdict(False)))
    (sd / "metrics.json").write_text(json.dumps({"obfuscations": [
        {"parent": "s-mut-cnp", "obfuscator": "rename_locals", "refused": "rename-back: x"},
        {"parent": "s-synth", "obfuscator": "rename_locals", "refused": "infrastructure error"}]}))
    failed = root / "failed-seed"
    _attempt(failed / "rejected" / "attempt-0", dbmod.verdict_summary(_verdict(False)))
    _attempt(failed / "rejected" / "attempt-1", None, "timeout")
    (failed / "metrics.json").write_text(json.dumps({"synth": {"admitted": False}}))
    return sd


def test_migrate_moves_every_candidate_to_its_store(tmp_path):
    old = tmp_path / "old"
    sd = _old_dataset(old)
    counts = migrate(old, tmp_path / "new")
    assert counts == {"D": 2, "D_obf": 1, "D_rej": 5, "refused": 1}
    new = tmp_path / "new" / sd.name
    assert {p.relative_to(new).as_posix() for p in new.glob("*/*")
            if p.is_dir() and p.parent.name in progstore.STORES} == {
        "D/synth", "D/mut-cnp", "D_obf/synth.obf-alias_imports",
        "D_rej/mut-vcca", "D_rej/mut-cnp.obf-alias_imports", "D_rej/synth.attempt-0",
        "refused/mut-cnp.obf-rename_locals"}
    assert not (new / "rejected").exists()
    assert json.loads((new / "refused" / "mut-cnp.obf-rename_locals" / "reason.json").read_text()) \
        == {"refused": "rename-back: x"}
    conn = dbmod.connect(tmp_path / "new" / "vexds.db")
    rows = {r["repo_path"]: r for r in conn.execute("SELECT * FROM programs")}
    assert rows[f"{sd.name}/D_rej/mut-vcca"]["store"] == "D_rej"
    refused = rows[f"{sd.name}/refused/mut-cnp.obf-rename_locals"]
    assert refused["parent_program_id"] == rows[f"{sd.name}/D/mut-cnp"]["program_id"]
    assert refused["justification"] == "component_not_present"
    (jp,) = conn.execute("SELECT json_path FROM samples WHERE sample_id = 's-mut-vcca'").fetchone()
    assert jp == str(new / "D_rej" / "mut-vcca" / "sample.json")
    # The seed SYNTH never admitted: a run closed as rejected, with its two attempts.
    failed = conn.execute("SELECT run_id, status FROM runs WHERE seed_id = 'failed-seed'").fetchall()
    assert [r["status"] for r in failed] == ["rejected"]
    assert conn.execute("SELECT COUNT(*) FROM programs WHERE run_id = ?",
                        (failed[0]["run_id"],)).fetchone()[0] == 2
    # OLD is left as it was.
    assert (sd / "mut-vcca").is_dir() and (sd / "rejected" / "attempt-0").is_dir()
    assert sorted(p.name for p in old.glob("vexds.db*")) == ["vexds.db"]     # no -wal/-shm made
    assert sqlite3.connect(old / "vexds.db").execute(
        "SELECT COUNT(*) FROM programs WHERE store IS NOT NULL").fetchone()[0] == 0


def test_migrate_refuses_a_non_empty_out_and_a_store_dataset_without_attempts(tmp_path):
    old = tmp_path / "old"
    _old_dataset(old)
    migrate(old, tmp_path / "new")
    with pytest.raises(SystemExit, match="already in the store layout"):
        migrate(tmp_path / "new", tmp_path / "again")
    with pytest.raises(SystemExit, match="not empty"):
        migrate(old, tmp_path / "new")
    with pytest.raises(SystemExit, match="is inside"):              # would write into OLD
        migrate(old, old / "out")


def test_a_store_dataset_built_with_reuse_gets_its_attempts_from_the_freeze(tmp_path):
    """A --reuse-app build on the current code is in stores already but made no
    attempts: --attempts-from adds them, programs stay where they are."""
    old = tmp_path / "old"
    sd = _old_dataset(old)
    shutil.rmtree(sd / "rejected")
    shutil.rmtree(old / "failed-seed")
    migrate(old, tmp_path / "built")                          # stands for the store-layout build
    freeze = tmp_path / "freeze"
    _attempt(freeze / sd.name / "rejected" / "attempt-0", dbmod.verdict_summary(_verdict(False)))
    counts = migrate(tmp_path / "built", tmp_path / "new", freeze)
    assert counts == {"D": 2, "D_obf": 1, "D_rej": 3, "refused": 1}
    assert (tmp_path / "new" / sd.name / "D_rej" / "synth.attempt-0" / "origin.json").is_file()
    # The samples point into NEW, not into the store-layout build they were copied from.
    paths = [p for (p,) in sqlite3.connect(tmp_path / "new" / "vexds.db").execute(
        "SELECT json_path FROM samples")]
    assert paths and all(Path(p).is_relative_to(tmp_path / "new") and Path(p).is_file()
                         for p in paths)


def test_attempts_from_a_freeze_fill_a_rebuild_that_reused_its_apps(tmp_path):
    old = tmp_path / "old"
    sd = _old_dataset(old)
    freeze = tmp_path / "freeze"
    _attempt(freeze / "failed-seed" / "rejected" / "attempt-0", None, "x")
    with pytest.raises(SystemExit, match="both here and in"):        # failed-seed has its own
        migrate(old, tmp_path / "new1", freeze)
    shutil.rmtree(old / "failed-seed")
    shutil.rmtree(sd / "rejected")
    _attempt(freeze / sd.name / "rejected" / "attempt-3", dbmod.verdict_summary(_verdict(False)))
    (freeze / "failed-seed" / "metrics.json").write_text("{}")    # SYNTH never admitted it
    _attempt(freeze / "rebuilt-elsewhere" / "rejected" / "attempt-0", None, "x")
    (freeze / "rebuilt-elsewhere" / "metrics.json").write_text("{}")
    assert migrate(old, tmp_path / "plain", freeze)["D_rej"] == 3    # no --add-unbuilt
    counts = migrate(old, tmp_path / "new2", freeze, add_unbuilt=True,
                     skip=("rebuilt-*",))
    # 2 rejected programs + 1 copied attempt + the attempt of the seed only FREEZE has
    assert counts["D_rej"] == 4
    copied = tmp_path / "new2" / sd.name / "D_rej" / "synth.attempt-3"
    assert json.loads((copied / "origin.json").read_text()) == {
        "copied_from": str((freeze / sd.name / "rejected" / "attempt-3").resolve())}
    failed = tmp_path / "new2" / "failed-seed"
    assert sorted(p.name for p in failed.iterdir()) == ["D_rej"]      # no metrics.json
    assert (failed / "D_rej" / "synth.attempt-0" / "origin.json").is_file()
    assert not (tmp_path / "new2" / "rebuilt-elsewhere").exists()
    # NEW can itself be a later --attempts-from: its D_rej-only seed is still a seed.
    assert failed in _seed_dirs(tmp_path / "new2")


def test_migrate_copies_symlinks_as_links_and_skips_pipes(tmp_path):
    """A NAT run's container rootfs inside a dataset links to absolute host paths and
    holds pipes: the copy must neither follow the links nor block on a pipe."""
    old = tmp_path / "old"
    _old_dataset(old)
    rootfs = old / "nat3_runs" / "run" / "rootfs"
    rootfs.mkdir(parents=True)
    outside = tmp_path / "host"
    (outside / "big").mkdir(parents=True)
    (rootfs / "lib").symlink_to(outside)
    os.mkfifo(rootfs / "initctl")
    migrate(old, tmp_path / "new")
    copied = tmp_path / "new" / "nat3_runs" / "run" / "rootfs"
    assert (copied / "lib").is_symlink() and os.readlink(copied / "lib") == str(outside)
    assert not (copied / "initctl").exists()
