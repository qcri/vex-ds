"""`vexds dataset merge` (store/merge.py): several built datasets into one folder.

Pure Python: small fixture datasets written straight into vexds.db; no Docker, no LLM.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from vexds.store import db as dbmod
from vexds.store import merge


def _dataset(root: Path, name: str, seeds: dict[str, list[tuple[str, int]]],
             verdict_runs: bool = True) -> Path:
    """A built dataset: per seed one run, and per (sample_id, held_out) one program,
    verdict, sample and NAT verdict, plus the seed folder and a nat3_runs/ run folder."""
    ds = root / name
    conn = dbmod.connect(ds / "vexds.db")
    run_dir = ds / "nat3_runs" / f"tag1-{name}"
    for seed_id, samples in seeds.items():
        (ds / seed_id / "synth").mkdir(parents=True)
        (ds / seed_id / "seed.json").write_text(json.dumps({"seed_id": seed_id}))
        run_id = f"run-{seed_id}"
        conn.execute("INSERT INTO seeds (seed_id) VALUES (?)", (seed_id,))
        conn.execute("INSERT INTO runs (run_id, seed_id) VALUES (?, ?)", (run_id, seed_id))
        for sample_id, held_out in samples:
            pid = f"prog-{sample_id}"
            conn.execute("INSERT INTO programs (program_id, run_id, repo_path) VALUES (?, ?, ?)",
                         (pid, run_id, f"{seed_id}/synth"))
            vid = conn.execute("INSERT INTO verdicts (program_id, admitted) VALUES (?, 1)",
                               (pid,)).lastrowid
            conn.execute("INSERT INTO samples (sample_id, program_id, verdict_id, vex_status, "
                         "held_out) VALUES (?, ?, ?, 'affected', ?)",
                         (sample_id, pid, vid, held_out))
            (ds / seed_id / "synth" / f"{sample_id}.json").write_text("{}")
            if verdict_runs:
                (run_dir / f"t-{sample_id}").mkdir(parents=True)
                raw = {"run_id": run_dir.name, "run_dir": str(run_dir / f"t-{sample_id}"),
                       "log_tail": "ok"}
                conn.execute("INSERT INTO generator_verdicts (program_id, sample_id, generator, "
                             "truth_status, raw_output) VALUES (?, ?, 'nat', 'affected', ?)",
                             (pid, sample_id, json.dumps(raw)))
    conn.commit()
    conn.close()
    if verdict_runs:
        (run_dir / "manifest.json").write_text("{}")
    (ds / "rq1_metrics.json").write_text("{}")
    return ds


def _rows(db: Path, sql: str, *args) -> list[tuple]:
    conn = sqlite3.connect(db)
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


@pytest.fixture
def two(tmp_path):
    a = _dataset(tmp_path, "part-a", {"lib1-cve-1": [("s-a1", 0), ("s-a2", 1)]})
    b = _dataset(tmp_path, "part-b", {"lib2-cve-2": [("s-b1", 0)],
                                      "app-x-ghsa-1": [("s-b2", 0), ("s-b3", 1)]})
    return a, b


def test_merge_copies_every_row_folder_and_run(tmp_path, two):
    a, b = two
    out = tmp_path / "all"
    prov = merge.merge([a, b], out)

    db = out / "vexds.db"
    assert sorted(r[0] for r in _rows(db, "SELECT sample_id FROM samples")) == \
        ["s-a1", "s-a2", "s-b1", "s-b2", "s-b3"]                    # ids kept as they are
    for table in ("seeds", "runs", "programs", "verdicts", "samples", "generator_verdicts"):
        n = _rows(db, f"SELECT count(*) FROM {table}")[0][0]
        assert n == prov["total"]["rows"][table] == sum(s["rows"][table] for s in prov["sources"])
    # Integer ids are shifted per dataset; every sample still points at its own verdict.
    assert _rows(db, "SELECT count(*) FROM samples s JOIN verdicts v "
                     "ON s.verdict_id = v.verdict_id AND s.program_id = v.program_id")[0][0] == 5
    assert [s["id_offsets"]["verdicts"] for s in prov["sources"]] == [0, 2]
    assert _rows(db, "SELECT seq FROM sqlite_sequence WHERE name='verdicts'")[0][0] == 5

    assert (out / "lib1-cve-1" / "synth" / "s-a1.json").is_file()
    assert (out / "app-x-ghsa-1" / "seed.json").is_file()
    assert (out / "nat3_runs" / "tag1-part-a" / "manifest.json").is_file()
    assert (out / "nat3_runs" / "tag1-part-b" / "t-s-b3").is_dir()
    # raw_output's run_dir now points into the merged copy, and resolves.
    for (raw,) in _rows(db, "SELECT raw_output FROM generator_verdicts"):
        run_dir = Path(json.loads(raw)["run_dir"])
        assert run_dir.is_relative_to(out / "nat3_runs") and run_dir.is_dir()
    assert [s["raw_output_paths_rewritten"] for s in prov["sources"]] == [2, 3]

    # Per-dataset top-level files stay behind; MERGE.json names them.
    assert not (out / "rq1_metrics.json").exists()
    written = json.loads((out / "MERGE.json").read_text())
    assert written["total"] == {**prov["total"], "samples": 5, "canonical": 3, "twins": 2}
    assert [(s["name"], s["samples"], s["canonical"], s["twins"]) for s in written["sources"]] == \
        [("part-a", 2, 1, 1), ("part-b", 3, 2, 1)]
    assert written["sources"][0]["files_not_copied"] == ["rq1_metrics.json"]


def test_merge_leaves_the_sources_untouched(tmp_path, two):
    a, b = two
    before = {p: p.read_bytes() for d in two for p in d.rglob("*") if p.is_file()}
    merge.merge([a, b], tmp_path / "all")
    after = {p: p.read_bytes() for d in two for p in d.rglob("*") if p.is_file()}
    assert after == before                       # no -wal/-shm beside the DBs either


def test_skip_seed_leaves_out_one_datasets_seed_and_every_row_of_it(tmp_path):
    a = _dataset(tmp_path, "first", {"app-x-1": [("s1", 0), ("s2", 1)], "app-y-1": [("s3", 0)]})
    b = _dataset(tmp_path, "retry", {"app-x-1": [("s4", 0)]})
    out = tmp_path / "all"
    prov = merge.merge([a, b], out, ["first:app-x-*"])

    db = out / "vexds.db"
    assert sorted(r[0] for r in _rows(db, "SELECT sample_id FROM samples")) == ["s3", "s4"]
    for table in ("programs", "verdicts", "generator_verdicts"):
        assert _rows(db, f"SELECT count(*) FROM {table}")[0][0] == 2
    assert _rows(db, "SELECT run_id FROM runs ORDER BY run_id") == [("run-app-x-1",), ("run-app-y-1",)]
    assert (out / "app-x-1" / "synth" / "s4.json").is_file()      # the retry's folder
    assert not (out / "app-x-1" / "synth" / "s1.json").exists()
    sk = prov["sources"][0]["skipped"]
    assert sk["seeds"] == ["app-x-1"] and sk["folders"] == ["app-x-1"] and sk["samples"] == 2
    assert sk["rows"] == {"seeds": 1, "runs": 1, "programs": 2, "verdicts": 2,
                          "samples": 2, "generator_verdicts": 2}
    assert prov["sources"][0]["samples"] == 1 and prov["total"]["samples"] == 2


@pytest.mark.parametrize("seeds_b, clash", [
    ({"other-seed": [("s-a1", 0)]}, "samples.sample_id 's-a1'"),
    ({"lib1-cve-1": [("s-b1", 0)]}, "folder 'lib1-cve-1'"),
])
def test_a_collision_is_refused_and_nothing_is_written(tmp_path, seeds_b, clash):
    a = _dataset(tmp_path, "part-a", {"lib1-cve-1": [("s-a1", 0)]})
    b = _dataset(tmp_path, "part-b", seeds_b)
    with pytest.raises(merge.MergeError, match=clash):
        merge.merge([a, b], tmp_path / "all")
    assert not (tmp_path / "all").exists()
    assert not list(tmp_path.glob(".all-merge-*"))


def test_out_must_be_empty(tmp_path, two):
    (tmp_path / "all").mkdir()
    (tmp_path / "all" / "x").write_text("")
    with pytest.raises(merge.MergeError, match="not empty"):
        merge.merge(list(two), tmp_path / "all")
    (tmp_path / "all" / "x").unlink()
    merge.merge(list(two), tmp_path / "all")          # an empty folder is fine


@pytest.mark.parametrize("skip, msg", [
    ("part-a:nope-*", "matches no seed"),
    ("part-z:lib1-*", "not the folder name"),
    ("lib1-*", "expected DATASET:GLOB"),
])
def test_bad_skip_seed_is_refused(tmp_path, two, skip, msg):
    with pytest.raises(merge.MergeError, match=msg):
        merge.merge(list(two), tmp_path / "all", [skip])


def test_two_datasets_with_one_folder_name_are_refused(tmp_path):
    a = _dataset(tmp_path / "x", "part", {"s1": [("a", 0)]})
    b = _dataset(tmp_path / "y", "part", {"s2": [("b", 0)]})
    with pytest.raises(merge.MergeError, match="same name"):
        merge.merge([a, b], tmp_path / "all")


def test_a_wal_with_pending_pages_is_refused(tmp_path, two):
    (two[0] / "vexds.db-wal").write_bytes(b"pending")
    with pytest.raises(merge.MergeError, match="not empty"):
        merge.merge(list(two), tmp_path / "all")


def test_cli_main_reports_counts_and_errors(tmp_path, two, capsys):
    a, b = two
    assert merge.main(["--dataset", str(a), "--dataset", str(b),
                       "--out", str(tmp_path / "all")]) == 0
    assert "merged 5 samples (3 canonical, 2 twins)" in capsys.readouterr().out
    assert json.loads((tmp_path / "all" / "MERGE.json").read_text())["command"].startswith(
        "vexds dataset merge --dataset")
    assert merge.main(["--dataset", str(a), "--out", str(tmp_path / "all")]) == 2
    assert "not empty" in capsys.readouterr().err


def test_a_source_path_with_uri_characters_is_read_not_created(tmp_path):
    # Unescaped, '#' would end the URI's path: SQLite would create an empty DB at
    # <tmp>/rebuild and drop mode=ro&immutable=1.
    a = _dataset(tmp_path / "rebuild#1?x%20", "part-a", {"lib1-cve-1": [("s-a1", 0)]})
    prov = merge.merge([a], tmp_path / "all")
    assert prov["total"]["samples"] == 1
    assert sorted(p.name for p in tmp_path.iterdir()) == ["all", "rebuild#1?x%20"]
    assert sorted(p.name for p in a.iterdir() if p.name.startswith("vexds.db")) == ["vexds.db"]


@pytest.mark.parametrize("inside", ["lib1-cve-1/merged", "merged", "."])
def test_out_inside_a_source_is_refused(tmp_path, two, inside):
    # In a seed folder, copytree would copy the staging folder into itself.
    out = two[0] / inside
    before = sorted(two[0].rglob("*"))
    with pytest.raises(merge.MergeError, match="is inside --dataset"):
        merge.merge(list(two), out)
    assert sorted(two[0].rglob("*")) == before


def test_a_dataset_built_through_a_symlink_gets_its_run_dirs_rewritten(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    a = _dataset(tmp_path / "link", "part-a", {"lib1-cve-1": [("s-a1", 0), ("s-a2", 1)]})
    out = tmp_path / "all"
    [src] = merge.merge([a], out)["sources"]
    assert (src["raw_output_paths_rewritten"], src["raw_output_run_dirs"],
            src["raw_output_run_dirs_outside_merge"]) == (2, 2, 0)
    for (raw,) in _rows(out / "vexds.db", "SELECT raw_output FROM generator_verdicts"):
        assert Path(json.loads(raw)["run_dir"]).is_relative_to(out / "nat3_runs")


def test_run_dirs_left_outside_the_merge_are_counted_and_warned(tmp_path, capsys):
    _dataset(tmp_path / "old", "part-a", {"lib1-cve-1": [("s-a1", 0), ("s-a2", 1)]})
    (tmp_path / "old").rename(tmp_path / "moved")          # run_dir still names old/
    [src] = merge.merge([tmp_path / "moved" / "part-a"], tmp_path / "all")["sources"]
    assert (src["raw_output_paths_rewritten"], src["raw_output_run_dirs"],
            src["raw_output_run_dirs_outside_merge"]) == (0, 2, 2)
    assert "WARNING: part-a: 2 of 2 raw_output run_dir paths" in capsys.readouterr().err
    assert (tmp_path / "all" / "nat3_runs" / "tag1-part-a" / "t-s-a1").is_dir()   # copied all the same


def test_a_dataset_without_nat_runs_is_not_warned_about(tmp_path, capsys):
    a = _dataset(tmp_path, "part-a", {"lib1-cve-1": [("s-a1", 0)]}, verdict_runs=False)
    [src] = merge.merge([a], tmp_path / "all")["sources"]
    assert (src["raw_output_run_dirs"], src["raw_output_run_dirs_outside_merge"]) == (0, 0)
    assert "WARNING" not in capsys.readouterr().err
