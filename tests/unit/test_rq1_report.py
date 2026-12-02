"""`vexds report rq1` finds the samples of a built dataset, in either layout.

Regression: after the lineage layout (wiki/decisions/2026-09-28-dataset-layout.md)
samples live at <seed>/<lineage>/sample.json; the report still globbed
<seed>/*.json, found none, and divided by zero. Since the stores
(wiki/decisions/2026-11-25-separate-stores.md) they live at
<seed>/<store>/<lineage>/sample.json; the committed datasets predate the stores and
are read through `vexds migrate-stores` (the `migrated_dataset` fixture).
"""

from __future__ import annotations

import json
import shutil

import pytest

from vexds.evaluate.metrics import rq1
from vexds.paths import REPO_ROOT


@pytest.mark.parametrize("name, n", [("paper10", 60), ("paper10-direct", 80)])
def test_finds_every_sample_of_the_committed_datasets(name, n, migrated_dataset):
    samples = rq1.load_samples(migrated_dataset(name))
    assert len(samples) == n
    assert len({s["sample_id"] for s in samples}) == n          # no double counting


def test_still_reads_the_old_flat_layout(tmp_path):
    seed = tmp_path / "pyyaml-cve-2020-14343"
    seed.mkdir()
    (seed / "vexds-20260101-abc123.json").write_text(json.dumps({"sample_id": "vexds-20260101-abc123"}))
    (seed / "metrics.json").write_text(json.dumps({"sample_id": "not-a-sample"}))
    assert [s["sample_id"] for s in rq1.load_samples(tmp_path)] == ["vexds-20260101-abc123"]


def test_the_report_runs_on_a_store_dataset(tmp_path, capsys, migrated_dataset):
    dataset = tmp_path / "paper10-direct"
    shutil.copytree(migrated_dataset("paper10-direct"), dataset)  # the report writes FROZEN.json
    rq1.main(["--dataset", str(dataset)])
    out = capsys.readouterr().out
    assert "N=80" in out
    assert ("|D|=40 (P_s 10, P_m 30)  |D_OBF|=68  |D_rej|=4 (synth_rejected 0, mut_rejected 0, "
            "obf_rejected 4, obf_refused 0)") in out
    assert ("r_SYNTH=0.0  r_MUT=0.0  r_OBF=0.0556 (rejected 0.0556, refused 0.0)  "
            "r_rej=0.0357 (pooled)") in out
    frozen = json.loads((dataset / "FROZEN.json").read_text())
    assert frozen["sets"] == {
        "D": 40, "P_s": 10, "P_m": 30, "D_obf": 68, "D_rej": 4,
        "D_rej_by_kind": {"synth_rejected": 0, "mut_rejected": 0, "obf_rejected": 4, "obf_refused": 0},
        "r_SYNTH": 0.0, "r_MUT": 0.0, "r_OBF": 0.0556, "r_OBF_rejected": 0.0556,
        "r_OBF_refused": 0.0, "r_rej": 0.0357}
    assert "refused" not in frozen["sets"]


def test_each_stage_has_its_rate_and_d_rej_is_counted_by_kind(tmp_path):
    """Jawed, 2026-11-26: r_SYNTH, r_MUT, r_OBF (split rejected/refused) and the pooled
    r_rej, all from programs.store and programs.rej_kind."""
    from vexds.store import db as dbmod
    conn = dbmod.connect(tmp_path / "vexds.db")
    rows = ([("D", "synth", None)] * 3 + [("D", "mutate", None)] * 6 + [("D_obf", "obfuscate", None)] * 8
            + [("D_rej", "synth", "synth_rejected")] * 3 + [("D_rej", "mutate", "mut_rejected")] * 2
            + [("D_rej", "obfuscate", "obf_rejected")] + [("D_rej", "obfuscate", "obf_refused")])
    for i, (store, step, kind) in enumerate(rows):
        conn.execute("INSERT INTO programs (program_id, step, store, rej_kind) VALUES (?,?,?,?)",
                     (f"p{i}", step, store, kind))
    conn.commit()
    conn.close()
    sets = rq1.store_counts(tmp_path)
    assert (sets["P_s"], sets["P_m"], sets["D_rej"]) == (3, 6, 7)
    assert sets["D_rej_by_kind"] == {"synth_rejected": 3, "mut_rejected": 2, "obf_rejected": 1,
                                     "obf_refused": 1}
    assert (sets["r_SYNTH"], sets["r_MUT"], sets["r_OBF"], sets["r_OBF_rejected"],
            sets["r_OBF_refused"], sets["r_rej"]) == (0.5, 0.25, 0.2, 0.1, 0.1, round(7 / 24, 4))


def test_the_sets_need_a_migrated_db(tmp_path):
    shutil.copy(REPO_ROOT / "datasets" / "paper10-direct" / "vexds.db", tmp_path / "vexds.db")
    with pytest.raises(SystemExit, match="migrate-stores"):
        rq1.store_counts(tmp_path)
    # No sample is found in the old layout: the report still stops on that message.
    with pytest.raises(SystemExit, match="migrate-stores"):
        rq1.main(["--dataset", str(tmp_path)])
