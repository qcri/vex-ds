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
    assert "|D|=40  |D_OBF|=68  |D_rej|=4 (OBF 4)  refused=0  r_rej=0.0357" in out
    frozen = json.loads((dataset / "FROZEN.json").read_text())
    assert frozen["sets"] == {"D": 40, "D_obf": 68, "D_rej": 4, "D_rej_by_stage": {"OBF": 4},
                              "refused": 0, "r_rej": 0.0357}


def test_the_sets_need_a_migrated_db(tmp_path):
    shutil.copy(REPO_ROOT / "datasets" / "paper10-direct" / "vexds.db", tmp_path / "vexds.db")
    with pytest.raises(SystemExit, match="migrate-stores"):
        rq1.store_counts(tmp_path)
    # No sample is found in the old layout: the report still stops on that message.
    with pytest.raises(SystemExit, match="migrate-stores"):
        rq1.main(["--dataset", str(tmp_path)])
