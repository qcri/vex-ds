"""`vexds report rq1` finds the samples of a built dataset, in either layout.

Regression: after the lineage layout (wiki/decisions/2026-09-28-dataset-layout.md)
samples live at <seed>/<lineage>/sample.json; the report still globbed
<seed>/*.json, found none, and divided by zero.
"""

from __future__ import annotations

import json
import shutil

import pytest

from vexds.evaluate.metrics import rq1
from vexds.paths import REPO_ROOT


@pytest.mark.parametrize("name, n", [("paper10", 84), ("paper10-direct", 112)])
def test_finds_every_sample_of_the_committed_datasets(name, n):
    dataset = REPO_ROOT / "datasets" / name
    if not dataset.is_dir():
        pytest.skip(f"{dataset} not in this checkout")
    samples = rq1.load_samples(dataset)
    assert len(samples) == n
    assert len({s["sample_id"] for s in samples}) == n          # no double counting


def test_still_reads_the_old_flat_layout(tmp_path):
    seed = tmp_path / "pyyaml-cve-2020-14343"
    seed.mkdir()
    (seed / "vexds-20260101-abc123.json").write_text(json.dumps({"sample_id": "vexds-20260101-abc123"}))
    (seed / "metrics.json").write_text(json.dumps({"sample_id": "not-a-sample"}))
    assert [s["sample_id"] for s in rq1.load_samples(tmp_path)] == ["vexds-20260101-abc123"]


def test_the_report_runs_on_a_lineage_dataset(tmp_path, capsys):
    src = REPO_ROOT / "datasets" / "paper10-direct"
    if not src.is_dir():
        pytest.skip(f"{src} not in this checkout")
    dataset = tmp_path / "paper10-direct"
    shutil.copytree(src, dataset)                                # the report writes FROZEN.json
    rq1.main(["--dataset", str(dataset)])
    assert "N=112" in capsys.readouterr().out
    assert (dataset / "FROZEN.json").exists()
