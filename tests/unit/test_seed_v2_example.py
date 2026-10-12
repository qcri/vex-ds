"""The annotated v2 example seed (tests/fixtures/seeds_v2/) stays valid, buildable and
true to the paper seed its facts come from."""

from __future__ import annotations

import pytest
import yaml
from pydantic import ValidationError

from vexds.harvest.cli import validate_main
from vexds.paths import REPO_ROOT
from vexds.spec.v2 import FILES, SeedBundle, SeedFile

EXAMPLE = REPO_ROOT / "tests/fixtures/seeds_v2/ply-cve-2025-56005"
PAPER = REPO_ROOT / "datasets/paper10-direct/spec/seeds/ply_cve_2025_56005.yaml"


def test_the_example_is_valid_and_buildable():
    b = SeedBundle.load(EXAMPLE)
    assert b.buildable and b.unverified == []
    assert sorted(p.name for p in EXAMPLE.iterdir()) == sorted(f"{n}.yaml" for n in FILES)
    assert validate_main([str(EXAMPLE), "--buildable"]) == 0


def test_the_example_agrees_with_the_paper_seed():
    b = SeedBundle.load(EXAMPLE)
    paper = yaml.safe_load(PAPER.read_text())
    loc = paper["cve"]["location"]
    assert (b.seed.sink.module, b.seed.sink.fq_call) == (loc["module"], loc["fq_call"])
    assert b.seed.library.affected_version == paper["library"]["version"]
    assert b.seed.advisory.cwe == paper["cve"]["cwe"]
    launch = b.synth.app.launch
    assert (launch.http.port, launch.http.method, launch.http.path) == (
        paper["synth"]["expected_port"], paper["synth"]["poc"]["method"], paper["synth"]["poc"]["path"])
    vd = paper["verification"]["v_dyn"]
    assert b.verification.v_dyn.library_reach_function == vd["library_reach_function"]
    assert b.verification.v_stat.engine == paper["verification"]["v_stat"]["engine"]


def _seed(**sink):
    doc = yaml.safe_load((EXAMPLE / "seed.yaml").read_text())
    doc["sink"].update(sink)
    return doc


def test_an_empty_list_counts_as_set_only_when_checked():
    doc = _seed(safe_alternatives=[])
    SeedFile(**doc)                                            # checked: "there is none"
    doc["provenance"]["sink.safe_alternatives"]["verified"] = False
    with pytest.raises(ValidationError, match="not listed in `unverified`"):
        SeedFile(**doc)
    doc["unverified"] = ["sink.safe_alternatives"]
    SeedFile(**doc)                                            # unchecked and declared so
