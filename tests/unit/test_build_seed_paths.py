"""`vexds build --seeds/--seeds-dir` take schema v2 seed directories too (#58 follow-up)."""

from pathlib import Path

import pytest

from vexds.build import run
from vexds.spec.models import load_seed

REPO = Path(__file__).resolve().parents[2]
V2 = REPO / "tests/fixtures/seeds_v2/ply-cve-2025-56005"


@pytest.fixture
def seeds_dir(tmp_path, monkeypatch):
    (tmp_path / "pyyaml_cve_2020_14343.yaml").write_text("seed_id: x\n")
    (tmp_path / "ply-cve-2025-56005").mkdir()
    (tmp_path / "ply-cve-2025-56005" / "seed.yaml").write_text("x: 1\n")
    (tmp_path / "ruamel.yaml-cve-2020-1").mkdir()                 # a package name with a dot
    (tmp_path / "ruamel.yaml-cve-2020-1" / "seed.yaml").write_text("x: 1\n")
    (tmp_path / "notes").mkdir()                                  # a folder without seed.yaml
    monkeypatch.setattr(run, "SEEDS_DIR", tmp_path)
    return tmp_path


def test_a_seeds_dir_lists_yaml_seeds_and_v2_directories(seeds_dir):
    assert run.discover_seeds(seeds_dir) == ["ply-cve-2025-56005", "pyyaml_cve_2020_14343", "ruamel.yaml-cve-2020-1"]


def test_a_seed_id_resolves_to_its_yaml_or_its_v2_directory(seeds_dir):
    assert run._seed_path("pyyaml-cve-2020-14343") == seeds_dir / "pyyaml_cve_2020_14343.yaml"
    assert run._seed_path("ply-cve-2025-56005") == seeds_dir / "ply-cve-2025-56005"


def test_a_v2_directory_path_is_taken_as_it_is_and_loads(monkeypatch):
    monkeypatch.setattr(run, "SEEDS_DIR", None)
    assert run._seed_path(str(V2)) == V2
    assert load_seed(run._seed_path(str(V2))).seed_id


SEED_DIRS = ["datasets/paper10/spec/seeds", "datasets/paper10-direct/spec/seeds",
             "datasets/realworld-direct/spec/seeds", "datasets/realworld-transitive/spec/seeds",
             "tests/fixtures/seeds", "tests/fixtures/seeds_v2"]


@pytest.mark.parametrize("seed", [(d, s) for d in SEED_DIRS for s in run.discover_seeds(REPO / d)],
                         ids=lambda ds: ds[1])
def test_every_committed_seed_loads(seed, monkeypatch):
    # the port validator (or any later one) must not reject a seed the repo ships
    monkeypatch.setattr(run, "SEEDS_DIR", REPO / seed[0])
    load_seed(run._seed_path(seed[1]))
