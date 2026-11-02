"""A direct program's manifest lists what its image installs: the pinned library and the
seed's `extra_reqs`. Without them replay rebuilt transmute-core on a cattrs it cannot
import, and `nat inputs` showed tools a manifest the program did not run with."""

from __future__ import annotations

from vexds.paths import REPO_ROOT
from vexds.spec.models import load_seed
from vexds.store.progstore import build_manifest, program_requirements

SEED = REPO_ROOT / "tests/fixtures/seeds/pyyaml_cli_argv_cve_2020_14343.yaml"


def test_a_seed_without_extra_reqs_pins_only_the_library(tmp_path):
    seed = load_seed(SEED)
    assert not seed.library.extra_reqs
    name, text = program_requirements(tmp_path / "synth", seed)
    assert (name, text) == ("requirements.txt", f"pyyaml=={seed.library.version}\n")


def test_the_extra_reqs_follow_the_library_pin(tmp_path):
    seed = load_seed(SEED)
    seed.library.extra_reqs = ["cattrs<23.2", "setuptools<81"]
    _, text = program_requirements(tmp_path / "synth", seed)
    assert text.splitlines() == [f"pyyaml=={seed.library.version}", "cattrs<23.2", "setuptools<81"]


def test_the_verifier_sees_the_manifest_replay_and_tools_see(tmp_path):
    """V_spec's manifest at build time (build_manifest) is the same declaration (#94 review)."""
    seed = load_seed(SEED)
    seed.library.extra_reqs = ["cattrs<23.2"]
    workdir = tmp_path / "work"
    workdir.mkdir()
    assert build_manifest(seed, workdir) == program_requirements(tmp_path / "synth", seed)[1]
