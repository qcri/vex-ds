"""Which poc.py V_dyn runs (verify/dyn.py::_materialize_poc_client).

A script already in the workdir wins -- a fixture's own, or one synthesized for
the program -- for EVERY seed, not only `app:` seeds. The generated template is
left in the workdir too, and the workdir is reused for every mutant of a seed, so
the template written for the previous program must not be mistaken for a script
the seed ships.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from vexds.spec.models import load_seed
from vexds.verify import dyn

SEEDS = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "seeds"
DIRECT = load_seed(SEEDS / "pyyaml_cve_2020_14343.yaml")


def test_a_synthesized_script_runs_for_a_direct_seed(tmp_path):
    assert DIRECT.app is None
    (tmp_path / "poc.py").write_text("# synthesized for this program\n")
    script = dyn._materialize_poc_client(SimpleNamespace(workdir=tmp_path), DIRECT)
    assert script.read_text() == "# synthesized for this program\n"


def test_no_script_gets_the_generated_template(tmp_path):
    script = dyn._materialize_poc_client(SimpleNamespace(workdir=tmp_path), DIRECT)
    assert script.read_text() == dyn._GENERATED_POC_CLIENT


def test_the_template_left_by_the_previous_program_is_not_mistaken_for_a_shipped_script(tmp_path):
    sb = SimpleNamespace(workdir=tmp_path)
    dyn._materialize_poc_client(sb, DIRECT)          # first program: writes the template
    (tmp_path / "poc.py").write_text(dyn._GENERATED_POC_CLIENT)
    again = dyn._materialize_poc_client(sb, DIRECT)  # a mutant of the same seed
    assert again.read_text() == dyn._GENERATED_POC_CLIENT


def test_a_synthesized_script_replaces_the_template_for_the_next_program(tmp_path):
    sb = SimpleNamespace(workdir=tmp_path)
    dyn._materialize_poc_client(sb, DIRECT)
    (tmp_path / "poc.py").write_text("# the new program's own script\n")
    assert dyn._materialize_poc_client(sb, DIRECT).read_text() == "# the new program's own script\n"
