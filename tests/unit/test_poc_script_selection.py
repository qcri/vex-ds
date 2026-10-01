"""Which poc.py V_dyn runs (verify/dyn.py::_poc_script).

It is a file already in the workdir -- a fixture's own, or one the synthesizer
wrote for this program -- for EVERY seed, not only `app:` seeds. There is no
generated fallback and no stored payload: a program with no script has no PoC,
so nothing exploits it.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from vexds.verify import dyn


def _sb(workdir: Path):
    return SimpleNamespace(workdir=workdir)


def test_a_script_in_the_workdir_is_the_one_that_runs(tmp_path):
    (tmp_path / "poc.py").write_text("# synthesized for this program\n")
    assert dyn._poc_script(_sb(tmp_path)) == tmp_path / "poc.py"
    assert dyn.has_poc_script(_sb(tmp_path))


def test_no_script_means_no_poc(tmp_path):
    assert dyn._poc_script(_sb(tmp_path)) is None
    assert not dyn.has_poc_script(_sb(tmp_path))


def test_nothing_is_ever_written_in_its_place(tmp_path):
    """V_dyn never generates a poc.py: asking for one must not create it."""
    dyn._poc_script(_sb(tmp_path))
    assert not (tmp_path / "poc.py").exists()


def test_the_script_is_never_overwritten(tmp_path):
    (tmp_path / "poc.py").write_text("# the program's own exploit\n")
    dyn._poc_script(_sb(tmp_path))
    assert (tmp_path / "poc.py").read_text() == "# the program's own exploit\n"


def test_a_missing_script_runs_nothing_and_leaves_no_trace(tmp_path):
    """The client run with no script returns without launching anything. No trace
    is written, so the poc_client probe reads UNMEASURED and cannot admit."""
    seed = SimpleNamespace()
    dyn._run_poc_client(_sb(tmp_path), seed, port_up=True, nonce="n")
    assert not (tmp_path / dyn.POC_TRACE_FILE).exists()
    assert not (tmp_path / dyn.POC_STDOUT).exists()
