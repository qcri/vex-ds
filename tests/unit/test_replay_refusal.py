"""`vexds replay` refuses a program built before the V_dyn rework (PR #33 review).

Such a program stores its exploit as `shared/poc.txt`; V_dyn now runs only a
`shared/poc.py`, so a replay on this code would reject affected samples and pass
not_affected ones with no attack sent. The check runs before any Docker call.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from vexds.store import replay


def _program(tmp_path: Path, shared_files: list[str]) -> Path:
    seed_dir = tmp_path / "pyyaml-cve-2020-14343"
    (seed_dir / "synth" / "code").mkdir(parents=True)
    (seed_dir / "shared").mkdir()
    for name in shared_files:
        (seed_dir / "shared" / name).write_text("x\n")
    return seed_dir / "synth"


def test_a_program_with_only_a_poc_txt_is_refused_and_pointed_to_the_old_commit(tmp_path):
    pdir = _program(tmp_path, ["poc.txt"])
    with pytest.raises(replay.ReplayError) as exc:
        replay.refuse_pre_rework_program(pdir)
    assert replay.PRE_REWORK_COMMIT == "05e1120" and "05e1120" in str(exc.value)
    assert "pyyaml-cve-2020-14343" in str(exc.value)


@pytest.mark.parametrize("shared", [["poc.py"], ["poc.txt", "poc.py"], []])
def test_a_program_with_a_script_is_not_refused(tmp_path, shared):
    replay.refuse_pre_rework_program(_program(tmp_path, shared))


def test_the_committed_paper_datasets_are_refused():
    """The paper10 datasets in the repo predate the rework (decision 13)."""
    repo = Path(__file__).resolve().parents[2]
    pdir = repo / "datasets" / "paper10-direct" / "pyyaml-cve-2020-14343" / "synth"
    if not pdir.is_dir():
        pytest.skip("paper10-direct not checked out")
    with pytest.raises(replay.ReplayError):
        replay.refuse_pre_rework_program(pdir)


# ---- every way of running or exporting a program (PR #33 review) ----------------


def test_assemble_context_refuses_a_pre_rework_program_so_export_and_realism_do_too(tmp_path):
    from vexds.store import progstore
    pdir = _program(tmp_path, ["poc.txt"])
    with pytest.raises(progstore.PreReworkProgramError, match="05e1120"):
        progstore.assemble_context(pdir, tmp_path / "ctx", expect_affected=True, justification=None)
    assert not (tmp_path / "ctx").exists()          # refused before anything is written


def test_the_replay_names_still_work():
    assert replay.PRE_REWORK_COMMIT == "05e1120"


def test_the_realism_metric_exits_with_the_message(tmp_path):
    from vexds.evaluate.metrics import realism
    seed_dir = tmp_path / "pyyaml-cve-2020-14343"
    (seed_dir / "D" / "synth" / "code").mkdir(parents=True)
    (seed_dir / "shared").mkdir()
    (seed_dir / "shared" / "poc.txt").write_text("x\n")
    (seed_dir / "seed.json").write_text("{}")
    with pytest.raises(SystemExit, match="05e1120"):
        list(realism.programs(tmp_path, tmp_path / "work"))

