"""`vexds replay` runs its container with the same isolation as the build-time
verify (#48): no network, the memory and process limits, a private /tmp."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.sandbox import docker as dockersandbox
from vexds.store import replay


@pytest.mark.parametrize("engine, memory, tmpfs", [("semgrep", "2g", "128m"), ("codeql", "6g", "4g")])
def test_replay_runs_with_the_verify_isolation(monkeypatch, tmp_path, engine, memory, tmpfs):
    seed = {"library": {"python_version": "3.11"}, "verification": {"v_stat": {"engine": engine}}}

    def assemble(pdir, ctx, **kw):
        (Path(ctx) / replay.progstore.SEED_FILE).write_text(json.dumps(seed))
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        return SimpleNamespace(returncode=0, stdout='{"admitted": true}\n', stderr="")
    monkeypatch.setattr(replay, "docker_available", lambda: True)
    monkeypatch.setattr(replay.db, "get_program", lambda conn, pid: {"repo_path": "p", "expect_affected": 1,
                                                                    "justification": None})
    monkeypatch.setattr(replay.progstore, "code_dir", lambda p: tmp_path)
    monkeypatch.setattr(replay.progstore, "seed_file_for", lambda p: tmp_path / "seed.json")
    (tmp_path / "seed.json").write_text("{}")
    monkeypatch.setattr(replay, "refuse_pre_rework_program", lambda p: None)
    monkeypatch.setattr(replay.progstore, "assemble_context", assemble)
    monkeypatch.setattr(replay, "ensure_base_image", lambda v: None)
    monkeypatch.setattr(replay.subprocess, "run", run)
    monkeypatch.setattr(replay.db, "Recorder", lambda conn, base: SimpleNamespace(record_harness_run=lambda *a, **k: None))
    replay.replay_program(None, "prog1", base_dir=tmp_path)
    docker_run = next(c for c in calls if c[:2] == ["docker", "run"])
    assert docker_run[-1] == "vexds-replay:prog1"
    assert docker_run[5:-1] == dockersandbox.isolation_args(memory=memory, tmpfs_size=tmpfs)
    assert docker_run[docker_run.index("--network") + 1] == "none"


def test_no_verify_container_can_opt_out_of_the_isolation():
    import inspect
    assert "network" not in inspect.signature(dockersandbox.run_verify_container).parameters
