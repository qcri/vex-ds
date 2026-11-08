"""`vexds replay` runs its container with the same isolation as the build-time
verify (#48): no network, the memory and process limits, a private /tmp."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.sandbox import docker as dockersandbox
from vexds.store import replay


@pytest.mark.parametrize("engine, memory, tmpfs", [("bandit", "2g", "128m"), ("semgrep", "6g", "4g"),
                                                    ("codeql", "6g", "4g")])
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
    assert docker_run[5:-1] == dockersandbox.isolation_args(memory=memory, tmpfs_size=tmpfs,
                                                             user=dockersandbox.REPLAY_USER)
    assert "--read-only" not in docker_run          # replay writes its coverage into the image's /app
    assert "USER=vexds" in docker_run               # the same user name as verify
    assert docker_run[docker_run.index("--network") + 1] == "none"


def test_no_verify_container_can_opt_out_of_the_isolation():
    import inspect
    assert "network" not in inspect.signature(dockersandbox.run_verify_container).parameters


def test_the_verify_container_is_hardened(monkeypatch, tmp_path):
    """#50: non-root (the host user, who owns the bind-mounted staging folder), every
    capability dropped, no privilege gain, a read-only root filesystem."""
    seen = {}
    monkeypatch.setattr(dockersandbox.subprocess, "run", lambda cmd, **kw: seen.setdefault("cmd", cmd) and
                        SimpleNamespace(returncode=0, stdout='{"admitted": true}\n', stderr=""))
    dockersandbox.run_verify_container("img", tmp_path)
    cmd = seen["cmd"]
    assert cmd[cmd.index("--user") + 1] == dockersandbox.host_user() and not cmd[cmd.index("--user") + 1].startswith("0:")
    assert cmd[cmd.index("--cap-drop") + 1] == "ALL" and "no-new-privileges" in cmd and "--read-only" in cmd
    assert "USER=vexds" in cmd                      # the host uid has no account in the image


def test_every_container_gets_a_user_name_whatever_its_uid():
    """#85: getpass needs USER or LOGNAME when the uid has no account in the image."""
    for user in ("1234:1234", dockersandbox.REPLAY_USER, "0:0"):
        args = dockersandbox.isolation_args(user=user)
        assert "USER=vexds" in args and "LOGNAME=vexds" in args


def test_a_root_vexds_is_warned_that_its_verify_container_is_root(monkeypatch):
    import os
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "getgid", lambda: 0)
    with pytest.warns(UserWarning, match="runs as root"):
        assert dockersandbox.host_user() == "0:0"


def test_replays_image_hands_app_to_its_non_root_user():
    from vexds.store import progstore
    plain = (progstore._direct_dockerfile("base:img", deps="x==1\n"),
             progstore._transitive_dockerfile(base_image="base:img", system_deps=[], library_pin=None, deps="x==1\n"))
    for df in plain:
        assert f"RUN chown -R {dockersandbox.REPLAY_USER} /app" in df
        assert df.index("COPY . .") < df.index("chown") < df.index("CMD")
    for df in map(progstore._with_vcnp_install, plain):   # a VCNP program's image (#74 review)
        assert df.index("install.py") < df.index("COPY . .") < df.index("chown") < df.index("CMD")

