"""V_dyn's start wait: long enough for a heavy real app (torch + transformers + gradio
under coverage, ~8 s), and over at once when the server process has exited."""

import socket
import subprocess
import sys
import threading
import time

import pytest

from vexds.sandbox import wait_for_port
from vexds.verify import dyn

HOST = "127.0.0.1"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def test_a_listening_port_is_seen():
    with socket.socket() as srv:
        srv.bind((HOST, 0))
        srv.listen()
        assert wait_for_port(HOST, srv.getsockname()[1], timeout_s=2.0) is True


def test_a_port_bound_late_is_seen_within_the_budget():
    port = _free_port()
    srv = socket.socket()

    def bind_later():
        time.sleep(1.0)
        srv.bind((HOST, port))
        srv.listen()

    t = threading.Thread(target=bind_later)
    t.start()
    try:
        assert wait_for_port(HOST, port, timeout_s=10.0, alive=lambda: True) is True
    finally:
        t.join()
        srv.close()


def test_a_dead_server_ends_the_wait_at_once():
    proc = subprocess.Popen([sys.executable, "-c", "raise SystemExit(3)"])
    proc.wait()
    t0 = time.monotonic()
    assert wait_for_port(HOST, _free_port(), timeout_s=30.0,
                         alive=lambda: proc.poll() is None) is False
    assert time.monotonic() - t0 < 1.0


def test_without_alive_the_wait_runs_to_its_timeout():
    t0 = time.monotonic()
    assert wait_for_port(HOST, _free_port(), timeout_s=0.5) is False
    assert time.monotonic() - t0 >= 0.5


def test_the_start_wait_is_8_s_unless_the_seed_sets_more():
    # #104 review: generated seeds keep their old timing; a staged heavy app sets more.
    from vexds.spec.models import VDynSpec
    assert VDynSpec().start_timeout_seconds == 8.0
    assert VDynSpec(start_timeout_seconds=60).start_timeout_seconds == 60.0


def test_v_dyn_waits_for_the_port_as_long_as_the_seed_says(tmp_path, monkeypatch):
    # #104 review: the constant was checked, the call was not. Stop at the wait and read it.
    import yaml
    from vexds.sandbox import Sandbox
    from vexds.spec.models import Seed
    import sys
    from pathlib import Path
    repo = Path(__file__).resolve().parents[2]
    seed = Seed.model_validate(yaml.safe_load(
        (repo / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))
    seed.verification.v_dyn.start_timeout_seconds = 42.0
    (tmp_path / "app.py").write_text("pass\n")
    (tmp_path / "poc.py").write_text("pass\n")
    seen = []

    class _Stop(Exception):
        pass

    def fake_wait(host, port, *, timeout_s, alive=None):
        seen.append(timeout_s)
        raise _Stop

    monkeypatch.setattr(dyn, "wait_for_port", fake_wait)
    sb = Sandbox(library_purl="pkg:pypi/x", library_version="1", venv_dir=Path(sys.prefix), workdir=tmp_path)
    with pytest.raises(_Stop):
        dyn.v_dyn(sb, seed, expect_reached=True)
    assert seen == [42.0]


def test_a_bound_port_counts_even_when_the_parent_has_exited():
    # #104 review: an app that forks its server and exits 0 was read as "not started".
    with socket.socket() as srv:
        srv.bind((HOST, 0)); srv.listen()
        assert wait_for_port(HOST, srv.getsockname()[1], timeout_s=2.0, alive=lambda: False) is True


def test_a_chatty_app_binds_while_its_output_is_drained(tmp_path):
    # #104 review: nothing read the app's pipes until teardown, so an app printing more
    # than a pipe holds before binding blocked and never bound.
    port = _free_port()
    script = tmp_path / "chatty.py"
    script.write_text(
        "import socket, sys, time\n"
        "sys.stderr.write('w' * 300_000); sys.stderr.flush()\n"
        f"s = socket.socket(); s.bind(('{HOST}', {port})); s.listen(); time.sleep(30)\n")
    proc = subprocess.Popen([sys.executable, str(script)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    drain = dyn._PipeDrain(proc)
    try:
        assert wait_for_port(HOST, port, timeout_s=10.0, alive=lambda: proc.poll() is None) is True
    finally:
        proc.kill(); proc.wait()
    out, err = drain.collect(timeout=5)
    assert len(err) >= 300_000 and out == b""
