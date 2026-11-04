"""V_dyn's start wait: long enough for a heavy real app (torch + transformers + gradio
under coverage, ~8 s), and over at once when the server process has exited."""

import socket
import subprocess
import sys
import threading
import time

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


def test_the_budget_covers_a_heavy_app():
    assert dyn.APP_START_TIMEOUT_S >= 30
