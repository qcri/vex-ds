"""The pre-launch port guard waits out a live listener, not TIME_WAIT: a closed
connection's TIME_WAIT outlasts the timeout, so waiting for it only idled every
benign run by the full 10 s."""

import socket
import time

import pytest

from vexds.sandbox import wait_for_port_free

HOST = "127.0.0.1"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def _time_wait_port(reuse: bool) -> int:
    """A port held only by TIME_WAIT: the server end closes its connection first.
    `reuse` is how the server was made (http.server sets SO_REUSEADDR, a plain
    socketserver.TCPServer does not); its TIME_WAIT socket keeps that flag."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, int(reuse))
    srv.bind((HOST, 0))
    srv.listen()
    port = srv.getsockname()[1]
    cli = socket.create_connection((HOST, port))
    conn, _ = srv.accept()
    conn.close()
    time.sleep(0.05)
    cli.close()
    srv.close()
    return port


def test_a_free_port_is_free():
    assert wait_for_port_free(HOST, _free_port(), timeout_s=2.0) is True


def test_a_live_listener_is_waited_out_to_the_timeout():
    with socket.socket() as srv:
        srv.bind((HOST, 0))
        srv.listen()
        t = time.monotonic()
        assert wait_for_port_free(HOST, srv.getsockname()[1], timeout_s=0.5) is False
        assert time.monotonic() - t >= 0.5


@pytest.mark.parametrize("reuse", [True, False])
def test_time_wait_alone_returns_at_once(reuse):
    port = _time_wait_port(reuse)
    with socket.socket() as probe:
        try:
            probe.bind((HOST, port))
            pytest.skip("this kernel lets a plain bind through TIME_WAIT")
        except OSError:
            pass
    t = time.monotonic()
    assert wait_for_port_free(HOST, port, timeout_s=5.0) is False
    assert time.monotonic() - t < 1.0


def test_a_socket_bound_but_not_listening_is_waited_out():
    """Not TIME_WAIT: it may be released any moment, so the guard keeps trying (#93 review)."""
    with socket.socket() as held:
        held.bind((HOST, 0))
        t = time.monotonic()
        assert wait_for_port_free(HOST, held.getsockname()[1], timeout_s=0.5) is False
        assert time.monotonic() - t >= 0.5
