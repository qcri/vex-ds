"""Recv's delivery half (PR #33 review): the input reached P.

A not_affected verdict means "no effect", which says nothing if the PoC never attacked
the program: a PoC that crashed on line 1, posted to a dead port or did not exist used to
confirm every not_affected mutant. Every row of Table 2 now has Recv on both runs
(tests/unit/test_chain_rows.py); here, how the driver reads delivery: http, the kernel's
accepted-connection counter moved while the PoC ran; CLI, the builder printed a payload.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from vexds.verify import dyn
from vexds.verify.dyn import tcp_passive_opens
from vdyn_fakes import run_obs, v_dyn as fake_v_dyn

SNMP_HEAD = ("Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails "
             "EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors\n")


def _snmp(tmp_path: Path, passive: int) -> str:
    (tmp_path / "snmp").write_text(
        "Ip: Forwarding DefaultTTL\nIp: 1 64\n" + SNMP_HEAD
        + f"Tcp: 1 200 120000 -1 17 {passive} 3 5 1 4000 3000 10 0 9 0\n")
    return str(tmp_path)


# ---- reading the kernel's accepted-connection counter -------------------------


def test_the_counter_is_read_from_the_tcp_rows_of_snmp(tmp_path):
    assert tcp_passive_opens(_snmp(tmp_path, 42)) == 42


def test_an_unreadable_counter_is_none(tmp_path):
    assert tcp_passive_opens(str(tmp_path / "nowhere")) is None
    (tmp_path / "snmp").write_text("Ip: Forwarding\nIp: 1\n")        # no Tcp rows
    assert tcp_passive_opens(str(tmp_path)) is None
    (tmp_path / "snmp").write_text("Tcp: A B\nTcp: 1 x\n")          # no PassiveOpens column
    assert tcp_passive_opens(str(tmp_path)) is None


def test_the_counter_moves_when_a_listener_accepts_a_connection():
    """A real listener on loopback: an accepted connection moves it, a connection
    to a dead port does not, and a client that closes without reading the
    response (the reset case that leaves no connection-table entry) still counts."""
    import socket
    import threading
    import urllib.request
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"x" * 5000)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        before = tcp_passive_opens()
        if before is None:
            pytest.skip("no /proc/net/snmp on this platform")
        with urllib.request.urlopen(urllib.request.Request(
                f"http://127.0.0.1:{port}/", data=b"x", method="POST"), timeout=3) as r:
            r.status                              # closed without reading the body
        after = tcp_passive_opens()
        assert after - before == 1
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        free = dead.getsockname()[1]
        dead.close()
        try:
            socket.create_connection(("127.0.0.1", free), timeout=1)
        except OSError:
            pass
        assert tcp_passive_opens() == after
    finally:
        srv.shutdown()


# ---- what V_dyn's verdict says about it ---------------------------------------


def test_runnable_is_the_apps_liveness_not_delivery():
    """`VDynResult.runnable` has always meant "the app ran" (blame keeps a running app when
    only the PoC failed to deliver, PR #33 review): P started on the attack run."""
    started = fake_v_dyn(ok=False, failed=[("x_a", "Reach_recv")], x_a=run_obs("x_a", delivered=False))
    assert started.runnable is True
    dead = fake_v_dyn(ok=False, failed=[("x_a", "Reach_recv")], x_a=run_obs("x_a", started=False))
    assert dead.runnable is False


def test_each_run_keeps_its_own_builder_status_file():
    """The harmless run's builder writes `poc.benign.build.json`, so reading the attack
    run's file would report the wrong run (PR #33 review)."""
    assert dyn._capture_name(dyn.POC_BUILD_STATUS, False) == "poc.build.json"
    assert dyn._capture_name(dyn.POC_BUILD_STATUS, True) == "poc.benign.build.json"
