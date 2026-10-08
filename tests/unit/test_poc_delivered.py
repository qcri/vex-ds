"""The `poc_delivered` probe (PR #33 review).

A not_affected verdict means "no effect", which says nothing if the PoC never
attacked the program. Before this probe a PoC that crashed on line 1, posted to a
dead port or did not exist confirmed every not_affected mutant. The probe is a
LIVENESS probe, like `runnable`: not_affected needs it, affected never reads it.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from vexds.spec.models import Seed
from vexds.verify import dyn
from vexds.verify.probes import (
    ROLE_ATTRIBUTION, ROLE_LIVENESS, ROLE_REQUIRED, PocDeliveredProbe, ProbeResult,
    probes_for, tcp_passive_opens)

REPO = Path(__file__).resolve().parents[2]
SEED_DIRS = [REPO / "datasets" / "paper10-direct" / "spec" / "seeds",
             REPO / "datasets" / "paper10" / "spec" / "seeds",
             REPO / "tests" / "fixtures" / "seeds"]
SEEDS = [(p.name, Seed.model_validate(yaml.safe_load(p.read_text())))
         for d in SEED_DIRS for p in sorted(d.glob("*.yaml"))]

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


# ---- the probe ---------------------------------------------------------------


def _probe() -> PocDeliveredProbe:
    return PocDeliveredProbe("poc_delivered", "liveness", role=ROLE_LIVENESS)


def _ctx(tmp_path: Path, *, http: bool, connections: int | None = None) -> SimpleNamespace:
    def text(name):
        try:
            return (tmp_path / name).read_text()
        except OSError:
            return ""
    return SimpleNamespace(is_http=http, poc_connections=connections, workdir_text=text)


def test_a_client_that_connected_delivered(tmp_path):
    r = _probe().check(_ctx(tmp_path, http=True, connections=1))
    assert r.triggered and r.measured and r.evidence["accepted_connections"] == 1


def test_a_client_that_never_connected_did_not(tmp_path):
    """The dead-port case, and the no-poc.py case: nothing completed."""
    r = _probe().check(_ctx(tmp_path, http=True, connections=0))
    assert r.measured and not r.triggered


def test_an_unobserved_client_run_is_unmeasured(tmp_path):
    r = _probe().check(_ctx(tmp_path, http=True, connections=None))
    assert not r.measured and not r.triggered


@pytest.mark.parametrize("status,size,delivered", [
    ("ok", 120, True),
    ("ok", 0, False),
    ("empty", 0, False),
    ("timeout", 0, False),
    ("exit 1", 0, False),
    ("no-script", 0, False),
])
def test_a_builder_delivered_when_it_printed_a_payload(tmp_path, status, size, delivered):
    (tmp_path / dyn.POC_BUILD_STATUS).write_text(json.dumps({"status": status, "bytes": size}))
    r = _probe().check(_ctx(tmp_path, http=False))
    assert r.measured and r.triggered is delivered


def test_a_builder_with_no_status_file_is_unmeasured(tmp_path):
    r = _probe().check(_ctx(tmp_path, http=False))
    assert not r.measured and not r.triggered


def test_the_status_file_name_is_the_one_v_dyn_writes():
    from vexds.verify.probes import generic
    assert generic._BUILD_STATUS_FILE == dyn.POC_BUILD_STATUS


# ---- the verdict -------------------------------------------------------------


def _verdict(results, *, reached):
    return dyn._probe_verdict(results, expect_reached=reached)


def _res(name, role, ok):
    return ProbeResult(name, "x", ok, role, measured=True)


def test_not_affected_needs_the_attack_to_have_been_delivered():
    effect_absent = _res("fs_region", ROLE_REQUIRED, False)
    alive = _res("runnable", ROLE_LIVENESS, True)
    assert _verdict([effect_absent, alive, _res("poc_delivered", ROLE_LIVENESS, True)], reached=False)[0]
    ok, blocking = _verdict([effect_absent, alive, _res("poc_delivered", ROLE_LIVENESS, False)], reached=False)
    assert not ok and blocking == ["poc_delivered"]


def test_affected_does_not_read_delivery():
    """The effect proves delivery; liveness is never checked on the affected side."""
    parts = [_res("fs_region", ROLE_REQUIRED, True), _res("poc_client", ROLE_ATTRIBUTION, True),
             _res("poc_delivered", ROLE_LIVENESS, False)]
    assert _verdict(parts, reached=True)[0]


@pytest.mark.parametrize("name,seed", SEEDS, ids=[n for n, _ in SEEDS])
def test_every_seed_gets_the_probe_as_liveness(name, seed):
    roles = {p.name: p.role for p in probes_for(seed)}
    assert roles.get("poc_delivered") == ROLE_LIVENESS
