"""The baseline's session container (build/baseline.py, #194), for real, in Docker.

Builds the session image over V's per-CVE image for the pyyaml seed and checks what the
handoff asks of it: V's code is gone, OpenCode is the pinned version and warmed up, the
pinned library is importable, and the lock's modules are read in the per-CVE image. Then
one session runs end to end against a stand-in model endpoint (the image's own warm-up
server, on the host), so the runner, `opencode export` and the pin read back after the
session are exercised without the proxy.

OpenCode comes from VEXDS_OPENCODE_BIN when set, else it is downloaded once (pinned).
"""
from __future__ import annotations

import json
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from vexds.build import baseline as B
from vexds.sandbox import open_sandbox
from vexds.sandbox.docker import host_user
from vexds.spec.models import load_seed

SEED = Path(__file__).resolve().parents[1] / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"


def _bridge_gateway() -> str:
    r = subprocess.run(["docker", "network", "inspect", "bridge", "--format",
                        "{{(index .IPAM.Config 0).Gateway}}"], capture_output=True, text=True)
    return r.stdout.strip() or "172.17.0.1"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("0.0.0.0", 0))
        return s.getsockname()[1]


@pytest.mark.slow
def test_the_session_image_and_one_session(tmp_path, monkeypatch):
    lib = load_seed(SEED).library
    with open_sandbox(lib.purl, lib.version, python_version=lib.python_version,
                      extra_reqs=lib.extra_reqs) as sb:
        cve_image = sb.docker_image
    assert cve_image
    image = B.ensure_baseline_image(cve_image, "warmup")

    probe = ("for p in " + " ".join(B.V_PATHS) + "; do test ! -e $p || { echo LEFT $p; exit 1; }; done; "
             "opencode --version; test -d $HOME/.config/opencode/node_modules && echo WARM; "
             "python -c 'import yaml; print(\"yaml\", yaml.__version__)'; id -u")
    r = subprocess.run(["docker", "run", "--rm", "--user", host_user(), "-e", f"HOME={B.AGENT_HOME}",
                        "--entrypoint", "sh", image, "-c", probe],
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout + r.stderr
    assert B.OPENCODE_VERSION in r.stdout and "WARM" in r.stdout and f"yaml {lib.version}" in r.stdout
    assert r.stdout.split()[-1] != "0"                # not root

    assert "yaml" in B.lock_modules(cve_image, ["PyYAML"])

    # one session against the stand-in endpoint, reached over the bridge
    port = _free_port()
    server = tmp_path / "warmup.py"
    server.write_text(B.WARMUP.replace('HTTPServer(("127.0.0.1"', 'HTTPServer(("0.0.0.0"'))
    proc = subprocess.Popen([sys.executable, str(server), str(port)])
    try:
        monkeypatch.setenv(B.ENV_BASE_URL, f"http://{_bridge_gateway()}:{port}/v1")
        monkeypatch.setenv(B.ENV_API_KEY, "test")
        work, home = tmp_path / "work", tmp_path / "home"
        work.mkdir()
        (home / "share").mkdir(parents=True)
        pin = B.Pin("pyyaml", lib.version, "yaml")
        runner = B.OpenCodeRunner(image, work, home, model="warmup", timeout_s=300, log_dir=tmp_path,
                                  pin=pin)
        s = runner.run(0, "say ok")
    finally:
        proc.terminate()
    assert s.status == "ok", s.detail
    assert s.session_id and s.session_id.startswith("ses")
    assert "export failed" not in s.detail
    assert (tmp_path / "session-0.jsonl").read_text().strip()
    rec = runner.pin_record(0)                        # read back in the session's own container
    assert rec and rec["version"] == lib.version and B.pin_problem(rec, pin) is None
    json.dumps(s.__dict__)                            # the record is JSON as written to sessions.json
