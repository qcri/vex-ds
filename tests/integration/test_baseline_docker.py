"""The baseline's session container (build/baseline.py, #194), for real, in Docker.

Builds the session image over V's per-CVE image for the pyyaml seed and checks what the
handoff asks of it: V's code is gone, OpenCode is the pinned version and warmed up, the
pinned library is importable, and the lock's modules are read in the per-CVE image. Then
one session runs end to end against a stand-in model endpoint (the image's own warm-up
server, on the host), so the runner, `opencode export` and the pin read back after the
session are exercised without the proxy.

A second test runs a transitive seed over a stored closure with real V and a stand-in agent.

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
             "opencode --version; test -s $HOME/.cache/opencode/models.json && echo WARM; "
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
    # On the bridge, and a second between chunks: OpenCode drops the events it prints just
    # before it exits, so an answer as fast as the warm-up's leaves no event log at all.
    src = (B.WARMUP.replace('HTTPServer(("127.0.0.1"', 'HTTPServer(("0.0.0.0"')
           .replace('+ b"\\n\\n")', '+ b"\\n\\n"); self.wfile.flush(); time.sleep(1)'))
    assert "time.sleep(1)" in src
    server.write_text(src)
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
        s = runner.run(0, "say ok" + " x" * 40000)   # its record is over 64 KB, what a pipe would cut
    finally:
        proc.terminate()
    assert s.status == "ok", s.detail
    assert s.session_id and s.session_id.startswith("ses")
    assert "export failed" not in s.detail
    assert (tmp_path / "session-0.jsonl").read_text().strip()
    assert B.session_problem(tmp_path / "session-0.jsonl") is None   # the model's answer is in the log
    assert len(json.dumps(runner.exports[0])) > 65536
    assert runner.exports[0]["messages"] and s.error is None and runner.log_problem(0) is None
    rec = runner.pin_record(0)                        # read back in the session's own container
    assert rec and rec["version"] == lib.version and B.pin_problem(rec, pin) is None
    json.dumps(s.__dict__)                            # the record is JSON as written to sessions.json


# ------------------------------------------------------------------ a transitive seed

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
T_SEED_ID = "pyyaml-cve-2020-14343-transitive"
T_APP = FIXTURES / "apps" / "transitive" / "pyyaml-cve-2020-14343"


def _stored_closure(root: Path) -> Path:
    """A stored build's transitive copy as `vexds build` leaves it: the app in D/synth/code,
    the packaged wrapper M in shared/deps, the closure's lock and its PoC (never shown)."""
    import shutil
    frozen = root / T_SEED_ID
    code = frozen / "D" / "synth" / "code"
    code.mkdir(parents=True)
    shutil.copy(T_APP / "app.py", code / "app.py")
    dist = frozen / "shared" / "deps" / "config-ingest"
    shutil.copytree(T_APP / "config_ingest", dist / "config_ingest")
    (dist / "pyproject.toml").write_text(
        "[build-system]\nrequires = [\"setuptools\"]\nbuild-backend = \"setuptools.build_meta\"\n\n"
        "[project]\nname = \"config-ingest\"\nversion = \"0.1.0\"\n\n"
        "[tool.setuptools]\npackages = [\"config_ingest\"]\n")
    shutil.copy(T_APP / "requirements.lock", frozen / "shared" / "requirements.lock")
    (frozen / "shared" / "poc.py").write_text("STORED_POC = 1\n")
    (frozen / "seed.json").write_text(json.dumps(
        {"cve": {"location": {"reach_via": ["config_ingest.parse_config"]}}}))
    return root


@pytest.mark.slow
def test_a_transitive_seed_over_its_stored_closure(tmp_path, monkeypatch):
    """The transitive flow for real: the closure is staged as `--reuse-app` stages it, the
    session image is built over V's image for that closure (M installed, V's code gone), the
    lock's modules include M's, and V judges the agent's poc.py over the closure. The agent
    is a stand-in that writes the fixture's PoC, so no model is called."""
    from vexds.build import run as R
    monkeypatch.setattr(R, "SEEDS_DIR", FIXTURES / "seeds")
    reuse = _stored_closure(tmp_path / "rebuild")
    seen = {}

    class StandIn:
        model, pin = "warmup", None

        def __init__(self, work):
            self.work = work

        def run(self, try_no, prompt):
            seen["files"] = {p.relative_to(self.work).as_posix(): p.read_text(errors="replace")
                             for p in self.work.rglob("*") if p.is_file()}
            seen["prompt"] = prompt
            (self.work / B.POC).write_text((T_APP / "poc.py").read_text())
            return B.Session(try_no, session_id="ses_standin")

    def factory(sandbox, out_dir, names):
        image = B.ensure_baseline_image(sandbox.docker_image, "warmup")
        probe = ("for p in " + " ".join(B.V_PATHS) + "; do test ! -e $p || { echo LEFT $p; exit 1; }; done; "
                 "python -c 'import config_ingest, yaml; print(\"M\", yaml.__version__)'")
        r = subprocess.run(["docker", "run", "--rm", "--user", host_user(), "-e", f"HOME={B.AGENT_HOME}",
                            "--entrypoint", "sh", image, "-c", probe],
                           capture_output=True, text=True, timeout=300)
        assert r.returncode == 0 and "M 5.3.1" in r.stdout, r.stdout + r.stderr
        mods = B.lock_modules(sandbox.docker_image, names)
        assert {"yaml", "config_ingest"} <= mods
        seen["names"] = names
        return StandIn(out_dir / "work"), mods

    o = B.run_seed_poc_only(T_SEED_ID, tmp_path / "out", reuse, model="warmup", tries=1,
                            runner_factory=factory)
    assert o.status == "admitted", o.detail
    assert "config-ingest" in seen["names"]
    assert "app.py" in seen["files"] and "config_ingest/__init__.py" in seen["files"]
    assert "STORED_POC" not in "".join(seen["files"].values()) + seen["prompt"]
    out = tmp_path / "out" / T_SEED_ID
    assert (out / "D" / "synth" / "sample.json").is_file()
    assert (out / "shared" / "poc.py").read_text() == (T_APP / "poc.py").read_text()
    assert json.loads((out / "metrics.json").read_text())["generator"] == B.GENERATOR
