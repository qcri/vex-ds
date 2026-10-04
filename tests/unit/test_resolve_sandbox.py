"""The harvester's resolver runs its probes in the Docker sandbox (#28).

Offline: a fake container runner stands in for Docker. The `slow` test at the
end resolves a real symbol in the per-CVE image.
"""

from __future__ import annotations

import json
import subprocess

import pytest

from vexds.harvest import resolve as R
from vexds.sandbox.docker import docker_available

PURL, VERSION = "pkg:pypi/pyyaml", "5.3.1"


@pytest.fixture
def fake(monkeypatch, tmp_path):
    """No Docker: `_image` returns a tag, `_run_in_container` records its calls."""
    calls: list[tuple] = []
    replies = {"resolve": {"found": True, "module": "yaml", "qualname": "load"},
               "public_api": ["load", "safe_load"],
               "shape": {"ok": True, "is_coroutine": False, "is_class": False,
                         "params": [{"name": "stream", "kind": "positional_or_keyword", "required": True}]}}

    def run(image, script, args, timeout):
        probe = {R._RESOLVE: "resolve", R._PUBLIC_API: "public_api", R._SHAPE: "shape"}[script]
        calls.append((image, probe, args))
        return "import noise\n" + json.dumps(replies[probe]) + "\n"

    monkeypatch.setattr(R, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(R, "_image", lambda purl, version: "img:test")
    monkeypatch.setattr(R, "_run_in_container", run)
    return calls


def test_probes_run_in_the_image_and_parse_the_last_line(fake):
    assert R.resolve(PURL, VERSION, "yaml.load")["module"] == "yaml"
    assert R.public_api(PURL, VERSION) == ["load", "safe_load"]
    assert R.signature(PURL, VERSION, "yaml.load") == "load(stream)"
    assert {c[0] for c in fake} == {"img:test"}
    assert ("img:test", "resolve", ("yaml.load", "pyyaml")) in fake


def test_every_probe_result_is_cached(fake):
    for _ in range(2):
        R.resolve(PURL, VERSION, "yaml.load")
        R.public_api(PURL, VERSION)
        R.signature(PURL, VERSION, "yaml.load")
    assert sorted(c[1] for c in fake) == ["public_api", "resolve", "shape"]
    R.resolve(PURL, VERSION, "yaml.safe_load")          # another name is another entry
    assert len(fake) == 4


def test_a_failed_probe_is_reported_and_not_cached(fake, monkeypatch):
    def boom(image, script, args, timeout):
        raise subprocess.TimeoutExpired("docker", timeout)
    monkeypatch.setattr(R, "_run_in_container", boom)
    assert R.resolve(PURL, VERSION, "yaml.load")["found"] is False
    assert R.public_api(PURL, VERSION) == []
    assert not list(R.CACHE.rglob("*.json"))


def test_the_container_is_locked_down(monkeypatch):
    seen = {}

    def run(cmd, **kw):
        seen["cmd"], seen["input"] = cmd, kw.get("input")
        return subprocess.CompletedProcess(cmd, 0, stdout="{}\n", stderr="")

    monkeypatch.setattr(R.subprocess, "run", run)
    R._run_in_container("img:test", "print('{}')", ("a",), 5)
    cmd = seen["cmd"]
    assert cmd[cmd.index("--network") + 1] == "none"
    assert cmd[cmd.index("--user") + 1] == R.PROBE_USER
    assert "--read-only" in cmd and "-v" not in cmd and "--volume" not in cmd
    assert cmd[-4:] == ["img:test", "python", "-", "a"]   # the script goes in on stdin
    assert seen["input"] == "print('{}')"


def test_a_timed_out_container_is_removed(monkeypatch):
    cmds = []

    def run(cmd, **kw):
        cmds.append(cmd)
        if cmd[1] == "run":
            raise subprocess.TimeoutExpired(cmd, kw["timeout"])
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(R.subprocess, "run", run)
    with pytest.raises(subprocess.TimeoutExpired):
        R._run_in_container("img:test", "", (), 1)
    name = cmds[0][cmds[0].index("--name") + 1]
    assert cmds[1] == ["docker", "rm", "-f", name]


def test_no_docker_fails_clearly_with_no_host_fallback(monkeypatch, tmp_path):
    monkeypatch.setattr(R, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(R, "_docker_ok", False)
    monkeypatch.setattr(R, "docker_available", lambda: False)
    for call in (lambda: R.resolve(PURL, VERSION, "yaml.load"),
                 lambda: R.public_api(PURL, VERSION),
                 lambda: R.signature(PURL, VERSION, "yaml.load")):
        with pytest.raises(R.SandboxUnavailable, match="will not install it on the host"):
            call()


def test_harvest_resolve_without_docker_exits_before_any_fetch(monkeypatch, tmp_path, capsys):
    from vexds.harvest import cli
    monkeypatch.setattr(R, "_docker_ok", False)
    monkeypatch.setattr(R, "docker_available", lambda: False)
    monkeypatch.setattr(cli, "harvest", lambda *a, **k: pytest.fail("harvest ran"))
    with pytest.raises(SystemExit) as e:
        cli.harvest_main(["CVE-2020-14343", "--out", str(tmp_path), "--resolve"])
    assert e.value.code == 2 and "Docker is unavailable" in capsys.readouterr().err


def test_a_failed_image_build_is_not_retried(monkeypatch, tmp_path):
    builds = []

    def build(purl, version):
        builds.append(purl)
        raise RuntimeError("pip could not find the version")

    monkeypatch.setattr(R, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(R, "_docker_ok", True)
    monkeypatch.setattr(R, "_images", {})
    monkeypatch.setattr(R, "ensure_cve_image", build)
    assert "image for pyyaml==5.3.1 failed" in R.resolve(PURL, VERSION, "yaml.load")["error"]
    assert R.public_api(PURL, VERSION) == []
    assert len(builds) == 1


@pytest.mark.slow
def test_resolves_a_real_symbol_in_the_container(monkeypatch, tmp_path):
    if not docker_available():
        pytest.skip("Docker-only sandbox; docker not available")
    monkeypatch.setattr(R, "CACHE", tmp_path / "cache")
    info = R.resolve(PURL, VERSION, "yaml.load")
    assert info["found"] and info["module"] == "yaml" and info["qualname"] == "load"
    assert info["file"].startswith("/usr/")              # a container path, not a host venv
    assert "load" in R.public_api(PURL, VERSION)
    assert R.signature(PURL, VERSION, "yaml.load") == "load(stream)"
