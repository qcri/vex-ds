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
    got = R.resolve(PURL, VERSION, "yaml.load")
    assert got["found"] is False and got["probe_failed"] is True    # not "the name is absent"
    assert R.public_api(PURL, VERSION) is None                       # not "the API is empty"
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
    assert cmd[cmd.index("--cap-drop") + 1] == "ALL"
    assert cmd[cmd.index("--security-opt") + 1] == "no-new-privileges"
    assert cmd[cmd.index("--memory") + 1] == "2g" and cmd[cmd.index("--pids-limit") + 1] == "256"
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

    def build(purl, version, extra_reqs=None):
        builds.append(purl)
        raise RuntimeError("pip could not find the version")

    monkeypatch.setattr(R, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(R, "_docker_ok", True)
    monkeypatch.setattr(R, "_images", {})
    monkeypatch.setattr(R, "ensure_cve_image", build)
    got = R.resolve(PURL, VERSION, "yaml.load")
    assert got["probe_failed"] and "image for pyyaml==5.3.1 failed" in got["error"]
    assert R.public_api(PURL, VERSION) is None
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


# ------------------------------------------------------------------ PR #32 review (Jawed)

def test_a_probe_that_ran_and_found_nothing_is_not_a_failure(fake, monkeypatch):
    monkeypatch.setattr(R, "_run_in_container",
                        lambda image, script, args, timeout: '{"found": false, "roots": ["yaml"]}\n')
    got = R.resolve(PURL, VERSION, "yaml.nope")
    assert got["found"] is False and "probe_failed" not in got


@pytest.mark.parametrize("reply, probe", [("[1, 2]", "resolve"), ('{"a": 1}', "public_api"), ("42", "resolve")])
def test_a_reply_of_the_wrong_shape_is_a_failed_probe(fake, monkeypatch, reply, probe):
    monkeypatch.setattr(R, "_run_in_container", lambda image, script, args, timeout: reply + "\n")
    if probe == "resolve":
        assert R.resolve(PURL, VERSION, "yaml.load")["probe_failed"] is True
    else:
        assert R.public_api(PURL, VERSION) is None
    assert not list(R.CACHE.rglob("*.json"))


def test_oversized_output_is_refused(monkeypatch):
    big = "x" * (R.MAX_OUTPUT + 1)
    monkeypatch.setattr(R.subprocess, "run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout=big, stderr=""))
    with pytest.raises(R.ResolveError, match="too large"):
        R._run_in_container("img:test", "", (), 5)


def test_changing_a_probe_script_changes_its_cache_entry():
    a = R._cache_file(PURL, VERSION, "resolve", "print(1)", ("yaml.load",))
    b = R._cache_file(PURL, VERSION, "resolve", "print(2)", ("yaml.load",))
    assert a != b and a.parent == b.parent


@pytest.mark.parametrize("purl, version", [
    ("pkg:pypi/--index-url=http://evil", "1.0"),
    ("pkg:pypi/--index-url=evil.example", "1.0"),
    ("npm/pyyaml", "1.0"),
    ("pkg:pypi/pyyaml", "5.3.1 --index-url=http://evil"),
    ("pkg:pypi/py yaml", "1.0"),
    ("pkg:pypi/pyyaml", "5.3.1\n"),                     # fullmatch: no trailing newline
    ("pkg:pypi/pyyaml\n", "5.3.1"),
])
def test_names_from_advisories_are_validated_before_a_build(monkeypatch, tmp_path, purl, version):
    monkeypatch.setattr(R, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(R, "_docker_ok", True)
    monkeypatch.setattr(R, "ensure_cve_image", lambda *a, **k: pytest.fail("built an image"))
    got = R.resolve(purl, version, "x.y")
    assert got["probe_failed"] and "refusing to build" in got["error"]


def test_a_failed_probe_is_a_gap_in_the_harvest_not_a_fact(monkeypatch, tmp_path):
    """The legacy draft must not say "Does NOT resolve" when the check never ran."""
    from test_harvest import CVE, RESPONSES  # noqa: F401  (the offline advisory fixture)

    from vexds.harvest import emit_legacy, fixcommit, sources
    from vexds.harvest.facts import harvest
    import test_harvest as th
    monkeypatch.setattr(sources, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(sources, "_get_json", lambda url, headers=None: th.RESPONSES.get(url))
    monkeypatch.setattr(sources, "_get", lambda url, headers=None: (404, None))
    monkeypatch.setattr(fixcommit, "_fetch_text",
                        lambda url: th.PATCH if url.endswith("abcdef1234567.patch") else None)
    monkeypatch.setattr(R, "public_api", lambda purl, version: None)
    monkeypatch.setattr(R, "resolve", lambda purl, version, name: {
        "found": False, "probe_failed": True, "error": "image for demolib==1.1.0 failed"})
    h = harvest(th.CVE, use_cache=False, resolve=True)
    assert any("resolver probe failed" in g for g in h.gaps)
    assert len(h.resolve_failed) == 2
    path, ok, detail, flags = emit_legacy.write(h, tmp_path / "legacy")
    text = path.read_text()
    assert "Could NOT be checked" in text and "Does NOT resolve" not in text


# ------------------------------------------------------------------ PR #32 review (Jawed, 2026-10-13)

def test_a_crashed_probe_is_a_failure_even_with_output(monkeypatch):
    def oom(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 137, stdout="{}\n", stderr="Killed")
    monkeypatch.setattr(R.subprocess, "run", oom)
    with pytest.raises(R.ResolveError, match="exited 137"):
        R._run_in_container("img:test", "", (), 5)


@pytest.mark.parametrize("probe, reply", [
    ("resolve", '{"found": "yes"}'),
    ("resolve", '{"found": true, "module": 5, "qualname": "load"}'),
    ("resolve", '{"found": true, "module": "yaml\\nx", "qualname": "load"}'),
    ("public_api", '["load", 3]'),
    ("public_api", '["a b"]'),
])
def test_a_reply_with_unexpected_fields_is_a_failed_probe(fake, monkeypatch, probe, reply):
    monkeypatch.setattr(R, "_run_in_container", lambda image, script, args, timeout: reply + "\n")
    if probe == "resolve":
        got = R.resolve(PURL, VERSION, "yaml.load")
        assert got["probe_failed"] and "unexpected shape" in got["error"]
    else:
        assert R.public_api(PURL, VERSION) is None
    assert not list(R.CACHE.rglob("*.json"))


def test_a_malformed_cached_result_is_run_again(fake):
    cf = R._cache_file(PURL, VERSION, "resolve", R._RESOLVE, ("yaml.load", "pyyaml"))
    cf.parent.mkdir(parents=True, exist_ok=True)
    cf.write_text('{"found": true, "module": 5}')
    assert R.resolve(PURL, VERSION, "yaml.load")["module"] == "yaml"      # the fake container's answer
    assert ("img:test", "resolve", ("yaml.load", "pyyaml")) in fake


def test_no_cache_reruns_the_probes_and_resets(fake, monkeypatch):
    """#32 review: `--no-cache` bypassed every harvester cache but this one."""
    R.resolve(PURL, VERSION, "yaml.load")
    assert len(fake) == 1
    R.resolve(PURL, VERSION, "yaml.load")
    assert len(fake) == 1                                    # cached
    from vexds.harvest import facts
    seen = []
    monkeypatch.setattr(facts, "_harvest", lambda *a: seen.append(R.BYPASS_CACHE) or
                        R.resolve(PURL, VERSION, "yaml.load"))
    facts.harvest("CVE-2099-0001", use_cache=False)
    assert seen == [True] and len(fake) == 2                 # run again under --no-cache
    assert R.BYPASS_CACHE is False                           # and reset afterwards
    facts.harvest("CVE-2099-0001", use_cache=True)
    assert len(fake) == 2
