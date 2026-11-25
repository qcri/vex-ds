"""OWASP SBOM-VEX against an OpenAI-compatible server it talks to directly (the local vLLM of the
nat3 Gemma entries), next to the Claude entry that goes through a LiteLLM proxy."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from vexds.evaluate.generators.base import ScoreResult, make_runner
from vexds.evaluate.generators.owasp_sbomvex import runner as owasp
from vexds.evaluate.generators.registry import load_generator, load_registry

GEMMA = "owasp-sbomvex-gemma4-26b-a4b"
CLAUDE = "owasp-sbomvex-claude-opus-4-6"


def test_the_gemma_entry_points_at_the_nat3_vllm_server():
    gemma, nat3 = load_generator(GEMMA), load_generator("nat3-cisa-gemma4-26b-a4b")
    assert gemma.raw["docker_network"] == nat3.raw["docker_network"]
    assert gemma.raw["llm"]["base_url"] == nat3.raw["llm"]["base_url"]
    assert gemma.raw["provenance"]["weights"] == nat3.raw["provenance"]["weights"]
    assert gemma.generator_model == nat3.generator_model
    keys = [(s.generator, s.generator_model, s.generator_version) for s in load_registry().values()]
    assert len(keys) == len(set(keys))


def test_direct_mode_needs_no_proxy_and_no_secret(tmp_path, monkeypatch):
    for name in owasp.FOUNDRY_SECRETS:
        monkeypatch.delenv(name, raising=False)
    r = make_runner(load_generator(GEMMA), tmp_path)
    assert r.base_url == "http://vexds-vllm:8000/v1" and r.network == "vexds-llm"
    assert r.model == "gemma-4-26b-a4b-it"
    env = r.build_env()
    assert env["OPENAI_API_KEY"] == "EMPTY"
    assert not any(k in env for k in ("LITELLM_MASTER_KEY", "FOUNDRY_ANTHROPIC_BASE"))


def test_the_claude_entry_still_goes_through_the_proxy(tmp_path):
    r = make_runner(load_generator(CLAUDE), tmp_path)
    assert r.base_url is None and r.proxy_image
    assert r.build_env()["OPENAI_API_KEY"] == r.proxy_key


def _calls(monkeypatch):
    calls = []

    def fake_run(argv, **kw):
        calls.append(list(argv))
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls


def test_direct_mode_starts_and_stops_no_proxy(tmp_path, monkeypatch):
    r = make_runner(load_generator(GEMMA), tmp_path)
    calls = _calls(monkeypatch)
    r.setup()
    r.teardown()
    assert calls == []


def test_direct_mode_runs_the_tool_on_the_server_network_with_its_url(tmp_path, monkeypatch):
    r = make_runner(load_generator(GEMMA), tmp_path)
    work = tmp_path / "view"
    work.mkdir()
    (work / "requirements.txt").write_text("pyyaml==5.3.1\n")
    monkeypatch.setattr(owasp, "tool_view", lambda *a, **k: work)
    calls = _calls(monkeypatch)
    res = r.score({"sample_id": "s1", "cve_id": "CVE-2020-14343"},
                  SimpleNamespace(stage_dir=tmp_path))
    assert isinstance(res, ScoreResult)
    argv = next(c for c in calls if c[:2] == ["docker", "run"])
    assert argv[argv.index("--network") + 1] == "vexds-llm"
    assert "VLLM_BASE_URL=http://vexds-vllm:8000/v1" in argv
    assert "LLM_MODEL=gemma-4-26b-a4b-it" in argv


@pytest.mark.parametrize("present", [True, False])
def test_direct_mode_preflight_wants_the_server_network(tmp_path, monkeypatch, present):
    r = make_runner(load_generator(GEMMA), tmp_path)
    monkeypatch.setattr(owasp, "require_docker", lambda name: None)
    monkeypatch.setattr(owasp, "image_present", lambda img: True)
    monkeypatch.setattr(subprocess, "run",
                        lambda argv, **kw: SimpleNamespace(returncode=0 if present else 1))
    if present:
        r.preflight()
    else:
        with pytest.raises(SystemExit, match="vexds-llm"):
            r.preflight()
