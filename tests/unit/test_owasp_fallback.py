"""OWASP SBOM-VEX: a rule-based fallback VEX is scored as the tool's answer (marked), and
VEXDS_OWASP_REUSE=1 re-reads runs already made instead of running the tool (Jawed, 2026-11-25)."""

from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

import pytest

from vexds.evaluate.generators.base import make_runner
from vexds.evaluate.generators.owasp_sbomvex import runner as owasp
from vexds.evaluate.generators.registry import load_generator

GEN = "owasp-sbomvex-gemma4-26b-a4b"
CVE = "CVE-2020-14343"
SYNTH = "[Zone 3] Synthesizing CycloneDX 1.6 VEX verdicts from collected OSV/NVD/EPSS ..."
NOTICE = "[Zone 3 | LLM Endpoint Notice] Workflow halted on agent error/timeout: boom"
OK = "[Zone 3 | LLM05 Validator] CycloneDX 1.6 VEX output schema validated successfully."
VEX = {"vulnerabilities": [{"id": CVE, "analysis": {
    "state": "not_affected", "justification": "vulnerable_code_not_in_execute_path"}}]}


@pytest.fixture
def runner(tmp_path, monkeypatch):
    monkeypatch.setattr(owasp, "target_ids", lambda cve, vex: {cve})
    r = make_runner(load_generator(GEN), tmp_path)
    work = tmp_path / "view"
    work.mkdir()
    (work / "requirements.txt").write_text("pyyaml==5.3.1\n")
    monkeypatch.setattr(owasp, "tool_view", lambda *a, **k: work)
    return r


def _score(r, monkeypatch, log, vex=VEX):
    """Score sample s1 with a fake tool run that prints `log` and writes `vex` (None: no VEX)."""
    out = r.run_dir / "s1" / "io" / "out.vex.json"
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        if vex is not None:
            out.write_text(json.dumps(vex))
        return SimpleNamespace(returncode=0, stdout=log, stderr="")
    monkeypatch.setattr(subprocess, "run", fake_run)
    return r.score({"sample_id": "s1", "cve_id": CVE}, SimpleNamespace(stage_dir=r.dataset)), calls


def test_a_fallback_vex_is_scored_and_marked(runner, monkeypatch):
    res, _ = _score(runner, monkeypatch, f"{NOTICE}\n{SYNTH}\n")
    assert res.rc == 0
    assert (res.mapped_status, res.mapped_justification) == ("not_affected", "vulnerable_code_not_in_execute_path")
    assert res.raw_blob["fallback"].startswith("Synthesizing")


def test_a_failed_attempt_then_a_valid_one_is_no_fallback(runner, monkeypatch):
    # the patched tool retries after an agent error; the second attempt's VEX is the LLM's
    res, _ = _score(runner, monkeypatch, f"{NOTICE}\n{OK}\n")
    assert res.rc == 0 and "fallback" not in res.raw_blob


def test_no_vex_written_is_still_a_failed_run(runner, monkeypatch):
    res, _ = _score(runner, monkeypatch, f"{SYNTH}\n", vex=None)
    assert res.mapped_status is None and res.rc != 0


def test_reuse_reads_the_stored_run_and_runs_nothing(runner, monkeypatch):
    sdir = runner.run_dir / "s1"
    (sdir / "io").mkdir(parents=True)
    (sdir / "owasp.log").write_text(f"{SYNTH}\n")
    (sdir / "io" / "out.vex.json").write_text(json.dumps(VEX))
    (sdir / "io" / "sbom.json").write_text(json.dumps({"components": [{"name": "pyyaml"}]}))
    monkeypatch.setattr(runner, "reuse", True)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("the tool was run"))
    monkeypatch.setattr(owasp, "tool_view", lambda *a, **k: pytest.fail("the view was staged"))
    res = runner.score({"sample_id": "s1", "cve_id": CVE}, SimpleNamespace(stage_dir=runner.dataset))
    assert res.rc == 0 and res.mapped_status == "not_affected"
    assert res.raw_blob["reused"] is True and res.raw_blob["fallback"].startswith("Synthesizing")
    assert res.raw_blob["sbom_components"] == 1


def test_reuse_without_a_stored_run_fails_and_runs_nothing(runner, monkeypatch):
    monkeypatch.setattr(runner, "reuse", True)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("the tool was run"))
    res = runner.score({"sample_id": "s2", "cve_id": CVE}, SimpleNamespace(stage_dir=runner.dataset))
    assert res.rc == 6 and res.mapped_status is None and "no stored run" in res.raw_blob["error"]


def test_reuse_needs_no_tool_docker_or_server(tmp_path, monkeypatch):
    monkeypatch.setenv("VEXDS_OWASP_REUSE", "1")
    r = make_runner(load_generator(GEN), tmp_path)
    monkeypatch.setattr(owasp, "require_docker", lambda name: pytest.fail("docker checked"))
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("something was run"))
    r.preflight()
