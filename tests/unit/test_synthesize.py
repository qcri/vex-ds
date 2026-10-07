"""synthesize(): one model call, one target (build/synth.py).

The model call is replaced by canned responses, so these run offline. They pin
what the pipeline relies on: what a usable response looks like, what is rejected
as a failed attempt, and what provenance each target carries.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from vexds.build import synth
from vexds.build.synth import (
    PROMPT_IDS, SynthResult, TargetProvenance, read_app_dir, synthesize)
from vexds.spec.models import Seed

REPO = Path(__file__).resolve().parents[2]
SEEDS = REPO / "datasets"


def _seed(rel: str) -> Seed:
    return Seed.model_validate(yaml.safe_load((SEEDS / rel).read_text()))


DIRECT = "paper10-direct/spec/seeds/pyyaml_cve_2020_14343.yaml"
TRANSITIVE = "paper10/spec/seeds/banks_cve_2026_44209_transitive.yaml"
CLI = REPO / "tests/fixtures/seeds/pyyaml_cli_stdin_cve_2020_14343.yaml"


def _canned(monkeypatch, payload):
    """Replace the model call with a canned response; records the messages."""
    seen = {}

    def fake(messages, model):
        seen["messages"] = messages
        raw = payload if isinstance(payload, str) else json.dumps(payload)
        return raw, "openai", model or "test-model", 11, 7

    monkeypatch.setattr(synth, "_chat", fake)
    return seen


def test_app_target_returns_app_files_and_its_own_provenance(monkeypatch):
    _canned(monkeypatch, {"app_py": "import yaml\n"})
    r = synthesize(_seed(DIRECT), "app")
    assert r.app_files == {"app.py": "import yaml\n"} and r.app_py == "import yaml\n"
    assert r.poc_py is None and r.targets == frozenset({"app"})
    tp = r.per_target["app"]
    assert tp.prompt_id == PROMPT_IDS["app"] == "rho_app_v1"
    assert (tp.model, tp.backend, tp.prompt_tokens, tp.completion_tokens) == (
        "test-model", "openai", 11, 7)
    assert r.provenance() == {"app": {"prompt_id": "rho_app_v1", "model": "test-model"}}


def test_transitive_app_needs_a_wrapper(monkeypatch):
    _canned(monkeypatch, {"app_py": "x = 1\n"})
    with pytest.raises(ValueError, match="wrapper_files"):
        synthesize(_seed(TRANSITIVE), "app")


def test_transitive_app_collects_wrapper_files(monkeypatch):
    _canned(monkeypatch, {"app_py": "x = 1\n",
                          "wrapper_files": {"/prompt_service/__init__.py": "y = 2\n"}})
    r = synthesize(_seed(TRANSITIVE), "app")
    assert set(r.app_files) == {"app.py", "prompt_service/__init__.py"}


@pytest.mark.parametrize("name", [
    "../escape.py", "pkg/../../escape.py", "/../escape.py", "pkg//x.py", "",
    "..\\escape.py", "C:/escape.py",
])
def test_a_wrapper_file_name_cannot_leave_the_app_dir(monkeypatch, name):
    """PR #33 review: the names come from the model and are written on the host."""
    _canned(monkeypatch, {"app_py": "x = 1\n", "wrapper_files": {name: "y = 2\n"}})
    with pytest.raises(ValueError, match="unsafe file name"):
        synthesize(_seed(TRANSITIVE), "app")


@pytest.mark.parametrize("name,kept", [
    ("pkg/__init__.py", "pkg/__init__.py"), ("/pkg/a.py", "pkg/a.py"), ("./pkg/b.py", "pkg/b.py"),
])
def test_safe_relpath_keeps_ordinary_names(name, kept):
    assert synth.safe_relpath(name) == kept


def test_a_wrapper_may_not_redefine_app_py(monkeypatch):
    _canned(monkeypatch, {"app_py": "x = 1\n", "wrapper_files": {"app.py": "z = 3\n"}})
    with pytest.raises(ValueError, match="app.py"):
        synthesize(_seed(TRANSITIVE), "app")


@pytest.mark.parametrize("bad", [{"app_py": "def (:\n"}, {"app_py": ""}, {}])
def test_an_unusable_app_is_a_failed_attempt(monkeypatch, bad):
    _canned(monkeypatch, bad)
    with pytest.raises(ValueError):
        synthesize(_seed(DIRECT), "app")


def test_poc_target_reads_the_given_app_and_returns_a_script(monkeypatch):
    seen = _canned(monkeypatch, {"poc_py": "print('hi')\n"})
    app = SynthResult(app_files={"app.py": "# THE-APP-SOURCE\n"})
    r = synthesize(_seed(DIRECT), "poc", given=app)
    assert r.poc_py == "print('hi')\n" and r.poc_kind == "script"
    assert r.app_files is None and r.targets == frozenset({"poc"})
    assert r.per_target["poc"].prompt_id == "rho_poc_v1"
    assert "THE-APP-SOURCE" in "\n".join(m["content"] for m in seen["messages"])


def test_poc_target_without_an_app_is_refused(monkeypatch):
    _canned(monkeypatch, {"poc_py": "x = 1\n"})
    with pytest.raises(ValueError, match="given"):
        synthesize(_seed(DIRECT), "poc")


def test_poc_must_be_python(monkeypatch):
    _canned(monkeypatch, {"poc_py": "this is ( not python"})
    with pytest.raises(ValueError, match="poc_py"):
        synthesize(_seed(DIRECT), "poc", given={"app.py": "x = 1\n"})


def test_poc_for_a_cli_seed_gets_the_builder_role_prompt(monkeypatch):
    seen = _canned(monkeypatch, {"poc_py": "print('payload')\n"})
    seed = Seed.model_validate(yaml.safe_load(CLI.read_text()))
    r = synthesize(seed, "poc", given={"app.py": "x = 1\n"})
    assert r.poc_py == "print('payload')\n"
    text = "\n".join(m["content"] for m in seen["messages"])
    assert "YOU DO NOT REACH THE APP" in text and "PRINTS the exploit payload" in text


def test_unknown_target_is_refused():
    with pytest.raises(ValueError):
        synthesize(_seed(DIRECT), "both")


def test_with_poc_joins_app_and_poc():
    app = SynthResult(app_files={"app.py": "a\n"},
                      per_target={"app": TargetProvenance("rho_app_v1", "m1", "openai")})
    poc = SynthResult(poc_py="p\n",
                      per_target={"poc": TargetProvenance("rho_poc_v1", "m2", "azure")})
    both = app.with_poc(poc)
    assert both.app_py == "a\n" and both.poc_py == "p\n"
    assert both.targets == frozenset({"app", "poc"})
    assert both.provenance() == {"app": {"prompt_id": "rho_app_v1", "model": "m1"},
                                 "poc": {"prompt_id": "rho_poc_v1", "model": "m2"}}
    assert both.model == "m1" and both.backend == "openai"   # the DB run row: app first


def test_staged_and_reused_are_plain_markers():
    assert TargetProvenance.staged().to_sample() == {"prompt_id": "staged", "model": None}
    assert TargetProvenance.reused("ds/x").to_sample() == {
        "prompt_id": "reused", "model": None, "from": "ds/x"}


def test_read_app_dir_skips_exploit_scripts_and_build_inputs(tmp_path):
    (tmp_path / "app.py").write_text("a\n")
    (tmp_path / "poc.py").write_text("exploit\n")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("m\n")
    (tmp_path / "setup.py").write_text("build\n")
    (tmp_path / "requirements.lock").write_text("x==1\n")
    assert read_app_dir(tmp_path) == {"app.py": "a\n", "pkg/__init__.py": "m\n"}


def test_read_app_dir_needs_an_app(tmp_path):
    (tmp_path / "other.py").write_text("x\n")
    with pytest.raises(ValueError, match="app.py"):
        read_app_dir(tmp_path)
