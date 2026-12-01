"""`vexds synth` (build/synth_cmd.py): one target, written to disk. The model
call is replaced by a canned response, so this runs offline."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vexds.build import synth, synth_cmd

REPO = Path(__file__).resolve().parents[2]
SEED = REPO / "datasets/paper10-direct/spec/seeds/pyyaml-cve-2020-14343"


@pytest.fixture
def canned(monkeypatch):
    seen = {}

    def fake(messages, model, max_tokens=synth.APP_MAX_TOKENS):
        seen["messages"] = messages
        return seen["response"], "openai", "test-model", 5, 3

    monkeypatch.setattr(synth, "_chat", fake)
    return seen


def test_app_target_writes_code_and_provenance(tmp_path, canned):
    canned["response"] = json.dumps({"app_py": "import yaml\n"})
    synth_cmd.main(["--seed", str(SEED), "--target", "app", "--out", str(tmp_path)])
    assert (tmp_path / "code" / "app.py").read_text() == "import yaml\n"
    summary = json.loads((tmp_path / "synth.app.json").read_text())
    app = summary["provenance"]["app"]
    from vexds.build.synth import PROMPT_VERSIONS, TARGET_APP
    assert (app["prompt_id"], app["model"], app["version"]) == (
        "rho_app_v1", "test-model", PROMPT_VERSIONS[TARGET_APP])
    assert len(app["prompt_sha"]) == 16 and "temperature" in app


def test_poc_target_reads_the_app_and_writes_poc_py(tmp_path, canned):
    app = tmp_path / "app"
    app.mkdir()
    (app / "app.py").write_text("# THE-APP\n")
    canned["response"] = json.dumps({"poc_py": "print(1)\n"})
    out = tmp_path / "out"
    synth_cmd.main(["--seed", str(SEED), "--target", "poc", "--app-from", str(app),
                    "--out", str(out)])
    assert (out / "poc.py").read_text() == "print(1)\n"
    assert "THE-APP" in "\n".join(m["content"] for m in canned["messages"])


def test_app_from_accepts_a_built_dataset_seed_folder(tmp_path):
    code = tmp_path / "synth" / "code"
    code.mkdir(parents=True)
    (code / "app.py").write_text("x\n")
    assert synth_cmd.resolve_app_dir(tmp_path) == code


def test_app_from_accepts_a_store_layout_seed_folder(tmp_path):
    code = tmp_path / "D" / "synth" / "code"
    code.mkdir(parents=True)
    (code / "app.py").write_text("x\n")
    assert synth_cmd.resolve_app_dir(tmp_path) == code


def test_app_from_without_an_app_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        synth_cmd.resolve_app_dir(tmp_path)


def test_poc_target_requires_app_from(tmp_path):
    with pytest.raises(SystemExit):
        synth_cmd.main(["--seed", str(SEED), "--target", "poc", "--out", str(tmp_path)])


def test_app_target_rejects_app_from(tmp_path):
    with pytest.raises(SystemExit):
        synth_cmd.main(["--seed", str(SEED), "--target", "app", "--app-from", str(tmp_path),
                        "--out", str(tmp_path / "o")])


def test_the_command_is_registered():
    from vexds.cli.commands import COMMANDS
    assert any(name == "synth" for name, _t, _h in COMMANDS[None])
