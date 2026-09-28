"""Tests for run_rq1 --reuse-app: re-staging a frozen LLM-synthesized
transitive closure instead of calling the model.

All tests are PURE PYTHON (open_sandbox/verify are stubbed), so they run under
the default `make test`. They cover:

  * the frozen closure is copied into the new run's out_dir and the seed is
    retargeted at the COPY (never at the frozen dataset);
  * synth provenance (model / prompt id) carries over from the frozen dataset,
    with zero token counts (no new LLM call);
  * admission is NOT inherited -- a closure that fails the current gate yields
    synth=None and leaves the seed unchanged;
  * a missing frozen closure fails loudly;
  * run_seed refuses --reuse-app into the same dataset dir.
"""

from __future__ import annotations

import json
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]

from vexds.build import run as run_rq1  # noqa: E402

run_rq1.SEEDS_DIR = HERE.parent / "fixtures" / "seeds"

SEED_ID = "pyyaml-cve-2020-14343-transitive"


def _make_frozen(root: Path, seed_id: str = SEED_ID) -> Path:
    """Lay out a minimal frozen dataset: <root>/<seed>/synth/{code/, sample.json}
    + shared/{poc.txt, requirements.lock}."""
    code = root / seed_id / "synth" / "code"
    (code / "config_ingest").mkdir(parents=True)
    (code / "app.py").write_text("import config_ingest\n")
    (code / "config_ingest" / "__init__.py").write_text(
        "import yaml\n\ndef parse_config(raw):\n"
        "    return yaml.load(raw, Loader=yaml.Loader)\n")
    shared = root / seed_id / "shared"
    shared.mkdir()
    (shared / "poc.txt").write_text("frozen-poc-payload")
    (shared / "requirements.lock").write_text("pyyaml==5.3.1\n")
    (root / seed_id / "synth" / "sample.json").write_text(json.dumps({
        "sample_id": "vexds-20260712-aaaaaa",
        "poc": {"kind": "http_request"},
        "provenance": {"synth_model": "claude-opus-4-6",
                       "synth_prompt_id": "rho_syn_transitive_v1"},
    }))
    return root / seed_id


def _stub_sandbox_and_verify(monkeypatch, tmp_path: Path, admitted: bool):
    calls = {}

    @contextmanager
    def fake_open_sandbox(purl, version, **kwargs):
        wd = tmp_path / "sandbox-workdir"
        wd.mkdir(exist_ok=True)
        calls["app_spec"] = kwargs.get("app_spec")
        yield SimpleNamespace(workdir=wd)

    def fake_verify(sandbox, seed, app_py, expect_affected):
        calls["verified_seed"] = seed
        calls["expect_affected"] = expect_affected
        return SimpleNamespace(admitted=admitted)

    monkeypatch.setattr(run_rq1, "open_sandbox", fake_open_sandbox)
    monkeypatch.setattr(run_rq1, "verify", fake_verify)
    return calls


@pytest.fixture()
def seed():
    return run_rq1.load_seed(run_rq1._seed_path(SEED_ID))


def test_reuse_stages_copy_and_threads_provenance(tmp_path, monkeypatch, seed):
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    frozen_root = tmp_path / "frozen"
    _make_frozen(frozen_root)
    out_dir = tmp_path / "v3" / SEED_ID
    out_dir.mkdir(parents=True)

    calls = _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=True)
    sr = run_rq1._stage_frozen_closure(seed, out_dir, frozen_root)

    assert sr["synth"] is not None
    assert sr["aff_verdict"].admitted is True
    # the closure was COPIED into the new run's out_dir...
    gen = out_dir / "synth" / "code"
    assert (gen / "app.py").exists()
    assert (gen / "config_ingest" / "__init__.py").exists()
    assert (out_dir / "shared" / "requirements.lock").exists()
    # ...and the seed is retargeted at the copy, not the frozen dataset
    tseed = sr["seed"]
    assert tseed.app.source == str(gen.resolve().relative_to(tmp_path)) + "/"
    assert tseed.app.lockfile == str(
        (out_dir / "shared" / "requirements.lock").resolve().relative_to(tmp_path))
    assert "frozen" not in tseed.app.source
    assert tseed.cve.exploit.canonical_payload == "frozen-poc-payload"
    # provenance carries over from the frozen dataset; no new tokens
    assert sr["synth"].model == "claude-opus-4-6"
    assert sr["synth"].prompt_id == "rho_syn_transitive_v1"
    assert sr["synth"].poc_kind == "http_request"
    assert sr["synth"].prompt_tokens == 0
    assert sr["synth"].completion_tokens == 0
    # the re-verify ran against the retargeted seed under the current gate
    assert calls["expect_affected"] is True
    assert calls["verified_seed"] is tseed
    rec = sr["attempts"][0]
    assert rec["admitted"] is True
    assert rec["reused_from"] == str(frozen_root / SEED_ID / "synth" / "code")


def test_reuse_does_not_inherit_admission(tmp_path, monkeypatch, seed):
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    frozen_root = tmp_path / "frozen"
    _make_frozen(frozen_root)
    out_dir = tmp_path / "v3" / SEED_ID
    out_dir.mkdir(parents=True)

    _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=False)
    sr = run_rq1._stage_frozen_closure(seed, out_dir, frozen_root)

    assert sr["synth"] is None
    assert sr["aff_verdict"] is None
    assert sr["seed"] is seed          # unchanged: seed needs a real re-synth
    assert sr["attempts"][0]["admitted"] is False
    # the unadmitted copy does not linger as if it were a synth program
    assert not (out_dir / "synth").exists()


def test_reuse_missing_closure_fails_loudly(tmp_path, monkeypatch, seed):
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    out_dir = tmp_path / "v3" / SEED_ID
    out_dir.mkdir(parents=True)
    with pytest.raises(FileNotFoundError, match="no frozen closure"):
        run_rq1._stage_frozen_closure(seed, out_dir, tmp_path / "empty-dataset")


def test_run_seed_refuses_in_place_reuse(tmp_path):
    frozen_root = tmp_path / "frozen"
    _make_frozen(frozen_root)
    with pytest.raises(ValueError, match="same dataset"):
        run_rq1.run_seed(SEED_ID, frozen_root, budget=1, cost_in=0, cost_out=0,
                         reuse_from=frozen_root)


def test_frozen_provenance_falls_back_to_placeholders(tmp_path):
    (tmp_path / SEED_ID).mkdir()
    prov = run_rq1._frozen_provenance(tmp_path, SEED_ID)
    assert prov["model"] == "frozen-reuse"
    assert prov["prompt_id"] == "frozen-reuse"
    assert prov["poc_kind"] is None
