"""Tests for run_rq1 --reuse-app: re-staging a frozen LLM-synthesized
transitive closure instead of calling the model.

All tests are PURE PYTHON (open_sandbox/verify are stubbed), so they run under
the default `make test`. They cover:

  * the frozen closure is copied into the new run's out_dir and the seed is
    retargeted at the COPY (never at the frozen dataset);
  * a target whose source kept no generation record is the `reused` marker naming
    the dataset it came from (decision 6 of wiki/decisions/2026-09-30-synth-targets.md);
    one whose source kept it carries that record, tagged `reused_from`
    (wiki/decisions/2026-12-03-carry-provenance.md); zero token counts either way;
  * the PoC is the frozen shared/poc.py (a dataset without one cannot be reused);
  * admission is NOT inherited -- a closure that fails the current gate yields
    synth=None and leaves the seed unchanged;
  * a missing frozen closure fails loudly;
  * run_seed refuses --reuse-app into the same dataset dir.
"""

from __future__ import annotations

import hashlib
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


FROZEN_POC = "print('frozen exploit')\n"


def _make_frozen(root: Path, seed_id: str = SEED_ID, poc_py: str | None = FROZEN_POC) -> Path:
    """Lay out a minimal frozen dataset: <root>/<seed>/synth/{code/, sample.json}
    + shared/{poc.py, requirements.lock}."""
    code = root / seed_id / "synth" / "code"
    (code / "config_ingest").mkdir(parents=True)
    (code / "app.py").write_text("import config_ingest\n")
    (code / "config_ingest" / "__init__.py").write_text(
        "import yaml\n\ndef parse_config(raw):\n"
        "    return yaml.load(raw, Loader=yaml.Loader)\n")
    shared = root / seed_id / "shared"
    shared.mkdir()
    if poc_py is not None:
        (shared / "poc.py").write_text(poc_py)
    (shared / "requirements.lock").write_text("pyyaml==5.3.1\n")
    (root / seed_id / "synth" / "sample.json").write_text(json.dumps({
        "sample_id": "vexds-20260712-aaaaaa",
        "poc": {"kind": "http_request"},
        "provenance": {"synth_model": "claude-opus-4-6",
                       "synth_prompt_id": "rho_syn_transitive_v1"},
    }))
    return root / seed_id


def _verdict(admitted: bool):
    """A verdict with every oracle `admitted` (a rejected one is archived with its summary)."""
    from vexds.verify.gate import VDynResult, VerdictBreakdown, VSpecResult, VStatResult
    return VerdictBreakdown(
        v_spec=VSpecResult(ok=True, detail="spec", location_calls_found=1),
        v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=1, raw={}),
        v_dyn=VDynResult(ok=admitted, location_reached=True, side_effect_observed=admitted,
                         runnable=True, server_exit_code=0, duration_s=0.1, detail="dyn", probes=[]))


def _stub_sandbox_and_verify(monkeypatch, tmp_path: Path, admitted: bool):
    calls = {}

    @contextmanager
    def fake_open_sandbox(purl, version, **kwargs):
        wd = tmp_path / "sandbox-workdir"
        wd.mkdir(exist_ok=True)
        calls["app_spec"] = kwargs.get("app_spec")
        yield SimpleNamespace(workdir=wd)

    def fake_verify(sandbox, seed, app_py, expect_affected, baseline=False):
        calls["verified_seed"] = seed
        calls["expect_affected"] = expect_affected
        calls["baseline"] = baseline
        return _verdict(admitted)

    monkeypatch.setattr(run_rq1, "open_sandbox", fake_open_sandbox)
    monkeypatch.setattr(run_rq1, "verify", fake_verify)
    return calls


@pytest.fixture()
def seed():
    return run_rq1.load_seed(run_rq1._seed_path(SEED_ID))


def test_reuse_stages_copy_and_marks_both_targets_reused(tmp_path, monkeypatch, seed):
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
    gen = out_dir / "D" / "synth" / "code"
    assert (gen / "app.py").exists()
    assert (gen / "config_ingest" / "__init__.py").exists()
    assert (out_dir / "shared" / "requirements.lock").exists()
    # ...and the seed is retargeted at the copy, not the frozen dataset
    tseed = sr["seed"]
    assert tseed.app.source == str(gen.resolve().relative_to(tmp_path)) + "/"
    assert tseed.app.lockfile == str(
        (out_dir / "shared" / "requirements.lock").resolve().relative_to(tmp_path))
    assert "frozen" not in tseed.app.source
    # the frozen PoC script came with it
    assert sr["synth"].poc_py == FROZEN_POC and sr["synth"].poc_kind == "script"
    # nothing was generated in this run: markers naming the origin, not the old model
    origin = "frozen"           # repo-relative (REPO_ROOT is tmp_path here), never a host path
    assert sr["synth"].provenance() == {
        "app": {"prompt_id": "reused", "model": None, "from": origin},
        "poc": {"prompt_id": "reused", "model": None, "from": origin},
    }
    assert sr["synth"].tokens("app") == (0, 0) and sr["synth"].tokens("poc") == (0, 0)
    # the re-verify ran against the retargeted seed under the current gate
    assert calls["expect_affected"] is True
    # admitting a candidate takes the benign baseline (recorded-only)
    assert calls["baseline"] is True
    assert calls["verified_seed"] is tseed
    rec = sr["attempts"][0]
    assert rec["admitted"] is True
    assert rec["reused_from"] == f"frozen/{SEED_ID}/synth/code"


def test_a_reuse_root_outside_the_checkout_records_only_its_name(tmp_path, monkeypatch):
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path / "repo")
    assert run_rq1._recorded_path(tmp_path / "elsewhere" / "paper10") == "paper10"
    # with the dataset as anchor, the path under it keeps the dataset name
    root = tmp_path / "elsewhere" / "paper10"
    code = root / "banks-cve-2026-44209" / "synth" / "code"
    code.mkdir(parents=True)
    assert run_rq1._recorded_path(code, root) == "paper10/banks-cve-2026-44209/synth/code"
    assert run_rq1._recorded_path(root, root) == "paper10"
    assert run_rq1._recorded_path(tmp_path / "repo" / "datasets" / "x") == "datasets/x"


def test_reuse_stages_the_frozen_script_where_v_dyn_looks(tmp_path, monkeypatch, seed):
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    frozen_root = tmp_path / "frozen"
    _make_frozen(frozen_root)
    out_dir = tmp_path / "v3" / SEED_ID
    out_dir.mkdir(parents=True)
    _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=True)

    run_rq1._stage_frozen_closure(seed, out_dir, frozen_root)

    # staged into the sandbox workdir for the re-verify
    assert (tmp_path / "sandbox-workdir" / "poc.py").read_text() == FROZEN_POC


def test_a_dataset_without_a_poc_script_cannot_be_reused(tmp_path, monkeypatch, seed):
    """A dataset built before the PoC was a script has only a payload string
    (shared/poc.txt): it has no PoC to re-fire, so it is refused loudly."""
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    frozen_root = tmp_path / "frozen"
    _make_frozen(frozen_root, poc_py=None)
    (frozen_root / SEED_ID / "shared" / "poc.txt").write_text("an old payload string")
    out_dir = tmp_path / "v3" / SEED_ID
    out_dir.mkdir(parents=True)
    with pytest.raises(FileNotFoundError, match="shared/poc.py"):
        run_rq1._stage_frozen_closure(seed, out_dir, frozen_root)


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
    # the unadmitted copy does not linger as if it were a synth program: it is in
    # D_rej, as a rejected SYNTH attempt
    assert not (out_dir / "D").exists()
    archived = out_dir / "D_rej" / "synth.attempt-0"
    assert (archived / "code" / "app.py").is_file() and (archived / "verdict.json").is_file()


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
        run_rq1.run_seed(SEED_ID, frozen_root, retry_app=1, retry_poc=1, cost_in=0,
                         cost_out=0, reuse_from=frozen_root)


# ---- a direct seed's admitted parent (#57 review, point 8) ----

DIRECT_ID = "pyyaml-cve-2020-14343"
DIRECT_APP = "import yaml\n\ndef handle(body):\n    return yaml.full_load(body)\n"


def _make_direct(root: Path) -> Path:
    code = root / DIRECT_ID / "synth" / "code"
    code.mkdir(parents=True)
    (code / "app.py").write_text(DIRECT_APP)
    (root / DIRECT_ID / "shared").mkdir()
    (root / DIRECT_ID / "shared" / "poc.py").write_text(FROZEN_POC)
    return root / DIRECT_ID


@pytest.mark.parametrize("admitted", [True, False])
def test_a_direct_parent_is_restaged_and_reverified(tmp_path, monkeypatch, admitted):
    """The parent a previous build admitted is staged as is, with its PoC, and
    verified again under the current gate: admission is not inherited."""
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(run_rq1, "baseline_state", lambda v: "ok")
    calls = _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=admitted)
    _make_direct(tmp_path / "frozen")
    seed = run_rq1.load_seed(run_rq1._seed_path(DIRECT_ID))
    with run_rq1.open_sandbox(seed.library.purl, seed.library.version) as sb:
        sr = run_rq1.reuse_affected(seed, sb, tmp_path / "frozen")
    assert (sb.workdir / "app.py").read_text() == DIRECT_APP
    assert (sb.workdir / "poc.py").read_text() == FROZEN_POC
    assert calls["expect_affected"] is True and calls["baseline"] is True
    assert sr["attempts"][0]["prompt_tokens"] == 0
    assert sr["attempts"][0]["reused_from"] == f"frozen/{DIRECT_ID}/synth/code"
    if admitted:
        assert sr["synth"].provenance() == {
            "app": {"prompt_id": "reused", "model": None, "from": "frozen"},
            "poc": {"prompt_id": "reused", "model": None, "from": "frozen"}}
    else:
        assert sr["synth"] is None


def test_a_direct_seed_without_an_admitted_parent_fails_loudly(tmp_path, monkeypatch):
    _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=True)
    seed = run_rq1.load_seed(run_rq1._seed_path(DIRECT_ID))
    with run_rq1.open_sandbox(seed.library.purl, seed.library.version) as sb:
        with pytest.raises(FileNotFoundError, match="no admitted parent"):
            run_rq1.reuse_affected(seed, sb, tmp_path / "nothing-here")


# ---- a real direct app: staged from its seed, PoC reused (rebuild 2026-11-22) ----

STAGED_APP = "import yaml\n"


def _staged_workdir(tmp_path: Path) -> SimpleNamespace:
    wd = tmp_path / "staged-workdir"
    wd.mkdir()
    (wd / "app.py").write_text(STAGED_APP)
    return SimpleNamespace(workdir=wd)


def test_a_staged_app_takes_its_poc_from_the_reused_build(tmp_path, monkeypatch, seed):
    """A real app is staged from its seed, never by SYNTH, so --reuse-app brings only
    the PoC that build admitted; no model is asked for one."""
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(run_rq1, "baseline_state", lambda v: "clean")
    monkeypatch.setattr(run_rq1, "staged_poc_loop",
                        lambda *a, **kw: pytest.fail("no SYNTH with --reuse-app"))
    calls = _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=True)
    _make_frozen(tmp_path / "frozen")
    sb = _staged_workdir(tmp_path)

    sr = run_rq1.stage_affected(seed, sb, retry_poc=3, reuse_root=tmp_path / "frozen")

    assert (sb.workdir / "poc.py").read_text() == FROZEN_POC
    assert (sb.workdir / "app.py").read_text() == STAGED_APP
    assert calls["expect_affected"] is True and calls["baseline"] is True
    assert sr["synth"].poc_py == FROZEN_POC
    assert sr["synth"].provenance() == {
        "app": {"prompt_id": "staged", "model": None},
        "poc": {"prompt_id": "reused", "model": None, "from": "frozen"}}
    rec = sr["attempts"][0]
    assert rec["prompt_tokens"] == 0
    assert rec["reused_from"] == f"frozen/{SEED_ID}/shared/poc.py"
    assert rec["reused_sha256"] == hashlib.sha256(FROZEN_POC.encode()).hexdigest()


def test_a_rejected_reused_poc_does_not_ask_synth_for_another(tmp_path, monkeypatch, seed):
    """With --reuse-app no model is called even when the gate rejects the reused PoC:
    one verify, no sample, and no `staged_poc_loop` despite `retry_poc`."""
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(run_rq1, "baseline_state", lambda v: "clean")
    monkeypatch.setattr(run_rq1, "staged_poc_loop",
                        lambda *a, **kw: pytest.fail("no SYNTH with --reuse-app"))
    _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=False)
    _make_frozen(tmp_path / "frozen")
    sb = _staged_workdir(tmp_path)

    sr = run_rq1.stage_affected(seed, sb, retry_poc=3, reuse_root=tmp_path / "frozen")

    assert sr["synth"] is None and sr["aff_verdict"] is None
    assert [a["admitted"] for a in sr["attempts"]] == [False]


def test_a_reused_poc_replaces_the_one_the_staged_app_ships(tmp_path, monkeypatch, seed):
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(run_rq1, "baseline_state", lambda v: "clean")
    _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=True)
    _make_frozen(tmp_path / "frozen")
    sb = _staged_workdir(tmp_path)
    (sb.workdir / "poc.py").write_text("print('shipped')\n")

    sr = run_rq1.stage_affected(seed, sb, reuse_root=tmp_path / "frozen")
    assert sr["synth"].poc_py == FROZEN_POC


def test_a_staged_app_without_a_reused_poc_fails_loudly(tmp_path, monkeypatch, seed):
    _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=True)
    _make_frozen(tmp_path / "frozen", poc_py=None)
    sb = _staged_workdir(tmp_path)
    with pytest.raises(FileNotFoundError, match="no admitted PoC"):
        run_rq1.stage_affected(seed, sb, retry_poc=3, reuse_root=tmp_path / "frozen")
    assert not (sb.workdir / "poc.py").exists()


def test_run_seed_hands_the_reuse_root_to_a_direct_staged_app(tmp_path, monkeypatch, seed):
    """The 11-19 rebuild bug: a direct seed with an `app:` block (a real app) took the
    staged path without the reuse root, and SYNTH asked the model for a new PoC."""
    class _Stop(Exception):
        pass

    @contextmanager
    def fake_open_sandbox(purl, version, **kwargs):
        wd = tmp_path / "workdir"
        wd.mkdir(exist_ok=True)
        yield SimpleNamespace(workdir=wd)

    got = {}

    def fake_stage(seed, sandbox, **kw):
        got.update(kw)
        raise _Stop

    monkeypatch.setattr(run_rq1, "load_seed", lambda path: seed)
    monkeypatch.setattr(run_rq1, "is_transitive", lambda s: False)
    monkeypatch.setattr(run_rq1, "open_sandbox", fake_open_sandbox)
    monkeypatch.setattr(run_rq1, "stage_affected", fake_stage)
    monkeypatch.setattr(run_rq1, "reuse_affected",
                        lambda *a, **kw: pytest.fail("a staged app is not a SYNTH parent"))
    with pytest.raises(_Stop):
        run_rq1.run_seed(SEED_ID, tmp_path / "out", retry_app=1, retry_poc=3, cost_in=0,
                         cost_out=0, reuse_from=tmp_path / "frozen")
    assert got["reuse_root"] == tmp_path / "frozen"


# ---- #169 review: a reused parent the gate rejects keeps its blame and rej_reused ----

@pytest.mark.parametrize("path", ["reuse_affected", "stage_affected"])
def test_a_rejected_reused_parent_is_blamed_and_reused_in_row_and_file(tmp_path, monkeypatch, path):
    """A direct parent (`reuse_affected`) or a staged app's reused PoC (`stage_affected`)
    the current gate rejects: D_rej/synth.attempt-0 with the verdict's own blame
    (`blame`, as the synth loop gives it) and rej_reused, the same in its row and its
    rejection.json; the attempt's metrics record the blame too."""
    from vexds.store import db as dbmod
    from vexds.store import rejection
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(run_rq1, "baseline_state", lambda v: "clean")
    monkeypatch.setattr(run_rq1, "staged_poc_loop",
                        lambda *a, **kw: pytest.fail("no SYNTH with --reuse-app"))
    _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=False)
    seed_dir = tmp_path / "out" / "seed"
    if path == "reuse_affected":
        _make_direct(tmp_path / "frozen")
        seed = run_rq1.load_seed(run_rq1._seed_path(DIRECT_ID))
        with run_rq1.open_sandbox(seed.library.purl, seed.library.version) as sb:
            sr = run_rq1.reuse_affected(seed, sb, tmp_path / "frozen", seed_dir=seed_dir)
    else:
        _make_frozen(tmp_path / "frozen")
        seed = run_rq1.load_seed(run_rq1._seed_path(SEED_ID))
        sr = run_rq1.stage_affected(seed, _staged_workdir(tmp_path), seed_dir=seed_dir,
                                    reuse_root=tmp_path / "frozen")
    want = rejection.blamed(run_rq1.blame(_verdict(False)))
    assert want is not None and sr["attempts"][0]["blame"] == run_rq1.blame(_verdict(False))
    found = rejection.read(seed_dir / "D_rej" / "synth.attempt-0")
    assert (found["rej_blamed"], found["rej_reused"]) == (want, True)
    rec = dbmod.Recorder(dbmod.connect(tmp_path / "out" / "vexds.db"), tmp_path / "out")
    rec.record_attempts(rec.start_run(seed, synth_model=None, synth_backend=None), seed, seed_dir)
    (row,) = rec.conn.execute("SELECT rej_kind, rej_cause, rej_blamed, rej_reused FROM programs").fetchall()
    assert tuple(row) == (found["rej_kind"], found["rej_cause"], want, 1)


# ---- the record of the build that generated a reused target (2026-12-03, M7) ----

GEN = {"app": {"prompt_id": "rho_app_v1", "model": "claude-opus-4-6", "version": 3,
               "prompt_sha": "aaaa", "temperature": None},
       "poc": {"prompt_id": "rho_poc_v1", "model": "claude-opus-4-6", "version": 7,
               "prompt_sha": "bbbb", "temperature": None}}


def _with_record(seed_dir: Path, synth: dict) -> None:
    (seed_dir / "synth" / "sample.json").write_text(json.dumps({"provenance": {"synth": synth}}))


def _source(seed_id: str, rel: str, root: Path) -> dict:
    return {"dataset": "frozen", "record": f"{seed_id}/synth/sample.json", "file": f"{seed_id}/{rel}",
            "sha256": hashlib.sha256((root / seed_id / rel).read_bytes()).hexdigest(),
            "match": "exact"}


def test_a_reused_closure_carries_the_record_of_the_build_that_generated_it(tmp_path, monkeypatch,
                                                                           seed):
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    frozen = tmp_path / "frozen"
    _with_record(_make_frozen(frozen), GEN)
    out_dir = tmp_path / "v3" / SEED_ID
    out_dir.mkdir(parents=True)
    _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=True)

    sr = run_rq1._stage_frozen_closure(seed, out_dir, frozen)

    assert sr["synth"].provenance() == {
        "app": {**GEN["app"], "reused_from": _source(SEED_ID, "synth/code/app.py", frozen)},
        "poc": {**GEN["poc"], "reused_from": _source(SEED_ID, "shared/poc.py", frozen)}}
    # the DB run row gets the generating model; the backend still says reused
    assert (sr["synth"].model, sr["synth"].backend) == ("claude-opus-4-6", "reused")
    assert sr["synth"].tokens("app") == (0, 0)


def test_a_record_carried_once_is_carried_on_unchanged(tmp_path, monkeypatch, seed):
    """Reusing a dataset that itself reused: the record still names the build that
    generated the code, not the last hop."""
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    carried = {t: {**e, "reused_from": {"dataset": "freeze", "record": "x"}} for t, e in GEN.items()}
    _with_record(_make_frozen(tmp_path / "frozen"), carried)
    out_dir = tmp_path / "v3" / SEED_ID
    out_dir.mkdir(parents=True)
    _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=True)
    sr = run_rq1._stage_frozen_closure(seed, out_dir, tmp_path / "frozen")
    assert sr["synth"].provenance() == carried


def test_a_reused_provided_app_is_staged(tmp_path, monkeypatch, seed):
    """A real-world transitive seed (`app.consumer: provided`) took this path and was
    recorded `reused` (M7): its app is staged; its PoC keeps its record."""
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    _with_record(_make_frozen(tmp_path / "frozen"),
                 {"app": {"prompt_id": "reused", "model": None, "from": "older"}, "poc": GEN["poc"]})
    out_dir = tmp_path / "v3" / SEED_ID
    out_dir.mkdir(parents=True)
    _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=True)
    provided = seed.model_copy(deep=True)
    provided.app.consumer = "provided"
    prov = run_rq1._stage_frozen_closure(provided, out_dir, tmp_path / "frozen")["synth"].provenance()
    assert prov["app"] == {"prompt_id": "staged", "model": None}
    assert prov["poc"]["version"] == 7 and prov["poc"]["reused_from"]["dataset"] == "frozen"


def test_a_reused_direct_parent_carries_its_record(tmp_path, monkeypatch):
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(run_rq1, "baseline_state", lambda v: "ok")
    _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=True)
    _with_record(_make_direct(tmp_path / "frozen"), GEN)
    seed = run_rq1.load_seed(run_rq1._seed_path(DIRECT_ID))
    with run_rq1.open_sandbox(seed.library.purl, seed.library.version) as sb:
        sr = run_rq1.reuse_affected(seed, sb, tmp_path / "frozen")
    assert sr["synth"].provenance() == {
        "app": {**GEN["app"], "reused_from": _source(DIRECT_ID, "synth/code/app.py", tmp_path / "frozen")},
        "poc": {**GEN["poc"], "reused_from": _source(DIRECT_ID, "shared/poc.py", tmp_path / "frozen")}}


def test_a_staged_apps_reused_poc_carries_its_record(tmp_path, monkeypatch, seed):
    monkeypatch.setattr(run_rq1, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(run_rq1, "baseline_state", lambda v: "clean")
    _stub_sandbox_and_verify(monkeypatch, tmp_path, admitted=True)
    _with_record(_make_frozen(tmp_path / "frozen"),
                 {"app": {"prompt_id": "staged", "model": None}, "poc": GEN["poc"]})
    sr = run_rq1.stage_affected(seed, _staged_workdir(tmp_path), reuse_root=tmp_path / "frozen")
    assert sr["synth"].provenance() == {
        "app": {"prompt_id": "staged", "model": None},
        "poc": {**GEN["poc"], "reused_from": _source(SEED_ID, "shared/poc.py", tmp_path / "frozen")}}
    assert sr["synth"].model == "claude-opus-4-6"
