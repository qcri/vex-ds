"""The per-target provenance map in sample.json, the PoC script on disk, and the
readers that must understand both the new and the old provenance shape
(decisions 4 and 6 of wiki/decisions/2026-09-30-synth-targets.md)."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from vexds.build.synth import SynthResult, TargetProvenance
from vexds.build.writer import fresh_sample_id, make_sample, write_sample
from vexds.evaluate.metrics import rq1
from vexds.spec.models import Seed, VexStatus
from vexds.store import progstore
from vexds.verify.dyn import VDynResult
from vexds.verify.gate import VerdictBreakdown
from vexds.verify.spec import VSpecResult
from vexds.verify.stat import VStatResult

REPO = Path(__file__).resolve().parents[2]
SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))


def _breakdown() -> VerdictBreakdown:
    return VerdictBreakdown(
        v_spec=VSpecResult(ok=True, detail="spec", location_calls_found=1),
        v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=1, raw={}),
        v_dyn=VDynResult(ok=True, location_reached=True, side_effect_observed=True,
                         runnable=True, server_exit_code=0, duration_s=0.1, detail="dyn"),
    )


def _sample(synth: dict, **kw):
    return make_sample(seed=SEED, sample_id=fresh_sample_id(), program_source="x = 1\n",
                       poc_py="print(1)\n", status=VexStatus.affected, justification=None,
                       breakdown=_breakdown(), synth=synth, **kw)


GENERATED = {"app": {"prompt_id": "rho_app_v1", "model": "claude-opus-4-6"},
             "poc": {"prompt_id": "rho_poc_v1", "model": "claude-opus-4-6"}}


def test_the_sample_carries_the_per_target_map_and_no_flat_keys():
    prov = json.loads(_sample(GENERATED).model_dump_json())["provenance"]
    assert prov["synth"] == GENERATED
    assert "synth_prompt_id" not in prov and "synth_model" not in prov


def test_a_generated_program_is_an_llm_origin():
    assert _sample(GENERATED).provenance.origin == "llm"


def test_a_staged_fixture_is_a_fixture_origin():
    staged = {"app": {"prompt_id": "staged", "model": None},
              "poc": {"prompt_id": "staged", "model": None}}
    assert _sample(staged).provenance.origin == "fixture"


def test_a_reused_app_is_llm_written_code_not_a_fixture():
    reused = {"app": {"prompt_id": "reused", "model": None, "from": "ds"},
              "poc": {"prompt_id": "reused", "model": None, "from": "ds"}}
    s = _sample(reused)
    assert s.provenance.origin == "llm" and s.provenance.synth == reused


def test_a_provided_app_is_a_fixture_whatever_its_entry_says():
    """A real project a transitive --reuse-app build recorded as `reused` was written
    `origin: llm` (writer.py, M7 of the 2026-12-03 paper review): never again."""
    tseed = Seed.model_validate(yaml.safe_load(
        (REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343_transitive.yaml").read_text()))
    reused = {"app": {"prompt_id": "reused", "model": None, "from": "ds"},
              "poc": {"prompt_id": "reused", "model": None, "from": "ds"}}

    def origin(seed):
        return make_sample(seed=seed, sample_id=fresh_sample_id(), program_source="x = 1\n",
                           poc_py="print(1)\n", status=VexStatus.affected, justification=None,
                           breakdown=_breakdown(), synth=reused).provenance.origin

    assert origin(tseed) == "llm"                         # SYNTH's closure: generated code
    provided = tseed.model_copy(deep=True)
    provided.app.consumer = "provided"
    assert origin(provided) == "fixture"


def test_the_poc_section_describes_the_script():
    poc = _sample(GENERATED).poc
    assert poc["kind"] == "script" and poc["payload_uri"]
    # F2: the role and transport are recorded, not only inside a probe's detail
    assert (poc["role"], poc["transport"]) == ("client", "http")


def test_a_builder_sample_records_its_role_and_transport():
    import yaml
    from vexds.spec.models import Seed
    stdin = Seed.model_validate(yaml.safe_load((Path(__file__).resolve().parents[2] / "tests"
        / "fixtures" / "seeds" / "pyyaml_cli_stdin_cve_2020_14343.yaml").read_text()))
    s = make_sample(seed=stdin, sample_id=fresh_sample_id(), program_source="x = 1\n",
                    poc_py="print(1)\n", status=VexStatus.affected, justification=None,
                    breakdown=_breakdown(), synth=GENERATED)
    assert (s.poc["role"], s.poc["transport"]) == ("builder", "stdin")


def test_a_program_with_no_script_has_no_poc_section():
    s = make_sample(seed=SEED, sample_id=fresh_sample_id(), program_source="x = 1\n",
                    poc_py=None, status=VexStatus.affected, justification=None,
                    breakdown=_breakdown(), synth=GENERATED)
    assert s.poc is None


def test_write_sample_round_trips_the_map(tmp_path):
    path = write_sample(_sample(GENERATED), tmp_path)
    assert json.loads(path.read_text())["provenance"]["synth"] == GENERATED


# --------------------------------------------------------------------------
# the PoC script on disk
# --------------------------------------------------------------------------


def test_write_shared_stores_the_script(tmp_path):
    progstore.write_shared(tmp_path, SEED, poc_py="print('exploit')\n")
    assert (tmp_path / "shared" / "poc.py").read_text() == "print('exploit')\n"


def test_write_shared_without_a_script_writes_none(tmp_path):
    progstore.write_shared(tmp_path, SEED)
    assert not (tmp_path / "shared" / "poc.py").exists()


def test_the_script_reaches_the_replay_context(tmp_path):
    """assemble_context copies shared/ into the Docker build context, so a stored
    poc.py is /app/poc.py on replay with no further wiring."""
    seed_dir = tmp_path / SEED.seed_id
    progstore.write_shared(seed_dir, SEED, poc_py="print('exploit')\n")
    progstore.materialize(seed_dir / "synth", source="x = 1\n", seed=SEED)
    ctx = progstore.assemble_context(seed_dir / "synth", tmp_path / "ctx",
                                     expect_affected=True, justification=None)
    assert (ctx / "poc.py").read_text() == "print('exploit')\n"


def test_a_rejected_attempt_keeps_its_script(tmp_path):
    progstore.write_rejected(tmp_path, 3, files={"app.py": "a\n"},
                             poc_py="p\n", verdict={"admitted": False})
    assert (tmp_path / "D_rej" / "synth.attempt-3" / "poc.py").read_text() == "p\n"


def test_poc_scripts_never_become_program_code(tmp_path):
    progstore.materialize(tmp_path / "synth", source="x = 1\n", seed=SEED)
    assert not (tmp_path / "synth" / "code" / "poc.py").exists()


# --------------------------------------------------------------------------
# readers: both shapes
# --------------------------------------------------------------------------


def _dataset(tmp_path: Path, prov: dict) -> Path:
    d = tmp_path / "seed-a"
    d.mkdir(parents=True)
    (d / "sample.json").write_text(json.dumps({
        "sample_id": "vexds-1", "seed": {"cve": {"cwe": ["CWE-94"]}},
        "vex": {"statements": [{"status": "affected"}]},
        "provenance": {"held_out": False, **prov}}))
    return tmp_path


def _frozen(tmp_path, capsys):
    rq1.main(["--dataset", str(tmp_path)])
    return json.loads((tmp_path / "FROZEN.json").read_text())


def test_rq1_reads_the_nested_map(tmp_path, capsys):
    frozen = _frozen(_dataset(tmp_path, {"synth": {
        "app": {"prompt_id": "rho_app_v1", "model": "m-a"},
        "poc": {"prompt_id": "rho_poc_v1", "model": "m-p"}}}), capsys)
    assert frozen["synth_prompt_ids"] == ["rho_app_v1", "rho_poc_v1"]
    assert frozen["synth_models"] == ["m-a", "m-p"]


def test_rq1_reads_the_old_flat_keys(tmp_path, capsys):
    frozen = _frozen(_dataset(tmp_path, {
        "synth_prompt_id": "rho_syn_v1", "synth_model": "claude-opus-4-6"}), capsys)
    assert frozen["synth_prompt_ids"] == ["rho_syn_v1"]
    assert frozen["synth_models"] == ["claude-opus-4-6"]


def test_rq1_ignores_the_null_model_of_a_staged_target(tmp_path, capsys):
    frozen = _frozen(_dataset(tmp_path, {"synth": {
        "app": {"prompt_id": "staged", "model": None},
        "poc": {"prompt_id": "rho_poc_v1", "model": "m-p"}}}), capsys)
    assert frozen["synth_models"] == ["m-p"]
    assert frozen["synth_prompt_ids"] == ["rho_poc_v1", "staged"]


def test_real_committed_samples_still_read(tmp_path, capsys):
    """The committed samples carry the flat shape. (rq1.load_samples globs the old
    two-level layout and so finds none of them in the lineage layout; that is a
    separate, older problem -- here the real files are copied where it looks.)"""
    for name in ("paper10", "paper10-direct"):
        files = sorted((REPO / "datasets" / name).glob("*/*/sample.json"))[:6]
        assert files
        ds = tmp_path / name
        for i, f in enumerate(files):
            (ds / f"seed-{i}").mkdir(parents=True)
            (ds / f"seed-{i}" / "sample.json").write_text(f.read_text())
        frozen = _frozen(ds, capsys)
        assert frozen["n_samples"] == len(files)
        assert frozen["synth_prompt_ids"] and frozen["synth_models"] == ["claude-opus-4-6"]


def test_a_sample_records_the_apps_python_not_the_pipelines():
    """`program.config.runtime` is the app's interpreter (#115 review): a 3.8 app's
    image is python:3.8, though the pipeline itself runs on 3.11."""
    from vexds.sandbox.docker import effective_pyver

    def runtime(pyver):
        seed = SEED.model_copy(deep=True)
        seed.library.python_version = pyver
        return make_sample(seed=seed, sample_id=fresh_sample_id(), program_source="x = 1\n",
                           poc_py="print(1)\n", status=VexStatus.affected, justification=None,
                           breakdown=_breakdown(), synth=GENERATED).program["config"]["runtime"]

    assert runtime("3.8") == "cpython-3.8"
    assert runtime("3.12") == "cpython-3.12"
    assert runtime(None) == f"cpython-{effective_pyver(None)}"   # unset: the sandbox's own default
