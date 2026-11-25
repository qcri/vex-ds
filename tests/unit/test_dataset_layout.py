"""The lineage-named dataset layout (store/progstore.py) and its migration.

Pure Python: no Docker, no LLM.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from vexds.spec.models import load_seed
from vexds.store import db as dbmod
from vexds.store import migrate
from vexds.store import progstore

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "seeds"
TRANSITIVE_SEED = FIXTURES / "banks_cve_2026_44209_transitive.yaml"
DIRECT_SEED = FIXTURES / "pyyaml_cve_2020_14343.yaml"


@pytest.mark.skipif(shutil.which("git") is None, reason="NAT staging git-inits the copy")
def test_nat_staging_copies_code_and_manifest_only(tmp_path):
    from vexds.evaluate import inputs

    seed = load_seed(TRANSITIVE_SEED)
    seed_dir = tmp_path / seed.seed_id
    progstore.write_shared(seed_dir, seed, "exploit-payload")
    progstore.materialize(seed_dir / "synth", source="import prompt_service\n", seed=seed)

    stage, _ = inputs.stage_program(
        {"sample_id": "vexds-x", "repo_path": f"{seed.seed_id}/synth"}, tmp_path)
    staged = {p.name for p in stage.iterdir()} - {".git"}
    assert {"app.py", "prompt_service", "requirements.lock"} <= staged
    # Nothing that carries the exploit or the label reaches the generator.
    assert not staged & {"poc.py", "poc.txt", "poc.body", "seed.json", "sample.json",
                         "harness.json", "run_harness.py", "Dockerfile"}


def test_rejected_attempt_is_archived_with_its_verdict(tmp_path):
    d = progstore.write_rejected(tmp_path, 3, files={"app.py": "x = 1\n"}, poc_py="p",
                                 verdict={"v_dyn_ok": False}, error=None)
    assert d == tmp_path / "D_rej" / "synth.attempt-3"
    assert (d / "code" / "app.py").read_text() == "x = 1\n"
    assert (d / "poc.py").read_text() == "p"
    assert json.loads((d / "verdict.json").read_text())["verdict"] == {"v_dyn_ok": False}


def _old_program(ds: Path, run_id: str, pid: str, seed_json: str, app: str) -> str:
    """One vexds 0.2 program folder: a full Docker build context."""
    d = ds / "programs" / run_id / pid
    d.mkdir(parents=True)
    (d / "app.py").write_text(app)
    (d / "seed.json").write_text(seed_json)
    (d / "poc.txt").write_text("the-poc")
    (d / "requirements.txt").write_text("pyyaml==5.3.1\n")
    for name in ("Dockerfile", "harness.json", "run_harness.py"):
        (d / name).write_text("{}")
    return f"programs/{run_id}/{pid}"


def test_migrate_converts_a_0_2_dataset(tmp_path):
    seed = load_seed(DIRECT_SEED)
    ds = tmp_path / "ds"
    conn = dbmod.connect(ds / "vexds.db")
    dbmod.Recorder(conn, ds)._record_seed(seed)
    conn.execute("INSERT INTO runs (run_id, seed_id, synth_model, synth_backend, started_at, "
                 "status) VALUES ('r1', ?, 'm', 'openai', 't', 'ok')", (seed.seed_id,))
    apps = {"p1": "yaml.load(x)\n", "p2": "yaml.safe_load(x)\n", "p3": "import yaml as y\n"}
    lineage = {"p1": ("synth", None, None), "p2": ("mutate", "vcnp_remove", "p1"),
               "p3": ("obfuscate", "alias_imports", "p2")}
    for pid, (step, transform, parent) in lineage.items():
        rp = _old_program(ds, "r1", pid, seed.model_dump_json(), apps[pid])
        conn.execute(
            "INSERT INTO programs (program_id, run_id, step, parent_program_id, transform, "
            "repo_path, source_sha, runtime, poc_path, expect_affected, justification) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (pid, "r1", step, parent, transform, rp, progstore.content_sha(apps[pid]),
             "vexds-harness:base-v0-2-0", "poc.txt", int(step == "synth"),
             None if step == "synth" else "vulnerable_code_not_present"))
        sid = f"vexds-{pid}"
        json_path = f"datasets/ds/{seed.seed_id}/{sid}.json"
        conn.execute("INSERT INTO samples (sample_id, program_id, vex_status, json_path) "
                     "VALUES (?,?,?,?)", (sid, pid, "affected", json_path))
        (ds / seed.seed_id).mkdir(exist_ok=True)
        (ds / seed.seed_id / f"{sid}.json").write_text(json.dumps({
            "sample_id": sid,
            "witness": {"kind": "static_analysis_evidence", "tool": {"name": "bandit"}},
            "provenance": {"verifier_versions": {"V_stat": "bandit@1.7.x"}},
        }))
    conn.commit()

    migrate.main(["--dataset", str(ds)])

    seed_dir = ds / seed.seed_id
    assert not (ds / "programs").exists()
    assert not list(seed_dir.glob("vexds-*.json"))
    names = {"p1": "synth", "p2": "mut-vcnp_remove", "p3": "mut-vcnp_remove.obf-alias_imports"}
    for pid, name in names.items():
        row = dbmod.get_program(conn, pid)
        assert row["repo_path"] == f"{seed.seed_id}/{name}"
        assert row["runtime"].startswith("vexds-harness:base-py3.11-")
        # code/ holds only the program; scaffolding is gone.
        assert [p.name for p in (seed_dir / name / "code").iterdir()] == ["app.py"]
        assert (seed_dir / name / "code" / "app.py").read_text() == apps[pid]
        sample = json.loads((seed_dir / name / "sample.json").read_text())
        engine = seed.verification.v_stat.engine
        assert sample["provenance"]["verifier_versions"]["V_stat"].startswith(f"{engine}@")
        assert sample["witness"]["tool"]["name"] == engine
    origins = {pid: json.loads((seed_dir / n / "sample.json").read_text())["provenance"]["origin"]
               for pid, n in names.items()}
    assert origins == {"p1": "llm", "p2": "mutation", "p3": "obfuscation"}
    assert (seed_dir / "shared" / "poc.txt").read_text() == "the-poc"
    stored = json.loads((seed_dir / "seed.json").read_text())
    assert stored["library"]["python_version"] == "3.11"
    # A migrated pre-rework program (its exploit is shared/poc.txt) is refused: this code
    # runs only a poc.py script (PR #33). The migration does not make it runnable...
    with pytest.raises(progstore.PreReworkProgramError):
        progstore.assemble_context(seed_dir / "synth", tmp_path / "ctx0",
                                   expect_affected=True, justification=None)
    # ...but once it has a script it assembles into a complete build context.
    (seed_dir / "shared" / "poc.py").write_text("print('poc')\n")
    ctx = progstore.assemble_context(seed_dir / "synth", tmp_path / "ctx",
                                     expect_affected=True, justification=None)
    assert {"Dockerfile", "harness.json", "run_harness.py", "seed.json",
            "requirements.txt", "poc.txt", "app.py"} <= {p.name for p in ctx.iterdir()}


@pytest.mark.parametrize("engine, recorded", [
    ("semgrep", "semgrep@1.161.0"), ("codeql", "codeql@2.25.6"), ("bandit", "bandit@1.7.x")])
def test_a_migrated_sample_records_the_engine_that_ran_before_78(engine, recorded):
    """A vexds 0.2 dataset predates #78: never `codeql+pysa`, which it did not run."""
    sample = {"witness": {"kind": "static_analysis_evidence"}, "provenance": {}}
    out = migrate._fix_sample(sample, origin="llm", engine=engine)
    assert out["provenance"]["verifier_versions"]["V_stat"] == recorded
    assert out["witness"]["tool"]["name"] == engine
