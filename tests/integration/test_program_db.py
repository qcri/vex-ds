"""Offline tests for the program index DB + program store (db.py, progstore.py).

These exercise the recording side without the LLM (Synth) or Docker: we feed a
hand-crafted program through the Recorder the same way the pipeline does, then
assert the rows, lineage, and the on-disk Docker build context.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vexds import cli as climod
from vexds.store import db as dbmod
from vexds.store import progstore as progstore
from vexds.sandbox.docker import docker_available
from vexds.spec.models import VexJustification, VexStatus, load_seed
from vexds.sandbox import open_sandbox
from vexds.build.synth import SynthOutput
from vexds.verify import (
    VDynResult,
    VSpecResult,
    VStatResult,
    VerdictBreakdown,
)


HERE = Path(__file__).resolve().parent
SEED_PATH = HERE.parent / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"

APP = "import yaml\nyaml.load(open('x').read(), Loader=yaml.Loader)\n"
POC = "!!python/object/apply:os.system [\"touch /tmp/m\"]\n"


def _breakdown(admitted: bool) -> VerdictBreakdown:
    ok = admitted
    return VerdictBreakdown(
        v_spec=VSpecResult(ok=ok, detail="spec", location_calls_found=1),
        v_stat=VStatResult(ok=ok, detail="stat", rule="B506", issues_for_rule=1, raw={}),
        v_dyn=VDynResult(
            ok=ok, location_reached=ok, side_effect_observed=ok, runnable=True,
            server_exit_code=0, duration_s=0.1, detail="dyn",
        ),
    )


def test_schema_and_recording(tmp_path):
    seed = load_seed(SEED_PATH)
    conn = dbmod.connect(tmp_path / "vexds.db")
    rec = dbmod.Recorder(conn, tmp_path)

    run_id = rec.start_run(seed, synth_model="hand-crafted", synth_backend=None)
    synth_pid = rec.record_program(
        run_id, "synth", seed=seed, source=APP, poc_body=POC, expect_affected=True,
    )
    vid = rec.record_verdict(synth_pid, expect_affected=True, breakdown=_breakdown(True))
    rec.record_sample(
        "vexds-test-aaa", program_id=synth_pid, verdict_id=vid,
        status=VexStatus.affected, justification=None, held_out=False,
        json_path=tmp_path / "vexds-test-aaa.json",
    )
    # A child (mutation) program, linked back to synth.
    mut_pid = rec.record_program(
        run_id, "mutate", seed=seed, source=APP.replace("load", "safe_load"),
        poc_body=POC, expect_affected=False,
        justification=VexJustification.vulnerable_code_not_present,
        parent_program_id=synth_pid, transform="remove_call",
    )
    rec.record_verdict(mut_pid, expect_affected=False, breakdown=_breakdown(True))
    rec.finish_run(run_id, "ok")

    st = dbmod.stats(conn)
    assert st["seeds"] == 1 and st["runs"] == 1
    assert st["programs"] == 2
    assert st["programs_by_step"] == {"synth": 1, "mutate": 1}
    assert st["verdicts"] == 2 and st["verdicts_admitted"] == 2
    assert st["samples"] == 1

    # Lineage: the mutant points back at the synth program.
    child = dbmod.get_program(conn, mut_pid)
    assert child["parent_program_id"] == synth_pid
    assert child["transform"] == "remove_call"
    assert child["step"] == "mutate"


def test_program_is_a_buildable_docker_context(tmp_path):
    seed = load_seed(SEED_PATH)
    conn = dbmod.connect(tmp_path / "vexds.db")
    rec = dbmod.Recorder(conn, tmp_path)
    run_id = rec.start_run(seed, synth_model="hand-crafted", synth_backend=None)
    pid = rec.record_program(
        run_id, "synth", seed=seed, source=APP, poc_body=POC, expect_affected=True,
    )

    row = dbmod.get_program(conn, pid)
    pdir = tmp_path / row["repo_path"]
    # The stored program is a self-contained build context.
    for name in ("app.py", "poc.txt", "seed.json", "requirements.txt",
                 "harness.json", "run_harness.py", "Dockerfile"):
        assert (pdir / name).exists(), f"missing {name}"

    assert (pdir / "app.py").read_text() == APP
    reqs = (pdir / "requirements.txt").read_text()
    assert f"pyyaml=={seed.library.version}" in reqs

    # seed.json round-trips back into a Seed (the container reconstructs it).
    assert json.loads((pdir / "seed.json").read_text())["cve"]["id"] == seed.cve.id

    harness = json.loads((pdir / "harness.json").read_text())
    assert harness["exposed_port"] == seed.synth.expected_port
    assert harness["poc"]["body_file"] == "poc.txt"
    assert harness["side_effect_path"] == seed.verification.v_dyn.side_effect_path
    assert harness["expect_affected"] is True
    assert harness["justification"] is None

    # content sha is reproducible from the source
    assert row["source_sha"] == progstore.content_sha(APP)


def test_no_poc_omits_poc_file(tmp_path):
    seed = load_seed(SEED_PATH)
    conn = dbmod.connect(tmp_path / "vexds.db")
    rec = dbmod.Recorder(conn, tmp_path)
    run_id = rec.start_run(seed, synth_model="x", synth_backend=None)
    pid = rec.record_program(
        run_id, "synth", seed=seed, source=APP, poc_body=None, expect_affected=True,
    )
    row = dbmod.get_program(conn, pid)
    pdir = tmp_path / row["repo_path"]
    assert not (pdir / "poc.txt").exists()
    assert row["poc_path"] is None
    harness = json.loads((pdir / "harness.json").read_text())
    assert harness["poc"] is None


# Drive the real CLI mutate path so a regression in how `transform` is recorded
# is caught. Earlier tests hand-pass `transform=...`, which masked a bug where
# the mutate branch stored the generic tier string ("T_Delta") for every mutant
# instead of the specific mutation id (spec.id, e.g. vcnp_remove_yaml_load).
EXAMPLE = HERE.parent / "fixtures" / "programs" / "handcrafted"


@pytest.mark.slow
def test_cli_mutate_records_specific_transform_id(tmp_path, monkeypatch):
    """`vexds db programs` must show each mutant's specific mutation id, not the
    shared transformation_class ("T_Delta"). Stubs Synth (no LLM) and runs the
    actual `_run_pipeline` over the hand-crafted vuln app + real V."""
    if not docker_available():
        pytest.skip("Docker-only sandbox; docker not available")
    seed = load_seed(SEED_PATH)
    app_py = (EXAMPLE / "app.py").read_text()
    poc_body = (EXAMPLE / "poc.body").read_text()

    monkeypatch.setattr(
        climod,
        "run_synth",
        lambda s: SynthOutput(
            app_py=app_py,
            poc_body=poc_body,
            model="hand-crafted",
            prompt_id="rho_syn_v1",
            raw_response="",
            backend=None,
        ),
    )

    conn = dbmod.connect(tmp_path / "vexds.db")
    recorder = dbmod.Recorder(conn, tmp_path)
    with open_sandbox(seed.library.purl, seed.library.version) as sandbox:
        try:
            climod._run_pipeline(seed, sandbox, tmp_path, recorder)
        except SystemExit:
            # _run_pipeline exits non-zero only on a disagreement; the rows are
            # still recorded, which is what we assert below.
            pass

    rows = dbmod.list_programs(conn)
    mutate_transforms = {
        r["transform"] for r in rows if r["step"] == "mutate"
    }
    # One mutate row per declared mutation, each carrying its own spec.id.
    expected = {spec.id for spec in seed.mutations}
    assert mutate_transforms == expected, mutate_transforms
    assert "T_Delta" not in mutate_transforms
