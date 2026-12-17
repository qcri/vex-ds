"""Offline tests for the program index DB + program store (db.py, progstore.py).

These exercise the recording side without the LLM (Synth) or Docker: we feed a
hand-crafted program through the Recorder the same way the pipeline does, then
assert the rows, lineage, the lineage-named folders, and the Docker build
context assembled from them.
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
from vexds.build.synth import SynthResult, TargetProvenance
from vexds.verify import (
    VDynResult,
    VSpecResult,
    VStatResult,
    VerdictBreakdown,
)


HERE = Path(__file__).resolve().parent
SEED_PATH = HERE.parent / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"

APP = "import yaml\nyaml.load(open('x').read(), Loader=yaml.Loader)\n"
#: The PoC is a script V_dyn runs, stored beside the program as shared/poc.py.
POC = "print('an exploit client')\n"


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
    seed_dir = tmp_path / seed.seed_id
    synth_pid = rec.record_program(
        run_id, "synth", seed=seed, source=APP, poc_py=POC, expect_affected=True,
        program_dir=progstore.store_path(seed_dir, progstore.STORE_D, progstore.lineage_name("synth")),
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
        poc_py=POC, expect_affected=False,
        justification=VexJustification.vulnerable_code_not_present,
        parent_program_id=synth_pid, transform="remove_call",
        program_dir=progstore.store_path(seed_dir, progstore.STORE_D,
                                         progstore.lineage_name("mutate", "remove_call")),
    )
    rec.record_verdict(mut_pid, expect_affected=False, breakdown=_breakdown(True))
    rec.finish_run(run_id, "ok")

    st = dbmod.stats(conn)
    assert st["seeds"] == 1 and st["runs"] == 1
    assert st["programs"] == 2
    assert st["programs_by_step"] == {"synth": 1, "mutate": 1}
    assert st["programs_by_store"] == {"D": 2}
    assert st["verdicts"] == 2 and st["verdicts_admitted"] == 2
    assert st["samples"] == 1

    # Lineage: the mutant points back at the synth program.
    child = dbmod.get_program(conn, mut_pid)
    assert child["parent_program_id"] == synth_pid
    assert child["transform"] == "remove_call"
    assert child["step"] == "mutate"
    # The folders are named by lineage, inside their store, relative to the dataset.
    assert dbmod.get_program(conn, synth_pid)["repo_path"] == f"{seed.seed_id}/D/synth"
    assert child["repo_path"] == f"{seed.seed_id}/D/mut-remove_call"
    assert child["store"] == "D"


def test_lineage_names():
    assert progstore.lineage_name("synth") == "synth"
    assert progstore.lineage_name("mutate", "vcnp_x") == "mut-vcnp_x"
    assert progstore.lineage_name("obfuscate", "rename_locals", parent="mut-vcnp_x") \
        == "mut-vcnp_x.obf-rename_locals"


def _record_synth(tmp_path, seed, poc_py):
    conn = dbmod.connect(tmp_path / "vexds.db")
    rec = dbmod.Recorder(conn, tmp_path)
    run_id = rec.start_run(seed, synth_model="hand-crafted", synth_backend=None)
    seed_dir = tmp_path / seed.seed_id
    progstore.write_shared(seed_dir, seed, poc_py=poc_py)
    pid = rec.record_program(
        run_id, "synth", seed=seed, source=APP, poc_py=poc_py, expect_affected=True,
        program_dir=progstore.store_path(seed_dir, progstore.STORE_D, "synth"),
    )
    return dbmod.get_program(conn, pid)


def test_program_folder_holds_only_the_program(tmp_path):
    seed = load_seed(SEED_PATH)
    row = _record_synth(tmp_path, seed, POC)
    pdir = tmp_path / row["repo_path"]
    # code/ is the program alone: no harness, PoC or Docker scaffolding.
    assert sorted(p.name for p in (pdir / "code").iterdir()) == ["app.py"]
    assert (pdir / "code" / "app.py").read_text() == APP
    # What the seed's programs share is stored once, in the seed folder.
    seed_dir = progstore.seed_dir_of(pdir)
    assert seed_dir == tmp_path / seed.seed_id
    assert (seed_dir / "shared" / "poc.py").read_text() == POC
    assert json.loads((seed_dir / "seed.json").read_text())["cve"]["id"] == seed.cve.id
    assert row["poc_path"] == f"{seed.seed_id}/shared/poc.py"
    assert row["source_sha"] == progstore.content_sha(APP)


def test_assembled_context_is_a_buildable_docker_context(tmp_path):
    seed = load_seed(SEED_PATH)
    row = _record_synth(tmp_path, seed, POC)
    ctx = progstore.assemble_context(
        tmp_path / row["repo_path"], tmp_path / "ctx",
        expect_affected=True, justification=None)
    for name in ("app.py", "poc.py", "seed.json", "requirements.txt",
                 "harness.json", "run_harness.py", "Dockerfile"):
        assert (ctx / name).exists(), f"missing {name}"

    assert (ctx / "app.py").read_text() == APP
    reqs = (ctx / "requirements.txt").read_text()
    assert f"pyyaml=={seed.library.version}" in reqs
    # The Dockerfile builds on the same per-interpreter base the DB recorded.
    assert (ctx / "Dockerfile").read_text().startswith(f"FROM {row['runtime']}\n")

    # seed.json round-trips back into a Seed (the container reconstructs it).
    assert json.loads((ctx / "seed.json").read_text())["cve"]["id"] == seed.cve.id

    harness = json.loads((ctx / "harness.json").read_text())
    assert harness["exposed_port"] == seed.synth.expected_port
    assert "poc" not in harness     # the PoC is a script beside the program, not in the spec
    assert "side_effect_path" not in harness    # P5: the seed names no marker path
    assert harness["expect_affected"] is True
    assert harness["justification"] is None



def test_no_poc_omits_poc_file(tmp_path):
    seed = load_seed(SEED_PATH)
    row = _record_synth(tmp_path, seed, None)
    pdir = tmp_path / row["repo_path"]
    assert not (pdir.parent / "shared" / "poc.py").exists()
    assert row["poc_path"] is None
    ctx = progstore.assemble_context(pdir, tmp_path / "ctx",
                                     expect_affected=True, justification=None)
    assert not (ctx / "poc.py").exists()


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

    # The PoC is a script V_dyn runs as a client (poc-form). This one delivers the
    # hand-crafted payload to the seed's endpoint, waiting for the app to bind.
    poc_py = (
        "import sys, time, urllib.error, urllib.request\n"
        f"URL = 'http://127.0.0.1:{seed.synth.expected_port}{seed.synth.poc.path}'\n"
        f"PAYLOAD = {poc_body!r}\n"
        "data = b'' if '--benign' in sys.argv else PAYLOAD.encode()\n"
        "deadline = time.time() + 8\n"
        "while True:\n"
        "    try:\n"
        "        req = urllib.request.Request(URL, data=data, method='POST',\n"
        f"            headers={{'Content-Type': {seed.synth.poc.content_type!r}}})\n"
        "        urllib.request.urlopen(req, timeout=3).read()\n"
        "        break\n"
        "    except urllib.error.HTTPError:\n"
        "        break\n"
        "    except Exception:\n"
        "        if time.time() > deadline:\n"
        "            break\n"
        "        time.sleep(0.3)\n"
    )

    def fake_synthesize(seed, target, given=None, **_):
        if target == "app":
            return SynthResult(
                app_files={"app.py": app_py},
                per_target={"app": TargetProvenance("rho_app_v1", "hand-crafted")})
        return SynthResult(
            poc_py=poc_py,
            per_target={"poc": TargetProvenance("rho_poc_v1", "hand-crafted")})

    monkeypatch.setattr(climod, "synthesize", fake_synthesize)
    # The seed has no fixed_version, and since 2026-12-13 a parent with no fixed-version
    # reading is rejected (no mutants). This test is about the mutants' transform ids, so
    # the fixed run reads clean here; tests/integration/test_fixed_run_docker.py runs it.
    from vexds.verify.probes import FIXED_PROBE, ROLE_DECIDES_AFFECTED, ProbeResult
    monkeypatch.setattr(climod, "fixed_run", lambda *a, **k: ProbeResult(
        FIXED_PROBE, "control", True, ROLE_DECIDES_AFFECTED, evidence={"fixed_version": "stub"}))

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
    # One mutate row per declared mutation whose form is built, each carrying its
    # own spec.id. All three are built since VCNP's dummy_function (2026-10-22).
    from vexds.build.mutate import _lookup_transform

    def built(spec):
        try:
            _lookup_transform(seed, spec)
            return True
        except NotImplementedError:
            return False
    expected = {spec.id for spec in seed.mutations if built(spec)}
    assert expected == {spec.id for spec in seed.mutations}
    assert mutate_transforms == expected, mutate_transforms
    assert "T_Delta" not in mutate_transforms
    # Every program sits in its lineage folder inside its store (<seed>/<store>/<lineage>,
    # 2026-11-25-separate-stores), its code in code/; a sample.json beside it, except a
    # refused rewrite (D_rej, obf_refused since 2026-11-26), which is not a sample
    # (vex-ds-v4-65 found this in make test-slow). Every D_rej program, and only one, has
    # a rejection record, in its row and in rejection.json.
    from vexds.store import rejection
    for r in rows:
        pdir = tmp_path / r["repo_path"]
        assert pdir.parent.name == r["store"] and pdir.parent.parent.name == seed.seed_id
        assert (pdir / "code" / "app.py").is_file()
        assert (pdir / "sample.json").is_file() == (r["rej_kind"] != rejection.OBF_REFUSED)
        assert (r["rej_kind"] is not None) == (r["store"] == "D_rej")
        assert rejection.read(pdir) == ({k: r[k] for k in dbmod.REJ_COLUMNS}
                                        if r["rej_kind"] else None)
    assert {f"mut-{t}" for t in expected} <= {Path(r["repo_path"]).name for r in rows}
