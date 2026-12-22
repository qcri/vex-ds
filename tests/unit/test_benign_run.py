"""The harmless run x_h (decision 18 of wiki/decisions/2026-09-30-synth-targets.md, extended
2026-10-13; Table 2 since 2026-12-21).

V_dyn fires the SAME PoC once more with `--benign` for every sample, parent, mutant and
obfuscation alike, and the class's row of Table 2 reads it (Recv, Ok, ¬Eff, and per class
api_c, H_c, Args, Lib, Blocked_t: tests/unit/test_chain_rows.py). Here: that run's
plumbing, its captures, when it does not take place, and how blame and the metrics read
it. The model/app/Docker calls are stubbed; the flag and the capture names run for real.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from vexds.build import run
from vexds.sandbox import Sandbox
from vexds.spec.models import Seed, VexJustification
from vexds.store import progstore
from vexds.verify import dyn, gate
from vexds.verify.chain.record import RUN_ATTACK, RUN_HARMLESS, DriverRecord, RunRecord
from vexds.verify.chain.seedchain import seed_chain
from vdyn_fakes import run_obs, v_dyn as fake_v_dyn

REPO = Path(__file__).resolve().parents[2]
HTTP_SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))
STDIN_SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cli_stdin_cve_2020_14343.yaml").read_text()))
_KNOWS_BENIGN = "import sys\nBENIGN = '--benign' in sys.argv\n"


def _sandbox(tmp_path: Path) -> Sandbox:
    return Sandbox(library_purl="pkg:pypi/x", library_version="1",
                   venv_dir=Path(sys.prefix), workdir=tmp_path)


# --------------------------------------------------------------------------
# Captures: the harmless run keeps its own files
# --------------------------------------------------------------------------

ECHO_ARGS = "import sys; print('ARGS', sys.argv[1:])"


def test_a_client_gets_the_benign_flag_and_keeps_its_own_capture_files(tmp_path):
    sb = _sandbox(tmp_path)
    (tmp_path / "poc.py").write_text(ECHO_ARGS)
    dyn._run_poc_client(sb, HTTP_SEED, port_up=True)                 # attack run
    dyn._run_poc_client(sb, HTTP_SEED, port_up=True, benign=True)    # harmless run
    assert "ARGS []" in (tmp_path / "poc.stdout").read_text()
    assert "ARGS ['--benign']" in (tmp_path / "poc.benign.stdout").read_text()
    assert (tmp_path / dyn.POC_TRACE_FILE).exists()
    assert (tmp_path / dyn._capture_name(dyn.POC_TRACE_FILE, True)).exists()


def test_a_builder_gets_the_benign_flag_and_keeps_its_own_capture_files(tmp_path):
    sb = _sandbox(tmp_path)
    (tmp_path / "poc.py").write_text(
        "import sys; sys.stdout.buffer.write(b'benign' if '--benign' in sys.argv else b'attack')")
    exploit, _ = dyn._run_poc_payload(sb, STDIN_SEED)
    benign, _ = dyn._run_poc_payload(sb, STDIN_SEED, benign=True)
    assert (exploit, benign) == (b"attack", b"benign")
    assert (tmp_path / "poc.payload").read_bytes() == b"attack"
    assert (tmp_path / "poc.benign.payload").read_bytes() == b"benign"
    assert (tmp_path / "poc.benign.build.json").exists() and (tmp_path / "poc.build.json").exists()


@pytest.mark.parametrize("plain,benign", [
    ("poc.stdout", "poc.benign.stdout"), ("poc.stderr", "poc.benign.stderr"),
    ("poc.payload", "poc.benign.payload"), ("poc.build.json", "poc.benign.build.json"),
    ("app.stdout", "app.benign.stdout"), ("_vexds_chain.jsonl", "_vexds_chain.benign.jsonl"),
    ("_vexds_poc_trace.jsonl", "_vexds_poc_trace.benign.jsonl"),
])
def test_capture_names(plain, benign):
    assert dyn._capture_name(plain, False) == plain
    assert dyn._capture_name(plain, True) == benign


# --------------------------------------------------------------------------
# When the harmless run does not take place
# --------------------------------------------------------------------------


@pytest.mark.parametrize("script,why", [(None, "no poc.py"), ("print('attack')\n", "does not handle --benign")])
def test_no_harmless_run_is_not_measured_and_the_row_rejects(tmp_path, script, why):
    """A fixture's own exploit ignores unknown flags: its "harmless" run would attack again,
    so it is not taken. Every x_h predicate is then not measured, and the row rejects
    (every predicate of a row is required, decision 2026-12-21)."""
    if script is not None:
        (tmp_path / "poc.py").write_text(script)
    rec, out = dyn.harmless_run(SimpleNamespace(workdir=tmp_path), HTTP_SEED, seed_chain(HTTP_SEED))
    assert rec.run == RUN_HARMLESS and why in rec.skipped and out == {}
    from vexds.verify.chain import rows
    attack = RunRecord(RUN_ATTACK, "vuln", DriverRecord("http", True, True, (200,)),
                       [{"ev": "start", "t": 0, "seq": 0, "lib_found": True}], [], [])
    v = rows.check("VCCA", attack, rec, seed_chain(HTTP_SEED))
    x_h = [(n, w) for r, n, w in v.failed if r == RUN_HARMLESS]
    cells = rows.TABLE2["VCCA"].x_h            # Reach_H_c is named by its first step, recv
    assert [n for n, _ in x_h] == ["Reach_recv", *cells[1:]]
    assert all(why in w for _, w in x_h)


@pytest.mark.parametrize("script,knows", [
    (_KNOWS_BENIGN, True),
    ("import argparse\np = argparse.ArgumentParser(); p.add_argument('--benign')\n", True),
    ("# supports --benign\nprint('attack')\n", False),          # a comment
    ('"""Run with --benign for a harmless input."""\nprint(1)\n', False),  # a docstring
    ("print('no flag')\n", False),
    ("def broken(:\n", False),
])
def test_benign_support_is_read_from_the_code(tmp_path, script, knows):
    (tmp_path / "poc.py").write_text(script)
    assert dyn._knows_benign(tmp_path / "poc.py") is knows


# --------------------------------------------------------------------------
# Blame and the metrics
# --------------------------------------------------------------------------


def _verdict(*, effect=False, harmless_eff=(), failed=(), runnable=True):
    return SimpleNamespace(
        v_spec=SimpleNamespace(ok=True), v_stat=SimpleNamespace(ok=True), v_stat_required=True,
        v_dyn=fake_v_dyn(ok=False, failed=list(failed) or [("x_a", "Reach_eps")],
                         x_a=run_obs("x_a", started=runnable, eff=["fs_region"] if effect else []),
                         x_h=run_obs("x_h", eff=harmless_eff)))


def test_an_effect_on_the_harmless_input_is_the_pocs_fault():
    assert run.blame(_verdict(effect=True, harmless_eff=["fs_region"], failed=[("x_h", "notEff")])) == "poc"


def test_a_failure_on_the_harmless_input_is_the_apps_fault():
    assert run.blame(_verdict(failed=[("x_h", "Ok")])) == "app"


def test_an_app_that_never_ran_is_blamed_before_the_harmless_run_is_read():
    assert run.blame(_verdict(runnable=False, failed=[("x_h", "notEff")])) == "app"


@pytest.mark.parametrize("harmless_eff,state", [([], "clean"), (["fs_region"], "effect"), (None, "unmeasured")])
def test_baseline_state_reads_the_harmless_runs_effect(harmless_eff, state):
    assert run.baseline_state(_verdict(harmless_eff=harmless_eff)) == state
    assert run.baseline_state(SimpleNamespace(v_dyn=fake_v_dyn(refused="chain_incomplete"))) is None


def test_the_synth_block_counts_baseline_outcomes():
    attempts = [{"attempt": i, "admitted": a, "baseline": b, "synth_s": 0, "prompt_tokens": 0,
                 "completion_tokens": 0}
                for i, (a, b) in enumerate([(False, None), (False, "effect"), (True, "clean"),
                                            (True, "unmeasured")])]
    block = run._synth_block(attempts, SimpleNamespace(poc_kind="script"), 5.0, 25.0)
    assert block["baseline"] == {"clean": 1, "effect": 1, "unmeasured": 1}


# --------------------------------------------------------------------------
# Plumbing: verify(), the container driver, the time budget
# --------------------------------------------------------------------------


def test_verify_gives_vdyn_the_class_of_the_label(monkeypatch, tmp_path):
    from vexds.verify.spec import VSpecResult
    from vexds.verify.stat import VStatResult
    seen = {}
    monkeypatch.setattr(gate, "v_spec", lambda *a, **k: VSpecResult(ok=True, location_calls_found=1, detail="s"))
    monkeypatch.setattr(gate, "v_stat", lambda *a, **k: VStatResult(
        ok=True, rule="B506", issues_for_rule=1, raw={}, detail="t"))
    monkeypatch.setattr(gate, "v_dyn", lambda sb, seed, **k: seen.update(k) or fake_v_dyn())
    sb = SimpleNamespace(workdir=tmp_path, backend="host")
    gate.verify(sb, HTTP_SEED, "x = 1\n", expect_affected=True)
    assert seen == {"cls": "affected", "stubs": ()}
    gate.verify(sb, HTTP_SEED, "x = 1\n", expect_affected=False,
                justification=VexJustification.vulnerable_code_cannot_be_controlled_by_adversary)
    assert seen["cls"] == "VCCA"


def test_a_class_with_no_row_is_refused_before_any_run(monkeypatch, tmp_path):
    for name in ("v_spec", "v_stat", "v_dyn"):
        monkeypatch.setattr(gate, name, lambda *a, **k: pytest.fail("an oracle ran"))
    sb = SimpleNamespace(workdir=tmp_path, backend="docker", docker_image="img")
    v = gate.verify(sb, HTTP_SEED, "x = 1\n", expect_affected=False,
                    justification=VexJustification.inline_mitigations_already_exist)
    assert not v.admitted and v.v_dyn.refused == "no_row" and v.v_dyn.cause == "no_row"
    assert v.v_dyn.runs == [] and "not run" in v.v_spec.detail


def test_a_seed_whose_chain_is_incomplete_is_refused_before_any_run(monkeypatch, tmp_path):
    from vexds.sandbox import docker as dockersandbox
    monkeypatch.setattr(dockersandbox, "run_verify_container", lambda *a, **k: pytest.fail("a container ran"))
    loc = HTTP_SEED.cve.location.model_copy(update={"vulnerable_functions": [], "harmful_calls": None})
    seed = HTTP_SEED.model_copy(update={"cve": HTTP_SEED.cve.model_copy(update={"location": loc})})
    sb = SimpleNamespace(workdir=tmp_path, backend="docker", docker_image="img")
    v = gate.verify(sb, seed, "x = 1\n", expect_affected=True)
    assert not v.admitted and v.v_dyn.refused == "chain_incomplete"


def test_the_harness_spec_carries_the_label_only():
    spec = progstore.build_harness_spec(HTTP_SEED, expect_affected=False, justification=None)
    assert "baseline" not in spec and "parent_output" not in spec
    assert "parent_output" not in progstore.RUN_HARNESS and "baseline" not in progstore.RUN_HARNESS


def test_the_container_gets_two_runs_worth_of_time(monkeypatch, tmp_path):
    from vexds.sandbox import docker as dockersandbox
    budgets = []
    monkeypatch.setattr(dockersandbox, "run_verify_container",
                        lambda image, wd, **k: budgets.append(k["run_timeout_s"]) or {"docker_error": "stub"})
    sb = SimpleNamespace(workdir=tmp_path, backend="docker", docker_image="img")
    gate.verify(sb, HTTP_SEED, "x = 1\n", expect_affected=True)
    timeout = HTTP_SEED.verification.v_dyn.timeout_seconds
    assert budgets == [2 * timeout + 60 + 30]


def test_a_longer_start_wait_grows_each_launchs_envelope_and_the_default_keeps_it(monkeypatch, tmp_path):
    # #104 review: two 60 s waits did not fit the 110 s envelope. The excess over the
    # default 8 s is added once per launch (two launches); a default seed's envelope is unchanged.
    from vexds.sandbox import docker as dockersandbox
    budgets = []
    monkeypatch.setattr(dockersandbox, "run_verify_container",
                        lambda image, wd, **k: budgets.append(k["run_timeout_s"]) or {"docker_error": "stub"})
    sb = SimpleNamespace(workdir=tmp_path, backend="docker", docker_image="img")
    heavy = HTTP_SEED.model_copy(deep=True)
    heavy.verification.v_dyn.start_timeout_seconds = 60.0
    for seed in (HTTP_SEED, heavy):
        gate.verify(sb, seed, "x = 1\n", expect_affected=True)
    plain, big = budgets
    assert big - plain == 104
    assert gate.start_wait_extra_s(HTTP_SEED) == 0
    assert json.loads((tmp_path / "harness.json").read_text())["expect_affected"] is True
