"""The benign baseline (decision 18 of wiki/decisions/2026-09-30-synth-targets.md).

After a candidate affected program passes, V_dyn fires the SAME PoC once more with
`--benign` and records whether the effect appeared. RECORDED ONLY to start: the
reading never changes a verdict until its role is flipped to `attribution`.

The model/app/Docker calls are stubbed; the benign flag, the capture names and the
builder/client runs use real subprocesses.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from vexds.build import run
from vexds.sandbox import Sandbox
from vexds.spec.models import Seed
from vexds.store import progstore
from vexds.verify import dyn, gate
from vexds.verify.dyn import VDynResult
from vexds.verify.probes import (
    BASELINE_PROBE, ROLE_ATTRIBUTION, ROLE_SUPPORTING, ProbeResult)

REPO = Path(__file__).resolve().parents[2]
HTTP_SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))
STDIN_SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cli_stdin_cve_2020_14343.yaml").read_text()))


def _sandbox(tmp_path: Path) -> Sandbox:
    return Sandbox(library_purl="pkg:pypi/x", library_version="1",
                   venv_dir=Path(sys.prefix), workdir=tmp_path)


# --------------------------------------------------------------------------
# `--benign` reaches the script, and its captures do not clobber the exploit run's
# --------------------------------------------------------------------------


ECHO_ARGS = "import sys; print('ARGS', sys.argv[1:])"


def test_a_client_gets_the_benign_flag_and_keeps_its_own_capture_files(tmp_path):
    sb = _sandbox(tmp_path)
    (tmp_path / "poc.py").write_text(ECHO_ARGS)
    dyn._run_poc_client(sb, HTTP_SEED, port_up=True, nonce="n1")                 # exploit run
    dyn._run_poc_client(sb, HTTP_SEED, port_up=True, nonce="n2", benign=True)    # baseline run
    assert "ARGS []" in (tmp_path / "poc.stdout").read_text()
    assert "ARGS ['--benign']" in (tmp_path / "poc.benign.stdout").read_text()
    assert (tmp_path / "poc.nonce").read_text() == "n1"          # not overwritten
    assert (tmp_path / "poc.benign.nonce").read_text() == "n2"


def test_a_builder_gets_the_benign_flag_and_keeps_its_own_capture_files(tmp_path):
    sb = _sandbox(tmp_path)
    (tmp_path / "poc.py").write_text(
        "import sys; sys.stdout.buffer.write(b'benign' if '--benign' in sys.argv else b'attack')")
    exploit, _ = dyn._run_poc_payload(sb, STDIN_SEED, nonce="n1")
    benign, _ = dyn._run_poc_payload(sb, STDIN_SEED, nonce="n2", benign=True)
    assert (exploit, benign) == (b"attack", b"benign")
    assert (tmp_path / "poc.payload").read_bytes() == b"attack"
    assert (tmp_path / "poc.benign.payload").read_bytes() == b"benign"
    assert (tmp_path / "poc.benign.build.json").exists() and (tmp_path / "poc.build.json").exists()


@pytest.mark.parametrize("plain,benign", [
    ("poc.stdout", "poc.benign.stdout"), ("poc.stderr", "poc.benign.stderr"),
    ("poc.nonce", "poc.benign.nonce"), ("poc.payload", "poc.benign.payload"),
])
def test_capture_names(plain, benign):
    assert dyn._capture_name(plain, False) == plain
    assert dyn._capture_name(plain, True) == benign


# --------------------------------------------------------------------------
# The wrapper: when it runs, what it reads
# --------------------------------------------------------------------------


def _main(ok=True, probes=None):
    return VDynResult(ok=ok, location_reached=True, side_effect_observed=ok, runnable=True,
                      server_exit_code=0, duration_s=0.1, detail="main run", probes=probes or [
                          ProbeResult("fs_region", "integrity", ok, "required"),
                          ProbeResult("runnable", "liveness", True, "liveness")])


def _benign(effect=False, runnable=True):
    return VDynResult(ok=False, location_reached=False, side_effect_observed=effect,
                      runnable=runnable, server_exit_code=0, duration_s=0.1, detail="benign run")


_KNOWS_BENIGN = "import sys\nBENIGN = '--benign' in sys.argv\n"


class Stub:
    """Replaces dyn.v_dyn: first call = the exploit run, second = the baseline."""

    def __init__(self, main, benign=None, boom=False):
        self.main, self.benign, self.boom, self.calls = main, benign, boom, []

    def __call__(self, sandbox, seed, *, expect_reached, benign=False):
        self.calls.append({"expect_reached": expect_reached, "benign": benign})
        if not benign:
            return self.main
        if self.boom:
            raise RuntimeError("docker fell over")
        return self.benign


def _baselined(monkeypatch, tmp_path, stub, *, script=_KNOWS_BENIGN, baseline=True,
               expect_reached=True):
    if script is not None:
        (tmp_path / "poc.py").write_text(script)
    monkeypatch.setattr(dyn, "v_dyn", stub)
    return dyn.v_dyn_baselined(SimpleNamespace(workdir=tmp_path), HTTP_SEED,
                               expect_reached=expect_reached, baseline=baseline)


def _reading(res):
    return res.probe(BASELINE_PROBE)


def test_a_clean_baseline_is_recorded(monkeypatch, tmp_path):
    stub = Stub(_main(), _benign(effect=False))
    res = _baselined(monkeypatch, tmp_path, stub)
    r = _reading(res)
    assert r.measured and r.triggered and r.role == ROLE_SUPPORTING
    assert r.evidence["effect_seen"] is False and r.evidence["app_ran"] is True
    assert stub.calls == [{"expect_reached": True, "benign": False},
                          {"expect_reached": False, "benign": True}]
    assert res.ok and "benign_baseline=True(supporting)" in res.detail


def test_an_effect_in_the_benign_run_is_recorded_but_does_not_reject(monkeypatch, tmp_path):
    """RECORDED ONLY: a failed baseline changes nothing about the verdict."""
    res = _baselined(monkeypatch, tmp_path, Stub(_main(), _benign(effect=True)))
    r = _reading(res)
    assert r.measured and not r.triggered and r.evidence["effect_seen"] is True
    assert res.ok is True
    assert "REJECTED" not in res.detail


@pytest.mark.parametrize("why,kwargs", [
    ("not requested", dict(baseline=False)),
    ("a not_affected program", dict(expect_reached=False)),
])
def test_it_does_not_run_when_it_cannot_matter(monkeypatch, tmp_path, why, kwargs):
    stub = Stub(_main(), _benign())
    res = _baselined(monkeypatch, tmp_path, stub, **kwargs)
    assert _reading(res) is None and len(stub.calls) == 1, why


def test_it_does_not_run_when_the_exploit_run_already_failed(monkeypatch, tmp_path):
    stub = Stub(_main(ok=False), _benign())
    res = _baselined(monkeypatch, tmp_path, stub)
    assert _reading(res) is None and len(stub.calls) == 1 and res.ok is False


def test_no_script_is_unmeasured_and_costs_no_run(monkeypatch, tmp_path):
    stub = Stub(_main(), _benign())
    res = _baselined(monkeypatch, tmp_path, stub, script=None)
    r = _reading(res)
    assert not r.measured and not r.triggered and r.evidence["reason"] == "no poc.py"
    assert len(stub.calls) == 1


def test_a_script_that_ignores_benign_is_unmeasured_not_failed(monkeypatch, tmp_path):
    """A fixture's own proven exploit does not know `--benign`: its 'benign' run
    would just exploit again and falsely fail the baseline. So it abstains."""
    stub = Stub(_main(), _benign(effect=True))
    res = _baselined(monkeypatch, tmp_path, stub, script="print('no flag handling')\n")
    r = _reading(res)
    assert not r.measured and "--benign" in r.evidence["reason"]
    assert len(stub.calls) == 1 and res.ok


def test_an_app_that_never_started_in_the_benign_run_proves_nothing(monkeypatch, tmp_path):
    res = _baselined(monkeypatch, tmp_path, Stub(_main(), _benign(effect=False, runnable=False)))
    r = _reading(res)
    assert not r.measured and not r.triggered and "did not run" in r.evidence["reason"]


def test_a_baseline_run_that_blows_up_is_unmeasured_not_an_exception(monkeypatch, tmp_path):
    res = _baselined(monkeypatch, tmp_path, Stub(_main(), boom=True))
    r = _reading(res)
    assert not r.measured and "RuntimeError" in r.evidence["reason"] and res.ok


# --------------------------------------------------------------------------
# Flipping the role makes it decisive -- on a MEASURED failure only
# --------------------------------------------------------------------------


@pytest.fixture
def decisive(monkeypatch):
    monkeypatch.setattr(dyn, "BASELINE_ROLE", ROLE_ATTRIBUTION)


def test_decisive_a_measured_failure_rejects(monkeypatch, tmp_path, decisive):
    res = _baselined(monkeypatch, tmp_path, Stub(_main(), _benign(effect=True)))
    assert res.ok is False
    assert "REJECTED" in res.detail and BASELINE_PROBE in res.detail


def test_decisive_a_clean_baseline_still_admits(monkeypatch, tmp_path, decisive):
    assert _baselined(monkeypatch, tmp_path, Stub(_main(), _benign(effect=False))).ok is True


@pytest.mark.parametrize("script,benign", [
    ("print('no flag')\n", _benign(effect=True)),              # script ignores --benign
    (_KNOWS_BENIGN, _benign(effect=False, runnable=False)),   # app did not start
])
def test_decisive_an_unmeasured_baseline_abstains(monkeypatch, tmp_path, decisive, script, benign):
    res = _baselined(monkeypatch, tmp_path, Stub(_main(), benign), script=script)
    assert not _reading(res).measured
    assert res.ok is True, "an unmeasured baseline must never reject"


def test_decisive_it_cannot_rescue_a_failed_exploit_run(monkeypatch, tmp_path, decisive):
    assert _baselined(monkeypatch, tmp_path, Stub(_main(ok=False), _benign())).ok is False


# --------------------------------------------------------------------------
# blame, the attempt record and the metrics
# --------------------------------------------------------------------------


def _verdict(baseline=None, effect=True, runnable=True):
    readings = {
        None: None,
        "clean": SimpleNamespace(measured=True, triggered=True),
        "effect": SimpleNamespace(measured=True, triggered=False),
        "unmeasured": SimpleNamespace(measured=False, triggered=False),
    }
    return SimpleNamespace(
        v_spec=SimpleNamespace(ok=True), v_stat=SimpleNamespace(ok=True), v_stat_required=True,
        v_dyn=SimpleNamespace(
            runnable=runnable, side_effect_observed=effect,
            probe=lambda name: readings[baseline] if name == BASELINE_PROBE else None))


@pytest.mark.parametrize("baseline,effect,expected", [
    ("effect", True, "poc"),         # the 'harmless' input was an exploit
    ("effect", False, "poc"),
    ("clean", True, "app"),          # clean baseline: falls through to the old rule
    ("unmeasured", True, "app"),     # no reading: old rule
    (None, True, "app"),
    (None, False, "poc"),
])
def test_blame(baseline, effect, expected):
    assert run.blame(_verdict(baseline, effect)) == expected


def test_an_app_that_never_ran_is_blamed_before_the_baseline_is_read():
    assert run.blame(_verdict("effect", runnable=False)) == "app"


@pytest.mark.parametrize("baseline,state", [
    (None, None), ("clean", "clean"), ("effect", "effect"), ("unmeasured", "unmeasured")])
def test_baseline_state(baseline, state):
    assert run.baseline_state(_verdict(baseline)) == state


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


def test_verify_forwards_the_flag_to_vdyn(monkeypatch, tmp_path):
    from vexds.verify.spec import VSpecResult
    from vexds.verify.stat import VStatResult
    seen = {}
    monkeypatch.setattr(gate, "v_spec", lambda *a, **k: VSpecResult(ok=True, location_calls_found=1, detail="s"))
    monkeypatch.setattr(gate, "v_stat", lambda *a, **k: VStatResult(
        ok=True, rule="B506", issues_for_rule=1, raw={}, detail="t"))
    monkeypatch.setattr(gate, "v_dyn_baselined", lambda sb, seed, **k: seen.update(k) or _main())
    sb = SimpleNamespace(workdir=tmp_path, backend="host")
    gate.verify(sb, HTTP_SEED, "x = 1\n", expect_affected=True, baseline=True)
    assert seen == {"expect_reached": True, "baseline": True}
    gate.verify(sb, HTTP_SEED, "x = 1\n", expect_affected=True)
    assert seen["baseline"] is False


def test_the_harness_spec_carries_the_flag():
    off = progstore.build_harness_spec(HTTP_SEED, expect_affected=True, justification=None)
    on = progstore.build_harness_spec(HTTP_SEED, expect_affected=True, justification=None,
                                      baseline=True)
    assert off["baseline"] is False and on["baseline"] is True
    assert 'baseline=bool(spec.get("baseline", False))' in progstore.RUN_HARNESS


def test_the_container_gets_a_second_runs_worth_of_time(monkeypatch, tmp_path):
    from vexds.sandbox import docker as dockersandbox
    budgets = []
    monkeypatch.setattr(dockersandbox, "run_verify_container",
                        lambda image, wd, **k: budgets.append(k["run_timeout_s"]) or {"docker_error": "stub"})
    sb = SimpleNamespace(workdir=tmp_path, backend="docker", docker_image="img")
    gate.verify(sb, HTTP_SEED, "x = 1\n", expect_affected=True)
    gate.verify(sb, HTTP_SEED, "x = 1\n", expect_affected=True, baseline=True)
    timeout = HTTP_SEED.verification.v_dyn.timeout_seconds
    assert budgets[1] - budgets[0] == timeout + 30
    import json
    assert json.loads((tmp_path / "harness.json").read_text())["baseline"] is True


def test_the_reading_is_recorded_not_a_catalogue_probe():
    """It is derived from a second run, so it is not in `_select` or the catalogue."""
    from vexds.verify.probes import load_catalogue, probes_for
    assert BASELINE_PROBE not in load_catalogue()["probes"]
    assert BASELINE_PROBE not in {p.name for p in probes_for(HTTP_SEED)}


# --------------------------------------------------------------------------
# PR #33 review: the flag is read from code, and the exploit run's records survive
# --------------------------------------------------------------------------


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


def test_the_benign_run_does_not_overwrite_the_exploit_runs_audit_records(monkeypatch, tmp_path):
    from vexds.verify.probes import APP_AUDIT_FILE, POC_TRACE_FILE
    for name in (POC_TRACE_FILE, APP_AUDIT_FILE):
        (tmp_path / name).write_text("exploit run\n")

    class Writes(Stub):
        def __call__(self, sandbox, seed, *, expect_reached, benign=False):
            if benign:
                for name in (POC_TRACE_FILE, APP_AUDIT_FILE):
                    (tmp_path / name).write_text("benign run\n")
            return super().__call__(sandbox, seed, expect_reached=expect_reached, benign=benign)

    _baselined(monkeypatch, tmp_path, Writes(_main(), _benign()))
    for name in (POC_TRACE_FILE, APP_AUDIT_FILE):
        assert (tmp_path / name).read_text() == "exploit run\n", name
        assert (tmp_path / dyn._benign_record_name(name)).read_text() == "benign run\n", name
    assert dyn._benign_record_name("_vexds_poc_trace.jsonl") == "_vexds_poc_trace.benign.jsonl"
