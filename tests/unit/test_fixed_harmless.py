"""The harmless input on the fixed version (Jawed, 2026-12-10).

linuxfabrik-lib at 5.0.0, same app and PoC: the fixed run read measured, no effect,
app_ran -- a pass -- while the handler had raised TypeError (5.0.0's shell_exec takes
only argv lists) and the PoC saw a dropped connection. The harmless input
(`poc.py --benign`) in the same fixed container gives `benign_handled` failed with
errors ["TypeError"]. The rule:

| harmless input on the fixed version | PoC: no effect | PoC: effect |
|---|---|---|
| handled                             | pass           | reject: effect |
| measured, not handled               | unavailable "the app fails on the fixed version" | reject: effect |
| no reading                          | pass (as before, recorded) | reject: effect |

Since 2026-12-13 (part G) an unavailable reading is rejected too (`fixed_run_unavailable`),
and an effect on the fixed version rejects even when the harmless input fails (part H).
No Docker: the container is stubbed.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from vexds.build import run
from vexds.sandbox import docker as dockersandbox
from vexds.spec.models import Seed
from vexds.verify import gate
from vexds.verify.probes import FIXED_PROBE, HANDLED_PROBE, ROLE_DECIDES_AFFECTED, ProbeResult

REPO = Path(__file__).resolve().parents[2]
SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))


def _seed() -> Seed:
    return SEED.model_copy(update={"library": SEED.library.model_copy(update={"fixed_version": "6.0.1"})})


def _poc(effect: bool) -> ProbeResult:
    """The PoC's fixed_no_effect reading: triggered = no effect seen."""
    return ProbeResult(FIXED_PROBE, "control", not effect, ROLE_DECIDES_AFFECTED,
                       evidence={"effect_seen": effect, "app_ran": True, "fixed_version": "6.0.1"})


def _harmless(handled: bool | None, errors=()) -> ProbeResult:
    """benign_handled on the fixed version; None: not measured (no --benign)."""
    if handled is None:
        return ProbeResult(HANDLED_PROBE, "rerun", False, ROLE_DECIDES_AFFECTED, measured=False,
                           evidence={"reason": "poc.py does not handle --benign"})
    return ProbeResult(HANDLED_PROBE, "rerun", handled, ROLE_DECIDES_AFFECTED,
                       evidence={"errors": list(errors), "statuses": [200] if handled else [],
                                 "transport": "http"})


class _V:
    """The parts of a VerdictBreakdown apply_fixed_reading touches."""
    def __init__(self):
        self.v_dyn = SimpleNamespace(probes=[], detail="", ok=True)

    @property
    def admitted(self):
        return self.v_dyn.ok


def _outcome(reading: ProbeResult) -> str:
    v = _V()
    admitted = gate.apply_fixed_reading(v, reading)
    state = run.fixed_state(reading)
    assert (state == "clean") is admitted          # anything but a pass rejects (part G)
    return {"clean": "pass", "fires": "reject", "unavailable": "unavailable"}[state]


@pytest.mark.parametrize("handled, effect, outcome", [
    (True, False, "pass"),
    (True, True, "reject"),
    (False, False, "unavailable"),          # linuxfabrik 5.0.0: the false pass
    (False, True, "reject"),                # the effect decides (part H)
    (None, False, "pass"),                  # no harmless reading: as before
    (None, True, "reject"),
])
def test_the_table(handled, effect, outcome):
    reading = gate.with_harmless(_poc(effect), _harmless(handled, errors=() if handled else ["TypeError"]))
    assert _outcome(reading) == outcome
    h = reading.evidence["harmless"]
    assert h["measured"] is (handled is not None)
    if outcome == "unavailable":
        assert reading.evidence["reason"] == gate.FIXED_APP_FAILS
        assert gate.unavailable_kind(reading.evidence["reason"]) == "app fails on the fixed version"
        assert h["errors"] == ["TypeError"] and reading.evidence["poc_reading"]["triggered"] is True
        assert reading.evidence["fixed_version"] == "6.0.1"


def test_a_poc_request_that_raised_still_passes_when_the_harmless_input_is_handled():
    """A fix may block the attack by raising: the PoC run's own errors decide nothing."""
    poc = _poc(effect=False)
    poc.evidence["unhandled_errors"] = ["ValueError"]
    assert _outcome(gate.with_harmless(poc, _harmless(True))) == "pass"


def test_no_harmless_reading_at_all_is_recorded_as_not_measured():
    """An older container prints no `harmless`: the reading as before."""
    reading = gate.with_harmless(_poc(effect=False), None)
    assert reading.measured and reading.triggered
    assert reading.evidence["harmless"] == {"measured": False, "reason": "no harmless reading"}


def _sandbox(tmp_path):
    wd = tmp_path / "wd"
    wd.mkdir()
    (wd / "app.py").write_text("print('app')\n")
    (wd / "poc.py").write_text("import sys\nBENIGN = '--benign' in sys.argv\n")
    return SimpleNamespace(workdir=wd, backend="docker")


def test_the_fixed_run_reads_both_runs_of_the_container(tmp_path, monkeypatch):
    """linuxfabrik's reading at 5.0.0, end to end through fixed_run (container stubbed)."""
    monkeypatch.setattr(dockersandbox, "ensure_cve_image", lambda *a, **k: "img")
    seen = {}

    def container(image, wd, **k):
        seen["timeout"] = k["run_timeout_s"]
        return {"fixed": _poc(effect=False).to_dict(),
                "harmless": _harmless(False, errors=["TypeError"]).to_dict()}

    monkeypatch.setattr(dockersandbox, "run_verify_container", container)
    seed = _seed()
    r = gate.fixed_run(_sandbox(tmp_path), seed)
    assert not r.measured and r.evidence["reason"] == gate.FIXED_APP_FAILS
    assert r.evidence["harmless"] == {"measured": True, "triggered": False, "errors": ["TypeError"],
                                      "statuses": []}
    assert seen["timeout"] >= 2 * seed.verification.v_dyn.timeout_seconds    # two runs


def test_the_driver_runs_the_harmless_input_with_vdyns_benign_run():
    compile(gate.FIXED_DRIVER, gate.FIXED_DRIVER_FILE, "exec")
    assert "_benign_run(sandbox, seed, expect_affected=True" in gate.FIXED_DRIVER
    assert "HANDLED_PROBE" in gate.FIXED_DRIVER and '"harmless"' in gate.FIXED_DRIVER


def test_metrics_keep_the_harmless_reading_beside_the_reason():
    reading = gate.with_harmless(_poc(effect=False), _harmless(False, errors=["TypeError"]))
    rec = run.fixed_run_record(reading)
    assert rec["fixed_run"] == "unavailable" and rec["fixed_run_reason"] == gate.FIXED_APP_FAILS
    assert rec["fixed_run_installed"] == "6.0.1" and rec["fixed_run_harmless"]["errors"] == ["TypeError"]
    ok = run.fixed_run_record(gate.with_harmless(_poc(effect=False), _harmless(True)))
    assert ok["fixed_run"] == "clean" and "fixed_run_reason" not in ok
    assert ok["fixed_run_harmless"]["triggered"] is True


def test_the_summary_counts_an_app_that_fails_on_the_fixed_version():
    out = gate.fixed_run_summary([("linuxfabrik", "unavailable", gate.FIXED_APP_FAILS),
                                  ("banks", "clean", None)])
    assert out["by_reason"] == {"app fails on the fixed version": 1} and out["no_fixed_run"] == 1


def test_an_obfuscated_variant_whose_app_fails_on_the_fixed_version_is_rejected_and_says_why(tmp_path, monkeypatch):
    """The obfuscated variants of an affected parent get the fixed run too (run.py): an app
    that fails the harmless input there gives no reading, which rejects the variant (part G),
    and its metrics entry keeps the reason and the harmless reading beside fixed_run."""
    from tests.unit.test_obfuscate import _emit
    fails = gate.with_harmless(_poc(effect=False), _harmless(False, errors=["TypeError"]))
    metrics, _, samples, _ = _emit(tmp_path, monkeypatch, fixed=fails, calls=[])
    (entry,) = metrics
    assert entry["fixed_run"] == "unavailable" and entry["label_preserved"] is False
    assert entry["fixed_run_reason"] == gate.FIXED_APP_FAILS
    assert entry["fixed_run_harmless"]["errors"] == ["TypeError"]
    json.dumps(entry)
    (sample,) = samples
    assert sample["vex"]["statements"][0]["status"] == "under_investigation"
