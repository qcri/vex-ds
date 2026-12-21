"""The harmless input on the fixed version (Jawed, 2026-12-10).

linuxfabrik-lib at 5.0.0, same app and PoC: the fixed run read measured, no effect,
app_ran -- a pass -- while the handler had raised TypeError (5.0.0's shell_exec takes
only argv lists) and the PoC saw a dropped connection. The harmless input
(`poc.py --benign`) in the same fixed container is not Ok (the TypeError escaped to
http.server's handler). The reading (`gate.fixed_reading`) (recorded only since #186; `vexds audit fixed`
is the audit that judges a PoC on the fixed version):

| harmless input on the fixed version | PoC: no effect | PoC: effect |
|---|---|---|
| Ok                                  | no effect      | effect      |
| not Ok                              | unavailable "the app fails on the fixed version" | same |
| Ok not measured                     | no effect (recorded) | effect |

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
from vexds.verify.chain.record import RunRecord, skipped_run
from vexds.verify.chain.seedchain import seed_chain
from vdyn_fakes import run_record, v_dyn as fake_v_dyn

REPO = Path(__file__).resolve().parents[2]
SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))


def _seed() -> Seed:
    return SEED.model_copy(update={"library": SEED.library.model_copy(update={"fixed_version": "6.0.1"})})


def _harmless(ok: bool | None) -> RunRecord:
    """The harmless run on the fixed version; None: it did not take place (no --benign)."""
    if ok is None:
        return skipped_run("x_h", "fix", "poc.py does not handle --benign")
    return RunRecord.from_dict(run_record("x_h", ok=ok))


def _reading(ok: bool | None, effect: bool) -> dict:
    return gate.fixed_reading(RunRecord.from_dict(run_record("x_a", effect=effect)), _harmless(ok),
                              seed_chain(SEED), "6.0.1")


class _V:
    """The parts of a VerdictBreakdown record_fixed_reading touches."""
    def __init__(self):
        self.v_dyn = fake_v_dyn(ok=True)

    @property
    def admitted(self):
        return self.v_dyn.ok


def _outcome(reading: dict) -> str:
    v = _V()
    gate.record_fixed_reading(v, reading)
    assert v.admitted and v.v_dyn.fixed == reading      # recorded, never a rejection (#186)
    return {"clean": "no effect", "fires": "effect", "unavailable": "unavailable"}[run.fixed_state(reading)]


@pytest.mark.parametrize("ok, effect, outcome", [
    (True, False, "no effect"),
    (True, True, "effect"),
    (False, False, "unavailable"),          # linuxfabrik 5.0.0: the false "no effect"
    (False, True, "unavailable"),
    (None, False, "no effect"),             # no harmless run: the attack's reading
    (None, True, "effect"),
])
def test_the_table(ok, effect, outcome):
    reading = _reading(ok, effect)
    assert _outcome(reading) == outcome
    assert reading["harmless_ok"] is ok and reading["fixed_version"] == "6.0.1"
    if outcome == "unavailable":
        assert reading["reason"] == gate.FIXED_APP_FAILS
        assert gate.unavailable_kind(reading["reason"]) == "app fails on the fixed version"
        assert reading["eff"] is effect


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
        return {"x_a": run_record("x_a"), "x_h": run_record("x_h", ok=False)}

    monkeypatch.setattr(dockersandbox, "run_verify_container", container)
    seed = _seed()
    r = gate.fixed_run(_sandbox(tmp_path), seed)
    assert (r["state"], r["reason"], r["harmless_ok"]) == ("unavailable", gate.FIXED_APP_FAILS, False)
    assert seen["timeout"] >= 2 * seed.verification.v_dyn.timeout_seconds    # two runs


def test_metrics_keep_the_harmless_reading_beside_the_reason():
    rec = run.fixed_run_record(_reading(False, False))
    assert rec["fixed_run"] == "unavailable" and rec["fixed_run_reason"] == gate.FIXED_APP_FAILS
    assert rec["fixed_run_installed"] == "6.0.1" and rec["fixed_run_harmless"] == {"ok": False}
    ok = run.fixed_run_record(_reading(True, False))
    assert ok["fixed_run"] == "clean" and "fixed_run_reason" not in ok
    assert ok["fixed_run_harmless"] == {"ok": True}


def test_the_summary_counts_an_app_that_fails_on_the_fixed_version():
    out = gate.fixed_run_summary([("linuxfabrik", "unavailable", gate.FIXED_APP_FAILS),
                                  ("banks", "clean", None)])
    assert out["by_reason"] == {"app fails on the fixed version": 1} and out["no_fixed_run"] == 1


def test_an_obfuscated_variant_whose_app_fails_on_the_fixed_version_is_kept_and_says_why(tmp_path, monkeypatch):
    """The obfuscated variants of an affected parent get the fixed run too (run.py): an app
    that fails the harmless input there keeps the variant (unavailable), and its metrics
    entry keeps the reason and the harmless reading beside fixed_run."""
    from tests.unit.test_obfuscate import _emit
    fails = _reading(False, True)
    metrics, _, samples, _ = _emit(tmp_path, monkeypatch, fixed=fails, calls=[])    # --fixed-run
    (entry,) = metrics
    assert entry["fixed_run"] == "unavailable" and entry["label_preserved"] is True
    assert entry["fixed_run_reason"] == gate.FIXED_APP_FAILS
    assert entry["fixed_run_harmless"] == {"ok": False}
    json.dumps(entry)
    (sample,) = samples
    assert sample["vex"]["statements"][0]["status"] == "affected"
