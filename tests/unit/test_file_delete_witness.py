"""The `file_delete` witness (Jawed, 2026-12-21; gitpython CVE-2026-44243 deletes a file and
no witness saw a deletion): V_dyn plants a marker in the watched directory before the run
(`effects.DeletedMarker`); Eff holds when it is gone after the run, at the time an inotify
watcher saw it removed (Catherine's #189 review: the chain tracer's audit event of the
removal fires before the syscall, a failed one too, so it names how, never when). Gone with
no watcher event: Eff holds, its time is unknown, and Exploit is not measured, so an
affected sample is rejected naming it. The bootstrap and the tracer run for real (a
subprocess), no Docker."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

from vexds.spec.models import Seed, VDynSpec
from vexds.spec.v2 import VDyn
from vexds.verify import dyn
from vexds.verify.chain import effects as E
from vexds.verify.chain import observe
from vexds.verify.chain import steps as S
from vexds.verify.chain import rows as R
from vexds.verify.chain.record import DriverRecord, EffectEvent, RunRecord, load_chain_events
from vexds.verify.chain.seedchain import Chain, ChainFunction

REPO = Path(__file__).resolve().parents[2]
CHAIN_DIR = Path(dyn.__file__).resolve().parent / "chain"
SEED = Seed.model_validate(yaml.safe_load((REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))
CHAIN = Chain(entry="m.f", lib_top="m", root_cause=(ChainFunction("m.py", "f"),), sink="entry",
              witness="file_delete")


def _seed() -> Seed:
    vd = SEED.verification.v_dyn.model_copy(update={"witness": "file_delete"})
    return SEED.model_copy(update={"verification": SEED.verification.model_copy(update={"v_dyn": vd})})


# ---- the seed and the prompt ----------------------------------------------------------

def test_file_delete_is_an_allowed_witness_in_both_seed_formats():
    assert VDynSpec(witness="file_delete").witness == "file_delete"
    assert VDyn(witness="file_delete").witness == "file_delete"
    with pytest.raises(Exception):
        VDynSpec(witness="file_moved")


def test_the_prompt_names_the_marker_and_forbids_touching_it():
    seed = _seed()
    assert isinstance(E.channel_for(seed), E.DeletedMarker)
    assert E.effect_text(seed) == (f"The app deletes the file {E.DELETE_MARKER}. It exists before your "
                                   "script runs; your script must not delete, move or open it.")
    assert E.delete_canary_paths(seed) == [E.DELETE_MARKER] and E.delete_canary_paths(SEED) == []
    assert E.read_canary_paths(seed) == [] and E.poc_forbidden_ports(seed) == []


# ---- the channel ----------------------------------------------------------------------

def _marker(tmp_path: Path) -> E.DeletedMarker:
    m = E.DeletedMarker(str(tmp_path / "watch" / "marker.txt"))
    m.prepare()
    return m


def test_the_marker_is_planted_deletable_by_another_user(tmp_path):
    m = _marker(tmp_path)
    assert m.path.read_text().startswith("vexds-marker ")
    assert stat.S_IMODE(m.path.parent.stat().st_mode) == 0o777 and stat.S_IMODE(m.path.stat().st_mode) == 0o666


def test_a_marker_still_there_is_no_effect(tmp_path):
    assert _marker(tmp_path).events([]) == []


def test_a_marker_gone_is_the_effect_at_the_time_the_watcher_saw_it_removed(tmp_path):
    m = _marker(tmp_path)
    t0 = time.time_ns()
    m.path.unlink()
    time.sleep(0.05)
    m.stop()
    chain = [{"ev": "audit", "t": 50, "event": "os.remove", "args": str(m.path), "via_lib": True, "delete": True},
             {"ev": "audit", "t": 40, "event": "open", "args": "/x", "via_lib": True}]
    (ev,) = m.events(chain)
    assert ev.channel == E.FILE_DELETE and ev.t >= t0 and ev.detail["time"] == "inotify"
    assert (ev.detail["by"], ev.detail["via_lib"]) == ("os.remove", True)   # how, from the audit event


def test_a_marker_gone_with_no_removal_event_is_still_timed_by_the_watcher(tmp_path):
    m = _marker(tmp_path)
    m.path.unlink()
    time.sleep(0.05)
    m.stop()
    (ev,) = m.events([])
    assert ev.t is not None and "by" not in ev.detail
    assert m.events(None)[0].t == ev.t               # no chain trace: still gone, still timed


def test_a_marker_the_watcher_did_not_see_removed_has_an_unknown_time(tmp_path, monkeypatch):
    class Blind:
        ok, gone = False, {}

        def __init__(self, *a, **k):
            pass

        def close(self):
            pass

    monkeypatch.setattr(E, "_Inotify", Blind)
    m = _marker(tmp_path)
    m.path.unlink()
    m.stop()
    chain = [{"ev": "audit", "t": 50, "event": "os.remove", "args": str(m.path), "via_lib": True, "delete": True}]
    (ev,) = m.events(chain)
    assert ev.t is None and ev.detail["time"] == "unknown" and ev.detail["by"] == "os.remove"


def test_the_folder_removed_or_moved_away_is_the_marker_removed(tmp_path):
    m = _marker(tmp_path)
    t0 = time.time_ns()
    m.path.parent.rename(tmp_path / "moved")
    time.sleep(0.05)
    m.stop()
    (ev,) = m.events([])
    assert ev.t is not None and ev.t >= t0


def test_a_marker_that_could_not_be_planted_gives_no_reading(tmp_path):
    (tmp_path / "file").write_text("x")
    m = E.DeletedMarker(str(tmp_path / "file" / "watch" / "marker.txt"))
    m.prepare()
    assert m.events([]) is None


# ---- the rows ----------------------------------------------------------------------------

def _run(name: str, effects, *, sink_t: int = 20) -> RunRecord:
    chain = [{"ev": "start", "t": 0, "seq": 0, "lib_found": True},
             {"ev": "call", "t": 10, "seq": 1, "role": "entry", "fn": "m.f", "id": 1, "args": {}},
             {"ev": "call", "t": sink_t, "seq": 2, "role": "root_cause", "fn": "f", "id": 2, "args": {}}]
    return RunRecord(name, "vuln", DriverRecord("http", True, True, (200,), request_t=5), chain, effects, [])


def test_a_known_removal_after_the_sink_is_an_exploit():
    xa = _run("x_a", [EffectEvent(E.FILE_DELETE, 30)])
    assert S.exploit(xa, CHAIN) == (True, None)
    assert R.check("affected", xa, _run("x_h", []), CHAIN).holds


def test_an_unknown_time_holds_eff_but_leaves_exploit_not_measured():
    xa = _run("x_a", [EffectEvent(E.FILE_DELETE, None, {"time": "unknown"})])
    assert observe.eff(xa)                                   # Eff holds
    with pytest.raises(observe.NotMeasured, match="unknown time"):
        S.exploit(xa, CHAIN)
    v = R.check("affected", xa, _run("x_h", []), CHAIN)
    assert v.causes == ["x_a:Pass_eps"] and "not measured" in v.detail
    # not Eff stays strict: a not_affected run with the marker gone fails it, time or not
    v = R.check("VCCA", _run("x_a", [EffectEvent(E.FILE_DELETE, None)]), _run("x_h", []), CHAIN)
    assert "x_a:notEff" in v.causes
    assert RunRecord.from_dict(xa.to_dict()).effects[0].t is None


# ---- the tracer's removal events, in P -------------------------------------------------

def _run_app(tmp_path: Path, body: str) -> tuple[list[dict], list[EffectEvent] | None]:
    work = tmp_path / "work"
    work.mkdir()
    marker = E.DeletedMarker(str(tmp_path / "watch" / "marker.txt"))
    marker.prepare()
    (work / "app.py").write_text(f"import os, shutil\nMARKER = {str(marker.path)!r}\n{body}\n")
    shutil.copyfile(CHAIN_DIR / "tracer.py", work / dyn.TRACER_FILE)
    shutil.copyfile(CHAIN_DIR / "bootstrap.py", work / dyn.BOOT_FILE)
    out = work / "_vexds_chain.jsonl"
    (work / dyn.CHAIN_CONFIG_FILE).write_text(json.dumps({
        "out": str(out), "lib_top": "no_such_lib", "entry": {}, "root_cause": [], "sink": "entry",
        "site_files": [], "delete_canary": [str(marker.path)]}))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "VIRTUAL_ENV"))}
    env.update(VEXDS_CHAIN_CONFIG=str(work / dyn.CHAIN_CONFIG_FILE), VEXDS_APP_PATH=str(work / "app.py"))
    proc = subprocess.run([sys.executable, dyn.BOOT_FILE], cwd=work, env=env, capture_output=True,
                          text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    time.sleep(0.05)
    marker.stop()
    chain = load_chain_events(out)
    return chain, marker.events(chain)


@pytest.mark.parametrize("body,event", [
    ("os.remove(MARKER)", "os.remove"),
    ("os.unlink(MARKER)", "os.remove"),
    ("os.chdir(os.path.dirname(MARKER))\nos.unlink('marker.txt')", "os.remove"),   # a relative name
    ("shutil.rmtree(os.path.dirname(MARKER))", "shutil.rmtree"),                 # the folder holding it
    ("os.rename(MARKER, MARKER + '.gone')", "os.rename"),                          # moved away
    ("os.replace(MARKER, '/tmp/elsewhere-' + str(os.getpid()))", "os.rename"),
])
def test_the_removal_in_p_is_timed_by_the_watcher_and_named_by_its_audit_event(tmp_path, body, event):
    chain, effects = _run_app(tmp_path, body)
    removals = [e for e in chain if e["ev"] == "audit" and e.get("delete")]
    assert removals and removals[0]["event"] == event
    (ev,) = effects
    assert ev.t >= removals[0]["t"] and ev.detail["by"] == event and ev.detail["time"] == "inotify"


def test_failed_removals_before_the_real_one_do_not_time_it(tmp_path):
    """Catherine's #189 review: the audit event fires before the syscall, so a failed rmdir
    of the marker's (non-empty) folder stamped an earlier time, and with the 10-event budget
    a loop of failed attempts dropped the real one. The watcher times the real removal."""
    body = ("import time\nfor _ in range(12):\n    try:\n        os.rmdir(os.path.dirname(MARKER))\n"
            "    except OSError:\n        pass\ntime.sleep(0.05)\nos.remove(MARKER)")
    chain, effects = _run_app(tmp_path, body)
    removals = [e for e in chain if e["ev"] == "audit" and e.get("delete")]
    assert len(removals) == 10 and {e["event"] for e in removals} == {"os.rmdir"}   # the budget
    (ev,) = effects
    assert ev.t > max(e["t"] for e in removals) + 40_000_000


def test_other_removals_are_not_recorded(tmp_path):
    chain, effects = _run_app(tmp_path, "open(MARKER + '.x', 'w').close()\nos.remove(MARKER + '.x')")
    assert not [e for e in chain if e["ev"] == "audit" and e.get("delete")] and effects == []


def test_a_removal_outside_p_has_no_audit_event_but_a_time(tmp_path):
    chain, effects = _run_app(tmp_path, "import subprocess\nsubprocess.run(['rm', MARKER], check=True)")
    (ev,) = effects
    assert ev.t is not None and "by" not in ev.detail
