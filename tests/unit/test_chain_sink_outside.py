"""The sink H_c may lie outside the root cause F_c (Jawed, 2026-12-21; decision page, 12-21
(later)): mlflow's `_send_artifact` is not in `_create_model_version`. The tracer takes the
sink's functions apart from F_c; here an mlflow-like toy (tests/fixtures/chain_tracer,
`chainlib.store`): the root cause `register` stores the path in one request, and the sink,
the `open` in `fetch` (not a root cause), runs in a later request, so the seed's sink is
`reached: later` (decision page 2026-12-28-sink-functions; a sink the root cause calls is in
test_chain_sink_below.py). The real tracer runs in a subprocess; Exploit and the affected row
hold on its trace."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from vexds.verify.chain import steps as S
from vexds.verify.chain import rows as R
from vexds.verify.chain.record import DriverRecord, EffectEvent, RunRecord, load_chain_events
from vexds.verify.chain.seedchain import Chain, ChainFunction, tracer_config

ROOT = Path(__file__).resolve().parents[2]
TRACER = ROOT / "src" / "vexds" / "verify" / "chain" / "tracer.py"
FIX = ROOT / "tests" / "fixtures" / "chain_tracer"

CHAIN = Chain(entry="chainlib.register", lib_top="chainlib",
              root_cause=(ChainFunction("chainlib/store.py", "register"),),
              sink=("open",), witness="filesystem", fq_call="chainlib.register",
              sink_functions=(ChainFunction("chainlib/store.py", "fetch"),), sink_later=True)


def _trace(tmp_path: Path, chain: Chain) -> list[dict]:
    work = tmp_path / "work"
    work.mkdir()
    shutil.copy(TRACER, work / "tracer.py")
    shutil.copy(FIX / "apps" / "app_chain.py", work / "app_chain.py")
    (work / "data.txt").write_text("hello\n")
    out = work / "_vexds_chain.jsonl"
    (work / "cfg.json").write_text(json.dumps({"out": str(out), **tracer_config(chain), "site_files": []}))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "VIRTUAL_ENV"))}
    env.update(PYTHONPATH=str(FIX / "site-packages"), PYTHONDONTWRITEBYTECODE="1",
               VEXDS_CHAIN_CONFIG=str(work / "cfg.json"))
    proc = subprocess.run([sys.executable, "tracer.py", "app_chain.py", "mlflow", "data.txt"],
                          cwd=work, env=env, capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    return load_chain_events(out)


def test_the_tracer_config_takes_the_sinks_functions_apart_from_f_c():
    cfg = tracer_config(CHAIN)
    assert cfg["root_cause"] == [{"file": "chainlib/store.py", "function": "register"}]
    assert cfg["sink"] == {"functions": [{"file": "chainlib/store.py", "function": "fetch"}],
                           "calls": ["open"]}


def test_a_sink_outside_the_root_cause_is_traced_and_the_affected_row_holds(tmp_path):
    events = _trace(tmp_path, CHAIN)
    sink = [e for e in events if e["ev"] == "line" and e["role"] == "sink"]
    assert sink and {e["fn"] for e in sink} == {"fetch"}
    assert not [e for e in events if e["ev"] == "call" and e.get("fn") == "fetch"]   # not a root cause
    rc = [e for e in events if e["ev"] == "call" and e["role"] == "root_cause"]
    assert [e["fn"] for e in rc] == ["register"] and rc[0]["t"] < sink[0]["t"]
    # The request starts before register (the first request); the effect follows the sink.
    request_t = min(e["t"] for e in events if e["ev"] == "call") - 1
    effect = EffectEvent("fs_region", max(e["t"] for e in events) + 1, {"file": "pwned"})
    xa = RunRecord("x_a", "vuln", DriverRecord("http", True, True, (200,), request_t=request_t),
                   events, [effect], [])
    assert S.exploit(xa, CHAIN) == (True, None)
    xh = RunRecord("x_h", "vuln", DriverRecord("http", True, True, (200,), request_t=request_t),
                   events, [], [])
    v = R.check("affected", xa, xh, CHAIN)
    assert v.holds, v.detail


def test_without_its_own_functions_the_sink_is_looked_for_in_f_c_only(tmp_path):
    """Today's seed format: the sink's calls in the root causes. `register` holds no `open`,
    so H_c is not located and the affected row rejects naming the sink."""
    events = _trace(tmp_path, Chain(**{**CHAIN.__dict__, "sink_functions": None}))
    assert not [e for e in events if e["ev"] == "line" and e["role"] == "sink"]
    (res,) = [e for e in events if e["ev"] == "resolve" and e["role"] == "sink"]
    assert res["fn"] == "register" and res["found"] is False and res["holds_none"] is True
