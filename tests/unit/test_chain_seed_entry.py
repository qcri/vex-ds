"""A seed's api_c (`fq_call`, `Head.name`) reaches the real tracer module-qualified
(`seedchain.entry_path` with `cve.location.module`): from a Seed, through
`seedchain.tracer_config`, to the tracer in a subprocess on the toy library `chainlib`
(tests/fixtures/chain_tracer/), and on to the row. Review of 2026-12-21: a bare `Head.name`
never resolved, which would have rejected the affected run of most committed seeds."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from vexds.spec.models import LibraryFunction, load_seed
from vexds.verify.chain import rows as R
from vexds.verify.chain.record import DriverRecord, RunRecord, load_chain_events
from vexds.verify.chain.seedchain import entry_path, seed_chain, tracer_config

ROOT = Path(__file__).resolve().parents[2]
TRACER = ROOT / "src" / "vexds" / "verify" / "chain" / "tracer.py"
FIX = ROOT / "tests" / "fixtures" / "chain_tracer"
SEED = ROOT / "tests" / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"


@pytest.mark.parametrize("module,fq_call,path", [
    ("yaml", "yaml.load", "yaml.load"),
    ("pyarrow.parquet", "parquet.read_table", "pyarrow.parquet.read_table"),
    ("fpdf", "FPDF.image", "fpdf.FPDF.image"),
    ("dulwich.merge_drivers", "ProcessMergeDriver.merge", "dulwich.merge_drivers.ProcessMergeDriver.merge"),
    ("jwt", "jwt.PyJWKClient", "jwt.PyJWKClient"),
    ("", "yaml.load", "yaml.load"),
])
def test_entry_path(module, fq_call, path):
    assert entry_path(module, fq_call) == path


def _seed(fq_call: str):
    seed = load_seed(SEED)
    loc = seed.cve.location.model_copy(update={
        "module": "chainlib", "fq_call": fq_call,
        "vulnerable_functions": [LibraryFunction(file="chainlib/core.py", function="render_source")],
        "harmful_calls": ["_shell.run"]})
    return seed.model_copy(update={"cve": seed.cve.model_copy(update={"location": loc})})


def _trace(tmp_path: Path, seed) -> list[dict]:
    work = tmp_path / "work"
    work.mkdir()
    shutil.copy(TRACER, work / "tracer.py")
    shutil.copy(FIX / "apps" / "app_chain.py", work / "app_chain.py")
    out = work / "_vexds_chain.jsonl"
    cfg = {"out": str(out), **tracer_config(seed_chain(seed)), "site_files": []}
    (work / "cfg.json").write_text(json.dumps(cfg))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "VIRTUAL_ENV"))}
    env.update(PYTHONPATH=str(FIX / "site-packages"), PYTHONDONTWRITEBYTECODE="1",
               VEXDS_CHAIN_CONFIG=str(work / "cfg.json"))
    proc = subprocess.run([sys.executable, "tracer.py", "app_chain.py", "ctor"], cwd=work, env=env,
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    return load_chain_events(out)


def _run(name: str, events: list[dict]) -> RunRecord:
    return RunRecord(run=name, image="vuln", driver=DriverRecord("http", True, True, (200,), request_t=0),
                     chain=events, effects=[], poc_actions=[])


def test_a_head_name_fq_call_is_traced(tmp_path):
    seed = _seed("Template.render")
    assert seed_chain(seed).entry == "chainlib.Template.render"
    events = _trace(tmp_path, seed)
    res = [e for e in events if e["ev"] == "resolve" and e["role"] == "entry"]
    assert res and res[-1]["found"] is True, res
    calls = [e for e in events if e["ev"] == "call" and e["role"] == "entry"]
    assert calls and calls[0]["fn"] == "chainlib.Template.render"
    # api_c ran: VCCA's Pass(api_c) holds on it.
    v = R.check("VCCA", _run("x_a", events), _run("x_h", events), seed_chain(seed))
    assert "x_a:Pass_api_c" not in v.causes, v.detail


def test_an_unresolvable_fq_call_is_not_located_and_the_row_rejects(tmp_path):
    seed = _seed("Template.nosuch")
    events = _trace(tmp_path, seed)
    res = [e for e in events if e["ev"] == "resolve" and e["role"] == "entry"]
    assert res and res[-1]["found"] is False, res
    assert not [e for e in events if e["ev"] == "call" and e["role"] == "entry"]
    chain = seed_chain(seed)
    # api_c not located: no site ran (this app has none), so Blocked fails at the site;
    # Pass(api_c) fails.
    v = R.check("VCNIEP", _run("x_a", events), _run("x_h", events), chain)
    assert v.causes == ["x_a:Blocked_site", "x_h:Blocked_site"]
    v = R.check("VCCA", _run("x_a", events), _run("x_h", events), chain)
    assert "x_a:Pass_api_c" in v.causes and "not located: entry" in v.detail


# ---- the receiver's constructor (RQ1 rerun 12-22: dulwich's VCCA) -------------------------

DRIVER_APP = (FIX / "apps" / "app_driver.py").read_text()


def _driver_seed():
    seed = load_seed(SEED)
    loc = seed.cve.location.model_copy(update={
        "module": "chainlib.drivers", "symbol": "ProcessMergeDriver.merge", "fq_call": "ProcessMergeDriver.merge",
        "vulnerable_functions": [LibraryFunction(file="chainlib/drivers.py", function="ProcessMergeDriver.merge")],
        "harmful_calls": "entry"})
    return seed.model_copy(update={"cve": seed.cve.model_copy(update={"location": loc})})


def test_the_receivers_constructor_is_recorded_and_vcca_takes_its_arguments(tmp_path):
    """c_P is a method (`ProcessMergeDriver.merge`) called on a receiver built on another
    line with the command: the tracer records the class's constructor too (`consumer_ctor`),
    parent_c_p_calls hands it to the mutator as `ProcessMergeDriver.__init__`, and VCCA's
    mutant takes the harmless run's values for both calls (the 11-25 build admitted it)."""
    from types import SimpleNamespace

    from vdyn_fakes import v_dyn as fake_v_dyn
    from vexds.build.mutate import MutationContext, _apply_constant_arg
    from vexds.build.run import parent_c_p_calls
    from vexds.verify.chain import observe as O

    seed = _driver_seed()
    chain = seed_chain(seed)
    assert chain.c_p_heads == ("chainlib.drivers.ProcessMergeDriver",)
    work = tmp_path / "work"
    work.mkdir()
    shutil.copy(TRACER, work / "tracer.py")
    shutil.copy(FIX / "apps" / "app_driver.py", work / "app_driver.py")
    out = work / "_vexds_chain.jsonl"
    (work / "cfg.json").write_text(json.dumps({"out": str(out), **tracer_config(chain), "site_files": [],
                                               "capture_args": True}))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "VIRTUAL_ENV"))}
    env.update(PYTHONPATH=str(FIX / "site-packages"), PYTHONDONTWRITEBYTECODE="1",
               VEXDS_CHAIN_CONFIG=str(work / "cfg.json"))
    proc = subprocess.run([sys.executable, "tracer.py", "app_driver.py", "a.txt"], cwd=work, env=env,
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    events = load_chain_events(out)
    (ctor,) = [e for e in events if e["ev"] == "call" and e["role"] == "consumer_ctor"]
    assert ctor["fn"] == "chainlib.drivers.ProcessMergeDriver"
    assert ctor["args"] == {"command": "'echo %P > %A'", "name": "'test'"}
    xh = RunRecord(run="x_h", image="vuln", driver=DriverRecord("http", True, True, (200,), request_t=0),
                   chain=events, effects=[], poc_actions=[])
    v = SimpleNamespace(v_dyn=fake_v_dyn(x_h=O.observations(xh, chain)))
    calls = parent_c_p_calls(v, seed)
    assert {c["qualname"] for c in calls} == {"ProcessMergeDriver.merge", "ProcessMergeDriver.__init__"}
    out_src, n = _apply_constant_arg(DRIVER_APP, seed.cve.location, MutationContext(c_p_calls=calls))
    assert n >= 1
    assert "ProcessMergeDriver(command='echo %P > %A', name='test')" in out_src
    assert "driver.merge(path='a.txt')" in out_src
