"""A sink below the root cause (the sink-below and three-function chains of #190; decision page
2026-12-28-sink-functions): the seed names the sink's own functions (`sink.sink_functions`),
and V_dyn counts a hit in one only when a root-cause call is on the stack, unless the seed's
sink is `reached: later` (the mlflow-like case, test_chain_sink_outside.py).

The toy (tests/fixtures/chain_tracer, `chainlib.below`) is dulwich-like: the root cause `load`
calls the shared helper `read_file`, which holds the `open`; `preview`, not a root cause,
calls the same helper. The real tracer runs in a subprocess, on each Python the `py` fixture
finds (settrace up to 3.11, sys.monitoring from 3.12)."""

from __future__ import annotations

import shutil

import pytest
import yaml
from pydantic import ValidationError

from vexds.paths import REPO_ROOT
from vexds.spec.adapt import to_seed
from vexds.spec.v2 import SeedBundle, Sink
from vexds.verify.chain import observe as O
from vexds.verify.chain import steps as S
from vexds.verify.chain.record import DriverRecord, RunRecord
from vexds.verify.chain.seedchain import Chain, ChainFunction, seed_chain, tracer_config

from test_chain_tracer import py, run_app  # noqa: F401  (the fixture: each Python found)

BELOW = "chainlib/below.py"
CHAIN = Chain(entry="chainlib.below.load", lib_top="chainlib",
              root_cause=(ChainFunction(BELOW, "load"),), sink=("open",), witness="file_read",
              fq_call="below.load", sink_functions=(ChainFunction(BELOW, "read_file"),))
EXAMPLE = REPO_ROOT / "tests/fixtures/seeds_v2/ply-cve-2025-56005"


def _run(py, tmp_path, scenario, chain=CHAIN, cap=50):
    cfg = tracer_config(chain, calls_per_function=cap)
    run = run_app(py, tmp_path, "app_chain.py", scenario, "data.txt", fq=chain.entry,
                  root=[(f.file, f.function) for f in chain.root_cause],
                  caps=cfg["caps"], extra={"sink": cfg["sink"]})
    assert run.proc.returncode == 0, run.proc.stderr
    record = RunRecord("x_h", "vuln", DriverRecord("cli", True, True, ()), run.events, [], [])
    return run.events, record


def _sink_lines(events):
    return [e for e in events if e["ev"] == "line" and e["role"] == "sink"]


def _per_call(lines, calls):
    """The hits one call of the helper writes: one, or two on 3.12+ for this `with open(...)`
    (main's tracer does the same; not what these tests are about)."""
    k, rest = divmod(len(lines), calls)
    assert rest == 0 and k in (1, 2), len(lines)
    return k


# ---- the seed format ---------------------------------------------------------------------------

def _bundle(tmp_path, **sink):
    """The v2 example seed with a root cause, its harmful call and `sink` added."""
    draft = tmp_path / EXAMPLE.name
    shutil.copytree(EXAMPLE, draft)
    doc = yaml.safe_load((draft / "seed.yaml").read_text())
    doc["library"]["upstream_fix"] = "3.12"
    doc["sink"].update(vulnerable_functions=[{"ply/yacc.py": "yacc"}], harmful_calls=["open"], **sink)
    (draft / "seed.yaml").write_text(yaml.safe_dump(doc))
    return SeedBundle.load(draft)


def test_a_seed_names_the_sinks_functions_and_the_chain_looks_for_the_sink_there(tmp_path):
    chain = seed_chain(to_seed(_bundle(tmp_path, sink_functions=[{"ply/yacc.py": "read_table"}])))
    assert chain.root_cause == (ChainFunction("ply/yacc.py", "yacc"),)
    assert chain.sink_functions == (ChainFunction("ply/yacc.py", "read_table"),)
    assert not chain.sink_later
    assert tracer_config(chain)["sink"] == {
        "functions": [{"file": "ply/yacc.py", "function": "read_table"}], "calls": ["open"],
        "under_root_cause": True}


def test_a_sink_reached_later_is_not_checked_against_the_stack(tmp_path):
    chain = seed_chain(to_seed(_bundle(tmp_path, sink_functions=[{"ply/yacc.py": "read_table"}],
                                       reached="later")))
    assert chain.sink_later
    assert "under_root_cause" not in tracer_config(chain)["sink"]


def test_without_sink_functions_a_seed_keeps_todays_chain(tmp_path):
    chain = seed_chain(to_seed(_bundle(tmp_path)))
    assert chain.sink_functions is None and not chain.sink_later
    assert tracer_config(chain)["sink"] == {
        "functions": [{"file": "ply/yacc.py", "function": "yacc"}], "calls": ["open"]}


@pytest.mark.parametrize("sink, why", [
    ({"vulnerable_functions": [{"a.py": "f"}], "harmful_calls": "entry",
      "sink_functions": [{"a.py": "g"}]}, "harmful_calls must list the calls"),
    ({"vulnerable_functions": [{"a.py": "f"}], "sink_functions": [{"a.py": "g"}]},
     "harmful_calls must list the calls"),
    ({"harmful_calls": ["open"], "sink_functions": [{"a.py": "g"}]}, "no vulnerable_functions"),
    ({"vulnerable_functions": [{"a.py": "f"}], "harmful_calls": ["open"], "reached": "later"},
     "`later` is for a sink in its own functions"),
])
def test_sink_functions_need_a_root_cause_and_the_calls_to_look_for(sink, why):
    with pytest.raises(ValidationError, match=why):
        Sink.model_validate({"module": "a", "fq_call": "a.f", **sink})


# ---- the tracer and the trace's reading --------------------------------------------------------

def test_only_the_sinks_hits_under_the_root_cause_count(py, tmp_path):
    """`preview` reads the file three times through the helper, then `load` once: only the
    last hit is H_c; the others are kept as where the harmful call ran instead."""
    events, record = _run(py, tmp_path, "below")
    lines = _sink_lines(events)
    k = _per_call(lines, 4)
    assert [e["under_rc"] for e in lines] == [False] * 3 * k + [True] * k
    under = [e["t"] for e in lines if e["under_rc"]]
    (rc,) = [e for e in events if e["ev"] == "call" and e["role"] == "root_cause"]
    ex = O.exec_(record, CHAIN)
    (point,) = ex.sink
    assert ex.sink[point] == under[0] > rc["t"]
    assert ex.sink_elsewhere == {point: lines[0]["t"]}
    assert S._execs(record, CHAIN, S.H_C).times == tuple(under)


def test_a_sink_reached_only_from_elsewhere_is_not_executed(py, tmp_path):
    events, record = _run(py, tmp_path, "below_other")
    assert _sink_lines(events) and all(e["under_rc"] is False for e in _sink_lines(events))
    ex = O.exec_(record, CHAIN)
    assert ex.sink == {} and ex.sink_elsewhere
    assert S._execs(record, CHAIN, S.H_C).times == ()


def test_hits_from_elsewhere_do_not_use_up_the_cap_of_the_hits_under_the_root_cause(py, tmp_path):
    events, record = _run(py, tmp_path, "below", cap=2)
    k = _per_call(_sink_lines(_run(py, tmp_path / "all", "below")[0]), 4)
    assert [e["under_rc"] for e in _sink_lines(events)] == [False, False] + [True] * k
    caps = [e for e in events if e["ev"] == "cap" and e["role"] == "sink"]
    assert [e["under_rc"] for e in caps] == [False]
    assert O.exec_(record, CHAIN).sink


def test_a_sink_reached_later_counts_every_hit(py, tmp_path):
    later = Chain(**{**CHAIN.__dict__, "sink_later": True})
    events, record = _run(py, tmp_path, "below", chain=later)
    lines = _sink_lines(events)
    _per_call(lines, 4)
    assert not any("under_rc" in e for e in lines)
    assert set(O.exec_(record, later).sink.values()) == {lines[0]["t"]}


def test_a_sink_function_that_is_a_root_cause_is_not_checked(py, tmp_path):
    """The helper listed as a root cause too: its hits are the root cause's own, as before."""
    both = Chain(**{**CHAIN.__dict__, "root_cause": (ChainFunction(BELOW, "load"),
                                                     ChainFunction(BELOW, "read_file"))})
    events, _ = _run(py, tmp_path, "below", chain=both)
    _per_call(_sink_lines(events), 4)
    assert not any("under_rc" in e for e in _sink_lines(events))
