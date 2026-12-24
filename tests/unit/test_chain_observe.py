"""The eight observations, the derived predicates and the #188 audit readings over
hand-written run records (wiki/decisions/2026-12-21-vdyn-chain-observations.md). No Docker."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from vexds.verify.chain import observe as O
from vexds.verify.chain import predicates as P
from vexds.verify.chain import steps as S
from vexds.verify.chain.record import DriverRecord, EffectEvent, RunRecord, load_chain_events
from vexds.verify.chain.seedchain import Chain, ChainFunction, tracer_config

CHAIN = Chain(entry="jinja2.Template", lib_top="jinja2",
              root_cause=(ChainFunction("jinja2/env.py", "Environment.from_string"),),
              sink=("compile",), witness="filesystem")
START = {"seq": 0, "t": 100, "ev": "start", "py": "3.11.9", "lib_found": True}


def rec(chain=(), *, driver=None, effects=(), poc=(), run="x_a") -> RunRecord:
    return RunRecord(run=run, image="vuln",
                     driver=driver if driver is not None else DriverRecord("http", True, True, (200,),
                                                                           request_t=0),
                     chain=None if chain is None else [START, *chain],
                     effects=None if effects is None else list(effects),
                     poc_actions=None if poc is None else list(poc))


def ev(seq, t, kind, **fields):
    return {"seq": seq, "t": t, "ev": kind, **fields}


# ---- record ----------------------------------------------------------------------------

def test_load_chain_events_orders_by_seq_skips_a_cut_line_and_none_when_missing(tmp_path):
    f = tmp_path / "_vexds_chain.jsonl"
    f.write_text("\n".join([json.dumps(ev(1, 300, "call", role="entry", fn="f", id=1, args={})),
                            json.dumps(START), "[1, 2]", '{"seq": 2, "t": 4']) + "\n")
    events = load_chain_events(f)
    assert [e["seq"] for e in events] == [0, 1]
    assert load_chain_events(tmp_path / "missing.jsonl") is None
    (tmp_path / "empty.jsonl").write_text("")
    assert load_chain_events(tmp_path / "empty.jsonl") == []


def test_tracer_config_is_the_handoff_interface_minus_paths():
    cfg = tracer_config(CHAIN)
    assert cfg == {"lib_top": "jinja2", "lib_dist": "", "entry": {"fq_call": "jinja2.Template", "class_ctor": True},
                   "consumer_call": ["jinja2.Template"], "consumer_ctor": ["jinja2"],
                   "root_cause": [{"file": "jinja2/env.py", "function": "Environment.from_string"}],
                   "sink": {"functions": [{"file": "jinja2/env.py", "function": "Environment.from_string"}],
                            "calls": ["compile"]},
                   "caps": {"calls_per_function": 50, "repr_chars": 300}}
    assert tracer_config(replace(CHAIN, sink="entry"))["sink"] == "entry"
    # a transitive seed's c_P is its wrapper M.f, recorded apart from api_c
    assert tracer_config(replace(CHAIN, consumer_call=("cfg_pkg.render",)))["consumer_call"] == ["cfg_pkg.render"]
    assert "out" not in cfg and "site_files" not in cfg


# ---- Recv, Ok --------------------------------------------------------------------------

@pytest.mark.parametrize("started,delivered,expected", [(True, True, True), (True, False, False),
                                                         (False, True, False)])
def test_recv(started, delivered, expected):
    assert O.recv(rec(driver=DriverRecord("cli", started, delivered, exit_code=0))) is expected


def test_recv_not_measured():
    with pytest.raises(O.NotMeasured, match="Recv"):
        O.recv(rec(driver=DriverRecord("http", True, None)))
    with pytest.raises(O.NotMeasured, match="Recv"):
        O.recv(replace(rec(), driver=None))


def test_ok_returns_the_answer_beside_it():
    assert O.ok(rec(driver=DriverRecord("http", True, True, (200,), answer="hi"))) == (True, "hi")
    assert O.ok(rec(driver=DriverRecord("http", True, True, (200, 501), answer="hi"))) == (True, "hi")
    assert O.ok(rec(driver=DriverRecord("http", True, True, (500,), answer="err"))) == (False, "err")
    assert O.ok(rec(driver=DriverRecord("http", True, False, (200,))))[0] is False


def test_ok_fails_on_an_escaping_error_and_a_cli_exit():
    error = ev(1, 200, "error", exc="KeyError", msg="k", file="/app/app.py", line=9, via="excepthook")
    assert O.ok(rec([error]))[0] is False
    assert O.ok(rec(driver=DriverRecord("cli", True, True, exit_code=0)))[0] is True
    assert O.ok(rec(driver=DriverRecord("cli", True, True, exit_code=1)))[0] is False
    assert O.ok(rec(driver=DriverRecord("cli", True, True, exit_code=None)))[0] is False


def test_ok_needs_the_chain_for_err():
    with pytest.raises(O.NotMeasured, match="Err"):
        O.ok(rec(None))


# ---- Eff -------------------------------------------------------------------------------

def test_eff_is_time_ordered_and_not_measured_without_a_reading():
    got = O.eff(rec(effects=[EffectEvent("fs_region", 9), EffectEvent("fs_region", 3)]))
    assert [e.t for e in got] == [3, 9]
    assert O.eff(rec()) == []
    with pytest.raises(O.NotMeasured, match="Eff"):
        O.eff(rec(effects=None))


# ---- Exec, Err -------------------------------------------------------------------------

def test_exec_keeps_each_points_first_time():
    events = [ev(1, 300, "call", role="entry", fn="jinja2.Template", id=1, args={}),
              ev(2, 200, "call", role="entry", fn="jinja2.Template", id=2, args={}),
              ev(3, 310, "call", role="root_cause", fn="Environment.from_string", id=3, args={}),
              ev(4, 320, "line", role="sink", file="/l/jinja2/env.py", line=50, fn="x"),
              ev(5, 330, "line", role="site", file="/app/./app.py", line=7, fn="h"),
              ev(6, 340, "resolve", role="sink", fn="Other.f", found=False, reason="no such def")]
    x = O.exec_(rec(events), CHAIN)
    assert x.entry == 200
    assert x.root_cause == {"Environment.from_string": 310}
    assert x.sink == {"/l/jinja2/env.py:50": 320}
    assert x.sites == {"/app/app.py:7": 330}
    assert [str(u) for u in x.unresolved] == ["sink Other.f: no such def"]


def test_exec_with_sink_entry_takes_the_root_cause_entries():
    events = [ev(1, 310, "call", role="root_cause", fn="Environment.from_string", id=3, args={}),
              ev(2, 320, "line", role="sink", file="/l/x.py", line=1, fn="x")]
    x = O.exec_(rec(events), replace(CHAIN, sink="entry"))
    assert x.sink == {"Environment.from_string": 310}


def test_exec_and_err_not_measured_without_a_chain_or_its_start():
    for r in (rec(None), replace(rec(), chain=[])):
        with pytest.raises(O.NotMeasured, match="Exec"):
            O.exec_(r, CHAIN)
        with pytest.raises(O.NotMeasured, match="Err"):
            O.err(r)


def test_err_reads_the_raising_frame():
    errs = O.err(rec([ev(1, 200, "error", exc="NotImplementedError", msg="feature disabled",
                         file="/app/app.py", line=40, via="handler")]))
    assert [(e.point, e.exc, e.via) for e in errs] == [("/app/app.py:40", "NotImplementedError", "handler")]


# ---- Args ------------------------------------------------------------------------------

def test_args_per_chain_function_with_result_or_exception_and_request_window():
    events = [ev(1, 150, "call", role="entry", fn="jinja2.Template", id=1, args={"s": "'boot'"}),
              ev(2, 160, "return", role="entry", fn="jinja2.Template", id=1, result="<T>"),
              ev(3, 300, "call", role="entry", fn="jinja2.Template", id=2, args={"s": "'{{x}}'"}),
              ev(4, 310, "call", role="root_cause", fn="Environment.from_string", id=3, args={"src": "'{{x}}'"}),
              ev(5, 320, "raise", role="root_cause", fn="Environment.from_string", id=3, exc="TemplateSyntaxError", msg="m"),
              ev(6, 330, "return", role="entry", fn="jinja2.Template", id=2, result="<T2>")]
    whole = O.args(rec(events, driver=DriverRecord("cli", True, True, exit_code=0)))
    assert [c["args"]["s"] for c in whole["jinja2.Template"]["calls"]] == ["'boot'", "'{{x}}'"]
    req = O.args(rec(events, driver=DriverRecord("http", True, True, request_t=200)))
    tmpl = req["jinja2.Template"]
    assert tmpl["role"] == "entry" and tmpl["capped"] is False
    assert tmpl["calls"] == [{"t": 300, "args": {"s": "'{{x}}'"}, "sha": None, "short": [], "result": "<T2>"}]
    assert req["Environment.from_string"]["calls"] == [
        {"t": 310, "args": {"src": "'{{x}}'"}, "sha": None, "short": [], "exc": "TemplateSyntaxError",
         "msg": "m"}]
    assert O.args(rec(events), cap=2)["jinja2.Template"]["capped"] is True


# ---- Client ----------------------------------------------------------------------------

def test_client():
    assert O.client(rec()) is True
    assert O.client(rec(poc=[{"event": "open", "target": "/watched/x"}])) is False
    with pytest.raises(O.NotMeasured, match="Client"):
        O.client(rec(poc=None))


@pytest.mark.parametrize("audit,expected", [
    (None, False),
    ({"event": "os.system", "args": "('id',)", "via_lib": True}, True),
    ({"event": "os.system", "args": "('id',)", "via_lib": False}, False),
    ({"event": "pickle.find_class", "args": "('builtins', 'exec')", "via_lib": True}, True),
    ({"event": "pickle.find_class", "args": "('builtins', 'getattr')", "via_lib": True}, False),
    ({"event": "pickle.find_class", "args": "('posix', 'system')", "via_lib": True}, True),
])
def test_client_allowed_native_load_needs_code_execution_from_lib_in_p(audit, expected):
    chain = [] if audit is None else [ev(1, 200, "audit", **audit)]
    poc = [{"allowed_native": "ctypes.dlopen pyarrow", "library": "pyarrow"}]
    assert O.client(rec(chain, poc=poc)) is expected


# ---- Env -------------------------------------------------------------------------------

def test_env():
    assert O.env(rec()) is True
    r = rec()
    assert O.env(replace(r, chain=[{**START, "lib_found": False}])) is False
    with pytest.raises(O.NotMeasured, match="Env"):
        O.env(replace(r, chain=[{k: v for k, v in START.items() if k != "lib_found"}]))


# ---- derived predicates ----------------------------------------------------------------

def _exploit_holds(effects, sink_t, client_ok=True):
    chain = [ev(1, 5, "call", role="entry", fn="jinja2.Template", id=1, args={}),
             ev(2, 10, "call", role="root_cause", fn="Environment.from_string", id=2, args={})]
    if sink_t is not None:
        chain.append(ev(3, sink_t, "line", role="sink", file="/l/jinja2/env.py", line=50, fn="x"))
    poc = [] if client_ok else [{"event": "open", "target": "/w/x"}]
    return S.exploit(rec(chain, effects=effects, poc=poc), CHAIN)[0]


def test_exploit_is_reach_eps_and_client():
    """Exploit = Pass(P,x,eps) ∧ Client (12-22): the effect strictly after a sink hit that
    follows the root cause, and the PoC a client."""
    effects = [EffectEvent("fs_region", 50)]
    assert _exploit_holds(effects, 40) is True
    assert _exploit_holds(effects, 50) is False
    assert _exploit_holds(effects, 60) is False
    assert _exploit_holds(effects, None) is False
    assert _exploit_holds([], 40) is False
    assert _exploit_holds(effects, 40, client_ok=False) is False


# ---- the #188 audit --------------------------------------------------------------------

SINKED = [ev(1, 200, "call", role="entry", fn="jinja2.Template", id=1, args={}),
          ev(2, 210, "call", role="root_cause", fn="Environment.from_string", id=2, args={}),
          ev(3, 220, "line", role="sink", file="/l/jinja2/env.py", line=50, fn="x")]


def test_the_audit_reference_is_exploit():
    """The audit's attack on Lib@vuln decides Exploit (`steps.exploit`)."""
    assert S.exploit(rec(SINKED, effects=[EffectEvent("fs_region", 230)]), CHAIN) == (True, None)
    holds, why = S.exploit(rec(SINKED, effects=[EffectEvent("fs_region", 215)]), CHAIN)
    assert not holds and why.startswith("Pass_eps_order: ")
    assert S.exploit(rec(SINKED), CHAIN) == (False, "Pass_eps: no effect event")
    with pytest.raises(O.NotMeasured):
        S.exploit(rec(SINKED, effects=None), CHAIN)


def test_fixed_attack_readings():
    blocked = P.fixed_attack(rec(SINKED[:1]), CHAIN)
    assert (blocked.eff, blocked.recv, blocked.api_c_executed) == (False, True, True)
    persists = P.fixed_attack(rec(SINKED, effects=[EffectEvent("fs_region", 230)]), CHAIN)
    assert persists.eff is True
    blind = P.fixed_attack(rec(None, effects=None), CHAIN)
    assert (blind.eff, blind.api_c_executed) == (None, None)
    assert set(blind.not_measured) == {"Eff", "Exec"}


def test_a_transitive_c_p_not_located_on_lib_at_fix_is_not_measured():
    """Catherine's #189 review: a transitive seed's c_P (M.f) not located is "not called"
    not measured (delivery_not_recorded), as api_c's is, never attack_not_delivered."""
    chain = replace(CHAIN, consumer_call=("cfg_pkg.render",))
    gone = ev(1, 110, "resolve", role="consumer_call", fn="cfg_pkg.render", found=False, reason="no def")
    got = P.fixed_attack(rec([gone]), chain)
    assert got.api_c_executed is None and "not located: consumer_call cfg_pkg.render" in got.not_measured["Exec"]


def test_a_transitive_cnp_keeps_m_installed_so_an_unlocated_c_p_is_not_removed():
    """CNP uninstalls Lib only: its points count as not executed when unlocated, a
    transitive seed's M.f does not (Catherine's #189 review)."""
    chain = replace(CHAIN, consumer_call=("cfg_pkg.render",))
    no_lib = {**START, "lib_found": False}
    events = [ev(1, 110, "resolve", role="consumer_call", fn="cfg_pkg.render", found=False, reason="no def"),
              ev(2, 111, "resolve", role="entry", fn="jinja2.Template", found=False, reason="Lib absent")]
    r = replace(rec(events), chain=[no_lib, *events])
    ex = O.exec_(r, chain)
    assert P.not_located(ex, "CNP", "entry") is None
    assert P.not_located(ex, "CNP", "consumer_call") == "not located: consumer_call cfg_pkg.render: no def"
    with pytest.raises(S.StepNotMeasured) as exc:
        S.executions(r, chain, S.C_P, "CNP")
    assert exc.value.step == "c_P"
    assert S.executions(r, chain, S.API_C, "CNP") == ()


def test_a_trace_whose_install_failed_is_not_measured():
    """Mohannad's #189 review (update, 4): the tracer writes `start` before its hooks, and a
    second one with `error` when installing them fails: nothing after it was traced, so
    "nothing recorded" is not "nothing happened"."""
    failed = {**START, "seq": 1, "error": "KeyError: 'function'"}
    r = rec([failed])
    for read in (lambda: O.exec_(r, CHAIN), lambda: O.err(r), lambda: O.args(r), lambda: O.env(r)):
        with pytest.raises(O.NotMeasured, match="failed to install: KeyError: 'function'"):
            read()
    # The settrace fallback's second `start` (no monitoring tool id free) is no failure.
    assert O.env(rec([{**START, "seq": 1, "note": "no sys.monitoring tool id free"}])) is True


def test_recv_not_measured_when_the_driver_cannot_tell_p_started():
    """A CLI run whose tracer never started: no `run` event can tell, so Recv is not
    measured (not false, which would blame the PoC)."""
    with pytest.raises(O.NotMeasured, match="whether P started"):
        O.recv(rec(driver=DriverRecord("cli", None, None, exit_code=1)))
    r = rec(driver=DriverRecord("cli", None, None, exit_code=1))
    assert RunRecord.from_dict(r.to_dict()).driver.started is None


def test_a_forked_child_neither_hides_ps_resolves_nor_mixes_its_calls(tmp_path):
    """Prefork servers: a child writes into the same file with its own pid and seq. Its
    resolve does not override P's for the same point, and calls end by (pid, id)."""
    events = [{**START, "pid": 1},
              ev(1, 110, "resolve", role="entry", fn="jinja2.Template", found=True, pid=1),
              ev(0, 120, "fork", ppid=1, pid=2),
              ev(1, 130, "call", role="entry", fn="jinja2.Template", id=5, args={"s": "'a'"}, pid=2),
              ev(2, 131, "call", role="entry", fn="jinja2.Template", id=5, args={"s": "'b'"}, pid=1),
              ev(2, 140, "return", role="entry", fn="jinja2.Template", id=5, result="<child>", pid=2),
              ev(3, 141, "return", role="entry", fn="jinja2.Template", id=5, result="<parent>", pid=1),
              ev(3, 150, "resolve", role="entry", fn="jinja2.Template", found=False,
                 reason="not seen at run time", pid=2)]
    r = RunRecord("x_a", "vuln", DriverRecord("cli", True, True, exit_code=0), events, [], [])
    assert O.exec_(r, CHAIN).unresolved == ()
    calls = O.args(r)["jinja2.Template"]["calls"]
    assert [(c["args"]["s"], c["result"]) for c in calls] == [("'a'", "<child>"), ("'b'", "<parent>")]
    f = tmp_path / "c.jsonl"
    f.write_text("\n".join(json.dumps(e) for e in reversed(events)))
    assert [e["t"] for e in load_chain_events(f)] == sorted(e["t"] for e in events)
