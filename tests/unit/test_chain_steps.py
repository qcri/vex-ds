"""Pass(P,x,s) and Halt(P,x,s) over hand-written chain traces (decision page, 12-22: Table 2
written over the chain). The rows that use them: tests/unit/test_chain_rows.py."""

from __future__ import annotations

from dataclasses import replace

import pytest

from vexds.verify.chain import steps as S
from vexds.verify.chain.record import DriverRecord, EffectEvent, RunRecord
from vexds.verify.chain.seedchain import Chain, ChainFunction

CHAIN = Chain(entry="lib.api", lib_top="lib", root_cause=(ChainFunction("lib/core.py", "rc"),),
              sink=("eval",), witness="filesystem")
TRANSITIVE = replace(CHAIN, consumer_call=("m.f",))
START = {"ev": "start", "t": 0, "seq": 0, "lib_found": True}
#: The tracer's resolve of the sink line (H_c located: Halt reads "H_c ∉ Exec" on it).
SINK_FOUND = {"ev": "resolve", "t": 0, "seq": 1, "role": "sink", "fn": "rc", "found": True,
              "callee": "eval", "file": "/l/lib/core.py", "line": 9}


def call(t, role, fn, id_):
    return {"ev": "call", "t": t, "role": role, "fn": fn, "id": id_, "args": {}}


def line(t):
    return {"ev": "line", "t": t, "role": "sink", "fn": "rc", "file": "/l/lib/core.py", "line": 9}


def rec(*events, effects=(), request_t=5, transport="http") -> RunRecord:
    return RunRecord("x_a", "vuln", DriverRecord(transport, True, True, (200,), request_t=request_t),
                     [START, SINK_FOUND, *events], list(effects), [])


CHAINED = (call(10, "entry", "lib.api", 1), call(20, "root_cause", "rc", 2), line(30))


def test_steps_of_a_direct_seed_have_no_c_p():
    assert S.steps_of(CHAIN) == ("recv", "api_c", "F_c", "H_c", "eps")
    assert S.steps_of(TRANSITIVE) == S.STEPS
    assert S.c_p_step(CHAIN) == "api_c" and S.c_p_step(TRANSITIVE) == "c_P"


def test_reach_follows_the_chain_in_order():
    r = rec(*CHAINED, effects=[EffectEvent("fs_region", 40)])
    for step in S.steps_of(CHAIN):
        assert S.passes(r, CHAIN, step).holds, step
    assert S.passes(r, CHAIN, "c_P").holds                 # c_P is api_c when direct


@pytest.mark.parametrize("effects,step,order", [
    ([], "eps", False),
    ([EffectEvent("fs_region", 30)], "eps", True),        # strictly after the sink
    ([EffectEvent("fs_region", 25)], "eps", True),
])
def test_reach_eps_names_a_missing_or_early_effect(effects, step, order):
    got = S.passes(rec(*CHAINED, effects=effects), CHAIN, "eps")
    assert (got.holds, got.step, got.order) == (False, step, order)
    assert got.name("Pass") == "Pass_eps" + ("_order" if order else "")


def test_eps_is_the_first_effect_event():
    """12-23 (Catherine's #189 point 7): ε_c's time is the first effect event. An effect from
    the app at t=500, the sink at t=1000, another effect at t=2000: rejected, out of order."""
    early = rec(call(100, "entry", "lib.api", 1), call(200, "root_cause", "rc", 2), line(1000),
                effects=[EffectEvent("fs_region", 500), EffectEvent("fs_region", 2000)])
    got = S.passes(early, CHAIN, "eps")
    assert (got.holds, got.name("Pass")) == (False, "Pass_eps_order")
    assert "first effect event (t=500)" in got.reason
    assert S.exploit(early, CHAIN)[0] is False
    # The first effect after the sink: holds, whatever follows.
    late = replace(early, effects=[EffectEvent("fs_region", 1500), EffectEvent("fs_region", 2000)])
    assert S.passes(late, CHAIN, "eps").holds and S.exploit(late, CHAIN) == (True, None)


def test_an_unknown_time_beside_an_early_known_effect_still_fails_the_order():
    """A known effect at or before the sink already fails the order: the unknown one cannot
    be earlier than the first. With only later known effects, the first is not known."""
    r = rec(*CHAINED, effects=[EffectEvent("fs_region", 25), EffectEvent("file_delete", None)])
    assert S.passes(r, CHAIN, "eps").name("Pass") == "Pass_eps_order"
    with pytest.raises(S.StepNotMeasured, match="unknown time"):
        S.passes(rec(*CHAINED, effects=[EffectEvent("fs_region", 40), EffectEvent("file_delete", None)]),
                 CHAIN, "eps")


def test_reach_chooses_any_execution_greedily():
    # A sink line at start-up (before recv) and again later: the later one is taken.
    r = rec(line(1), *CHAINED, effects=[EffectEvent("fs_region", 35)])
    assert S.passes(r, CHAIN, "eps").holds
    # api_c only at start-up: executed, but never after recv
    got = S.passes(rec(call(1, "entry", "lib.api", 1)), CHAIN, "api_c")
    assert (got.step, got.order) == ("api_c", True) and "never at or after recv" in got.reason


def test_one_activation_shares_its_time_across_roles():
    """api_c that is itself the root cause: one call event per role, the root cause's first."""
    chain = replace(CHAIN, root_cause=(ChainFunction("lib/core.py", "api"),), sink="entry")
    r = rec(call(10, "root_cause", "api", 1), call(11, "entry", "lib.api", 1),
            effects=[EffectEvent("fs_region", 20)])
    assert S.passes(r, chain, "eps").holds


def test_a_capped_step_with_no_execution_in_order_is_not_measured():
    r = rec({"ev": "cap", "t": 2, "role": "entry", "fn": "lib.api", "limit": 50})
    with pytest.raises(S.StepNotMeasured) as exc:
        S.passes(r, CHAIN, "api_c")
    assert exc.value.step == "api_c" and "cap was reached" in str(exc.value)


def test_an_effect_at_an_unknown_time_is_not_measured():
    with pytest.raises(S.StepNotMeasured, match="unknown time") as exc:
        S.passes(rec(*CHAINED, effects=[EffectEvent("file_delete", None)]), CHAIN, "eps")
    assert exc.value.step == "eps"


def test_recv_is_the_request_time_or_the_cli_run_event():
    assert S.passes(rec(*CHAINED), CHAIN, "H_c").holds
    with pytest.raises(S.StepNotMeasured, match="no request time"):
        S.passes(rec(*CHAINED, request_t=None), CHAIN, "recv")
    cli = rec({"ev": "run", "t": 5, "app": "app.py"}, *CHAINED, request_t=None, transport="cli")
    assert S.passes(cli, CHAIN, "H_c").holds
    with pytest.raises(S.StepNotMeasured, match="`run` event"):
        S.passes(rec(*CHAINED, request_t=None, transport="cli"), CHAIN, "recv")
    undelivered = replace(rec(*CHAINED), driver=DriverRecord("http", True, False, (200,), request_t=5))
    got = S.passes(undelivered, CHAIN, "api_c")
    assert (got.step, got.order) == ("recv", False)


def test_a_transitive_chain_takes_c_p_first():
    r = rec(call(8, "consumer_call", "m.f", 1), *CHAINED)
    assert S.passes(r, TRANSITIVE, "H_c").holds
    got = S.passes(rec(*CHAINED), TRANSITIVE, "api_c")
    assert (got.step, got.holds) == ("c_P", False)


def test_halt_needs_the_next_step_never_to_run_in_the_whole_run():
    stub = {"ev": "resolve", "t": 1, "role": "sink", "fn": "rc", "found": False, "stub": True}
    vcnp = rec(stub, call(10, "entry", "lib.api", 1), call(20, "root_cause", "rc", 2))
    assert S.halt(vcnp, CHAIN, "F_c", "VCNP").holds
    got = S.halt(rec(*CHAINED), CHAIN, "F_c", "VCNP")
    assert (got.holds, got.step, got.ran) == (False, "H_c", True)
    # api_c at start-up still counts against Halt(recv)
    got = S.halt(rec(call(1, "entry", "lib.api", 1)), CHAIN, "recv", "VCNIEP")
    assert (got.step, got.ran) == ("api_c", True)


def test_halt_on_an_unlocated_point_is_measured_only_where_the_mutation_removes_it():
    gone = {"ev": "resolve", "t": 1, "role": "entry", "fn": "lib.api", "found": False, "reason": "absent"}
    no_lib = replace(rec(gone), chain=[{**START, "lib_found": False}, gone])
    assert S.halt(no_lib, CHAIN, "recv", "CNP").holds
    with pytest.raises(S.StepNotMeasured, match="not located: entry lib.api") as exc:
        S.halt(rec(gone), CHAIN, "recv", "VCNIEP")
    assert exc.value.step == "api_c"


def test_exploit_is_reach_eps_and_client():
    r = rec(*CHAINED, effects=[EffectEvent("fs_region", 40)])
    assert S.exploit(r, CHAIN) == (True, None)
    acted = replace(r, poc_actions=[{"event": "open", "target": "/w"}])
    assert S.exploit(acted, CHAIN)[1].startswith("Client")
    assert S.exploit(rec(*CHAINED), CHAIN) == (False, "Pass_eps: no effect event")


# ---- σ_t and Blocked (12-22) -----------------------------------------------------------

def site(t, line=40):
    return {"ev": "line", "t": t, "role": "site", "fn": "h", "file": "/app/app.py", "line": line}


def err(t, line=40):
    return {"ev": "error", "t": t, "exc": "NotImplementedError", "msg": "", "file": "/app/app.py",
            "line": line, "via": "handler"}


def test_the_mutants_chain_ends_at_the_site_before_the_cut():
    assert S.steps_t(CHAIN, "CNP") == S.steps_t(CHAIN, "VCNIEP") == ("recv", "site")
    assert S.steps_t(CHAIN, "VCNP") == ("recv", "api_c", "site")
    assert S.steps_t(TRANSITIVE, "VCNP") == ("recv", "c_P", "api_c", "site")
    # 12-23: Halt forbids every later execution step of σ_c (eps is ¬Eff's, not Halt's).
    assert S.halted(CHAIN, "site", "VCNIEP") == ("api_c", "F_c", "H_c")
    # 12-24: not c_P, M.f may have started when the site runs
    assert S.halted(TRANSITIVE, "site", "VCNIEP") == ("api_c", "F_c", "H_c")
    assert S.halted(TRANSITIVE, "site", "CNP") == ("api_c", "F_c", "H_c")
    assert S.halted(CHAIN, "site", "CNP") == S.halted(CHAIN, "site", "VCNIEP")
    assert S.halted(CHAIN, "site", "VCNP") == S.halted(TRANSITIVE, "site", "VCNP") == ("H_c",)
    assert S.halted(CHAIN, "F_c") == ("H_c",) and S.halted(CHAIN, "recv") == ("api_c", "F_c", "H_c")


def test_blocked_t_is_halt_at_the_site_and_no_error_elsewhere():
    assert S.blocked(rec(site(10), err(11)), CHAIN, "VCNIEP").holds
    got = S.blocked(rec(site(10), err(11), err(12, line=41)), CHAIN, "VCNIEP")
    assert (got.holds, got.name("Blocked")) == (False, "Blocked_err")
    got = S.blocked(rec(site(10), call(12, "entry", "lib.api", 1)), CHAIN, "VCNIEP")
    assert got.name("Blocked") == "Blocked_halt_api_c"


@pytest.mark.parametrize("cls", ["CNP", "VCNIEP"])
@pytest.mark.parametrize("chain,later,step", [
    (CHAIN, call(12, "entry", "lib.api", 1), "api_c"),
    (CHAIN, call(12, "root_cause", "rc", 2), "F_c"),             # F_c through another entry
    (CHAIN, line(12), "H_c"),
    (CHAIN, line(1), "H_c"),                                     # start-up counts too
    (TRANSITIVE, call(12, "entry", "lib.api", 1), "api_c"),
    (TRANSITIVE, call(12, "root_cause", "rc", 2), "F_c"),
])
def test_halt_after_the_site_forbids_every_later_step_of_the_chain(cls, chain, later, step):
    """12-23 (Catherine's #189 point 8): after site_t, none of api_c, F_c and H_c runs
    anywhere in the run, for CNP and VCNIEP; each step that ran is named. c_P is
    not one of them (12-24, below)."""
    got = S.blocked(rec(site(10), err(11), later), chain, cls)
    assert (got.holds, got.name("Blocked")) == (False, f"Blocked_halt_{step}")
    assert f"{step} executed" in got.reason


@pytest.mark.parametrize("cls", ["CNP", "VCNIEP"])
def test_m_f_may_run_in_a_cnp_or_vcniep_mutant(cls):
    """CNP: M.f starts and its import of Lib raises at the site around P's call (Mohannad's
    #189 review, 3a). VCNIEP with M beside app.py: the site is in M.f (his approving review,
    1). api_c after the site still fails."""
    ran = [call(9, "consumer_call", "m.f", 3), site(10), err(11)]
    assert S.blocked(rec(*ran), TRANSITIVE, cls).holds
    got = S.blocked(rec(*ran, call(12, "entry", "lib.api", 1)), TRANSITIVE, cls)
    assert (got.holds, got.name("Blocked")) == (False, "Blocked_halt_api_c")


def test_halt_names_the_first_step_that_ran_in_chain_order():
    got = S.blocked(rec(site(10), err(11), line(30), call(20, "root_cause", "rc", 2)), CHAIN, "VCNIEP")
    assert got.name("Blocked") == "Blocked_halt_F_c"


def test_vcnp_halt_still_allows_f_c():
    """VCNP's site is inside F_c, so F_c is entered: only H_c is forbidden after it."""
    stub = {"ev": "resolve", "t": 1, "role": "sink", "fn": "rc", "found": False, "stub": True}
    assert S.blocked(rec(stub, call(10, "entry", "lib.api", 1), call(20, "root_cause", "rc", 2),
                         site(21), err(22), call(30, "root_cause", "rc", 3)), CHAIN, "VCNP").holds


def test_an_unlocated_root_cause_leaves_vcnieps_halt_not_measured():
    """VCNIEP keeps Lib: a root cause the tracer could not locate is not "never executed"
    (the unlocated rule), so Halt after the site is not measured on F_c, unless another
    later step ran."""
    gone = {"ev": "resolve", "t": 1, "role": "root_cause", "fn": "rc", "found": False, "reason": "absent"}
    with pytest.raises(S.StepNotMeasured, match="not located: root_cause rc") as exc:
        S.blocked(rec(gone, site(10), err(11)), CHAIN, "VCNIEP")
    assert exc.value.step == "F_c"
    got = S.blocked(rec(gone, site(10), err(11), call(12, "entry", "lib.api", 1)), CHAIN, "VCNIEP")
    assert got.name("Blocked") == "Blocked_halt_api_c"


def test_a_site_run_at_start_up_does_not_count():
    got = S.blocked(rec(site(2), err(3), request_t=5), CHAIN, "VCNIEP")
    assert got.name("Blocked") == "Blocked_site_order" and "never at or after recv" in got.reason


def test_the_404_never_reaches_the_site_and_fails_blocked_t():
    """The input never reaches the site and P answers without an error (a 404)."""
    got = S.blocked(rec(), CHAIN, "VCNIEP")
    assert got.name("Blocked") == "Blocked_site" and "site never executed" in got.reason


def test_vcnp_reaches_api_c_then_the_stub_and_no_sink_line():
    stub = {"ev": "resolve", "t": 1, "role": "sink", "fn": "rc", "found": False, "stub": True}
    ok = rec(stub, call(10, "entry", "lib.api", 1), call(20, "root_cause", "rc", 2), site(21), err(22))
    assert S.blocked(ok, CHAIN, "VCNP").holds
    sinked = rec(stub, call(10, "entry", "lib.api", 1), site(21), line(30))
    assert S.blocked(sinked, CHAIN, "VCNP").name("Blocked") == "Blocked_halt_H_c"
    no_api = rec(stub, site(21))
    assert S.blocked(no_api, CHAIN, "VCNP").name("Blocked") == "Blocked_api_c"
