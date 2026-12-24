"""Table 2 over synthetic chain traces (wiki/decisions/2026-12-21-vdyn-chain-observations.md,
12-22: written over the chain): every row passes on a run pair built for it, and each
predicate fails alone with its name and, for Pass and Halt, the step that failed. No Docker:
the run records are written by hand in the tracer's event format."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from vexds.spec.models import load_seed
from vexds.verify.chain import rows as R
from vexds.verify.chain.record import DriverRecord, EffectEvent, RunRecord
from vexds.verify.chain.seedchain import (CHAIN_INCOMPLETE, Chain, ChainFunction, ChainIncomplete,
                                          chain_problem, seed_chain)

APP = "/app/app.py"
LIB = "/venv/lib/python3.11/site-packages/yaml/constructor.py"
SITE = (APP, 40)                       # raise NotImplementedError("feature disabled")
STUB = (LIB, 12)                       # VCNP: the stubbed F_c's raise
SINK = (LIB, 30)                       # the harmful call inside F_c
CHAIN = Chain(entry="yaml.load", lib_top="yaml",
              root_cause=(ChainFunction("yaml/constructor.py", "C.construct"),),
              sink=("eval",), witness="filesystem")


class Trace:
    """Builds a `_vexds_chain.jsonl` event list; `t` advances by 10 per event."""

    def __init__(self, lib_found: bool = True, stub: bool = False):
        """The `start` event and the `resolve` events the tracer writes for CHAIN: every
        point located (Lib absent: none; `stub`: F_c is VCNP's feature-off stub, no sink)."""
        self.events: list[dict] = []
        self.t = 0
        self._id = 0
        self._add("start", py="3.11.9", lib_found=lib_found)
        if not lib_found:
            gone = "Lib (yaml) is not installed"
            self._add("resolve", role="root_cause", fn="C.construct", found=False, reason=gone)
            self._add("resolve", role="sink", fn="C.construct", found=False, reason="root cause not found")
            self._add("resolve", role="entry", fn="yaml.load", found=False, reason=gone)
        else:
            self._add("resolve", role="root_cause", fn="C.construct", found=True, file=LIB, line=10)
            if stub:
                self._add("resolve", role="sink", fn="C.construct", found=False, stub=True,
                          reason="the root cause is a feature-off stub")
            else:
                self._add("resolve", role="sink", fn="C.construct", found=True, callee="eval",
                          file=SINK[0], line=SINK[1])
            self._add("resolve", role="entry", fn="yaml.load", found=True, how="static",
                      kind="function", file=LIB, line=2, target="yaml.load")
        self._add("resolve", role="site_file", fn=APP, found=True, file=APP, sites=1)

    def _add(self, ev: str, **fields) -> "Trace":
        self.t += 10
        self.events.append({"seq": len(self.events), "t": self.t, "ev": ev, **fields})
        return self

    def call(self, role: str, fn: str, args: dict | None = None, result: str = "None",
             whole: dict | None = None, same: bool = False) -> "Trace":
        """A call of a chain function; `whole`: each argument's whole repr when it differs
        from the capped one in `args` (its hash is what Args compares); `same`: the same
        activation as the previous call (a function that is two chain points: one call
        event per role, as the tracer writes them)."""
        if same:
            self.events = [e for e in self.events if not (e["ev"] == "return" and e["id"] == self._id)]
        else:
            self._id += 1
        args = args or {}
        self._add("call", role=role, fn=fn, id=self._id, args=args, **_hashed(args, whole))
        return self._add("return", role=role, fn=fn, id=self._id, result=result)

    def line(self, role: str, where: tuple[str, int], fn: str = "C.construct") -> "Trace":
        return self._add("line", role=role, file=where[0], line=where[1], fn=fn)

    def error(self, where: tuple[str, int], exc: str = "NotImplementedError") -> "Trace":
        return self._add("error", exc=exc, msg="feature disabled", file=where[0], line=where[1],
                         via="handler")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _hashed(args: dict, whole: dict | None = None) -> dict:
    """The `arg_sha` and `args_short` fields the tracer writes beside `args`."""
    whole = whole or {}
    return {"arg_sha": {k: _sha(whole.get(k, v)) for k, v in args.items()},
            "args_short": sorted(k for k in whole if whole[k] != args.get(k))}


def run(name: str, trace: Trace | None, *, effects=(), poc=(), delivered=True, statuses=(200,),
        transport="http", exit_code=None, answer="ok", request_t=0) -> RunRecord:
    return RunRecord(run=name, image="vuln",
                     driver=DriverRecord(transport=transport, started=True, delivered=delivered,
                                         statuses=tuple(statuses), exit_code=exit_code,
                                         answer=answer, request_t=request_t),
                     chain=None if trace is None else trace.events,
                     effects=None if effects is None else list(effects),
                     poc_actions=None if poc is None else list(poc))


def effect_at(t: int) -> EffectEvent:
    return EffectEvent(channel="fs_region", t=t, detail={"file": "/watched/pwned"})


# ---- one passing pair per row ----------------------------------------------------------

def affected_pair():
    xa = Trace().call("entry", "yaml.load", {"stream": "'!!python/object...'"})
    xa.call("root_cause", "C.construct").line("sink", SINK)
    # here the harmless input goes through the whole chain; only api_c is required of it
    xh = Trace().call("entry", "yaml.load", {"stream": "'a: 1'"}).call("root_cause", "C.construct")
    xh.line("sink", SINK)
    return (run("x_a", xa, effects=[effect_at(xa.t + 5)], statuses=(500,)),
            run("x_h", xh))


def cnp_pair():
    xa = Trace(lib_found=False).line("site", SITE).error(SITE)
    xh = Trace(lib_found=False).line("site", SITE).error(SITE)
    return run("x_a", xa, statuses=(500,)), run("x_h", xh, statuses=(500,))


def vcnp_pair():
    # api_c is active and enters the stubbed F_c, whose raise is the site; no sink line.
    xa = Trace(stub=True).call("entry", "yaml.load").call("root_cause", "C.construct").line("site", STUB).error(STUB)
    xh = Trace(stub=True).call("entry", "yaml.load").call("root_cause", "C.construct").line("site", STUB).error(STUB)
    return run("x_a", xa, statuses=(500,)), run("x_h", xh, statuses=(500,))


def vcniep_pair():
    # Both inputs reach the dead guard's raise: the site replaces c_P, which the harmless
    # input calls too (same entry point; decision page, d6789699).
    xa = Trace().line("site", SITE).error(SITE)
    xh = Trace().line("site", SITE).error(SITE)
    return run("x_a", xa, statuses=(500,)), run("x_h", xh, statuses=(500,))


def vcca_pair():
    # Both runs reach the sink; only the constant argument keeps the effect away.
    xa = Trace().call("entry", "yaml.load", {"stream": "'a: 1'"}).call("root_cause", "C.construct")
    xh = Trace().call("entry", "yaml.load", {"stream": "'a: 1'"}).call("root_cause", "C.construct")
    xa.line("sink", SINK)
    xh.line("sink", SINK)
    return run("x_a", xa), run("x_h", xh)


PAIRS = {"affected": affected_pair, "CNP": cnp_pair, "VCNP": vcnp_pair, "VCNIEP": vcniep_pair,
         "VCCA": vcca_pair}


@pytest.mark.parametrize("cls", sorted(PAIRS))
def test_every_row_holds_on_its_pair(cls):
    v = R.check(cls, *PAIRS[cls](), CHAIN)
    assert v.holds, v.detail
    assert v.failed == [] and v.causes == [] and v.detail == ""


def test_table2_is_the_decision_pages_table():
    rows = {c: (r.x_a, r.x_h) for c, r in R.TABLE2.items()}
    assert rows == {
        "affected": (("Exploit",), ("Pass_api_c", "Ok", "notEff")),
        "VCCA": (("Pass_H_c", "notEff"), ("Pass_H_c", "Ok", "notEff", "Args_eq_x_a")),
        "VCNP": (("Blocked", "notEff"), ("notEff", "Blocked_or_noSite")),
        "VCNIEP": (("Blocked", "notEff"), ("Blocked", "notEff")),
        "CNP": (("Blocked", "notEff"), ("Blocked", "notEff", "Lib_absent"))}
    assert set(R.PREDICATES) == {n for row in R.TABLE2.values() for n in row.x_a + row.x_h}


# ---- each predicate failing alone ------------------------------------------------------

def _without(r: RunRecord, role: str) -> RunRecord:
    return replace(r, chain=[e for e in r.chain if e.get("role") != role])


def _with_events(r: RunRecord, *extra: dict) -> RunRecord:
    t = max(e["t"] for e in r.chain)
    added = [{"seq": len(r.chain) + i, "t": t + 10 * (i + 1), **e} for i, e in enumerate(extra)]
    return replace(r, chain=r.chain + added)


def _undelivered(r):
    return replace(r, driver=replace(r.driver, delivered=False))


def _effect(r):
    return replace(r, effects=[effect_at(max(e["t"] for e in r.chain) + 5)])


def _foreign_error(r):
    return _with_events(r, {"ev": "error", "exc": "KeyError", "msg": "x", "file": APP, "line": 99,
                            "via": "handler"})


def _api_c_call(r):
    return _with_events(r, {"ev": "call", "role": "entry", "fn": "yaml.load", "id": 99, "args": {}})


def _sink_line(r):
    return _with_events(r, {"ev": "line", "role": "sink", "file": SINK[0], "line": SINK[1], "fn": "C.construct"})


def _server_error(r):
    return replace(r, driver=replace(r.driver, statuses=(500,)))


def _no_effect(r):
    return replace(r, effects=[])


def _poc_acted(r):
    return replace(r, poc_actions=[{"event": "open", "target": "/watched/pwned"}])


def _effect_before_sink(r):
    return replace(r, effects=[effect_at(min(e["t"] for e in r.chain if e["ev"] == "line") - 1)])


def _rc_after_sink(r):
    # F_c's first entry moved after the sink's first line.
    events = [e for e in r.chain if e.get("role") != "root_cause"]
    return _with_events(replace(r, chain=events),
                        {"ev": "call", "role": "root_cause", "fn": "C.construct", "id": 98, "args": {}})


def _lib_found(r):
    return replace(r, chain=[{**e, "lib_found": True} if e["ev"] == "start" else e for e in r.chain])


def _no_site(r):
    return replace(r, chain=[e for e in r.chain if e.get("role") != "site" and e["ev"] != "error"])


def _other_args(r):
    other = {"stream": "'b: 2'"}
    return replace(r, chain=[{**e, "args": other, **_hashed(other)} if e.get("role") == "entry" and e["ev"] == "call"
                             else e for e in r.chain])


def _site_at_startup(r):
    # the site ran before the input arrived: a start-up site does not count (12-22)
    return replace(r, driver=replace(r.driver, request_t=max(e["t"] for e in r.chain) + 1))


def _clean_server_error(r):
    # no site ran, and P answered with a server error
    return replace(r, chain=[e for e in r.chain if e.get("role") != "site" and e["ev"] != "error"],
                   driver=replace(r.driver, statuses=(500,)))


def _clean_with_sink(r):
    # no site ran (the stub was not reached), but a sink line ran
    return _sink_line(replace(r, chain=[e for e in r.chain if e.get("role") != "site" and e["ev"] != "error"],
                              driver=replace(r.driver, statuses=(200,))))


def _without_rc(r):
    return _without(r, "root_cause")


def _sink_before_rc(r):
    # The sink line only before F_c's first entry: F_c is entered, but no sink line runs
    # at or after it (VCCA's harmless run now needs F_c before H_c, 12-22).
    sink = [e for e in r.chain if e.get("role") == "sink" and e["ev"] == "line"]
    rest = [e for e in r.chain if not (e.get("role") == "sink" and e["ev"] == "line")]
    first_call = min(e["t"] for e in r.chain if e["ev"] == "call")
    return replace(r, chain=rest + [{**e, "t": first_call - 1} for e in sink])


# (class, run, mutation, expected causes). A cause listed with a second one is implied by it:
# Ok needs Recv; VCCA's Args_eq_x_a compares with x_a's calls of c_P.
CASES = [
    ("affected", "x_a", _undelivered, ["x_a:Pass_recv"]),
    ("affected", "x_a", lambda r: _without(r, "entry"), ["x_a:Pass_api_c"]),
    ("affected", "x_a", _without_rc, ["x_a:Pass_F_c"]),
    ("affected", "x_a", lambda r: _without(r, "sink"), ["x_a:Pass_H_c"]),
    ("affected", "x_a", _rc_after_sink, ["x_a:Pass_H_c_order"]),
    ("affected", "x_a", _no_effect, ["x_a:Pass_eps"]),
    ("affected", "x_a", _effect_before_sink, ["x_a:Pass_eps_order"]),
    ("affected", "x_a", _poc_acted, ["x_a:Client"]),
    ("affected", "x_h", _undelivered, ["x_h:Pass_recv", "x_h:Ok"]),
    ("affected", "x_h", lambda r: _without(r, "entry"), ["x_h:Pass_api_c"]),
    ("affected", "x_h", _server_error, ["x_h:Ok"]),
    ("affected", "x_h", _effect, ["x_h:notEff"]),
    ("CNP", "x_a", _undelivered, ["x_a:Blocked_recv"]),
    ("CNP", "x_a", _no_site, ["x_a:Blocked_site"]),
    ("CNP", "x_a", _site_at_startup, ["x_a:Blocked_site_order"]),
    ("CNP", "x_a", _api_c_call, ["x_a:Blocked_halt_api_c"]),
    ("CNP", "x_a", _foreign_error, ["x_a:Blocked_err"]),
    ("CNP", "x_a", _effect, ["x_a:notEff"]),
    ("CNP", "x_h", _undelivered, ["x_h:Blocked_recv"]),
    ("CNP", "x_h", _effect, ["x_h:notEff"]),
    # Lib found: its unlocated points no longer count as removed, so Halt is not measured
    ("CNP", "x_h", _lib_found, ["x_h:Blocked_halt_api_c", "x_h:Lib_absent"]),
    ("CNP", "x_h", _foreign_error, ["x_h:Blocked_err"]),
    ("CNP", "x_h", _no_site, ["x_h:Blocked_site"]),          # no clean branch (d6789699)
    ("VCNP", "x_a", _undelivered, ["x_a:Blocked_recv"]),
    ("VCNP", "x_a", lambda r: _without(r, "entry"), ["x_a:Blocked_api_c"]),
    ("VCNP", "x_a", _no_site, ["x_a:Blocked_site"]),
    ("VCNP", "x_a", _sink_line, ["x_a:Blocked_halt_H_c"]),
    ("VCNP", "x_a", _foreign_error, ["x_a:Blocked_err"]),
    ("VCNP", "x_a", _effect, ["x_a:notEff"]),
    ("VCNP", "x_h", _undelivered, ["x_h:Blocked_recv"]),
    ("VCNP", "x_h", _clean_server_error, ["x_h:noSite_Ok"]),
    ("VCNP", "x_h", _effect, ["x_h:notEff"]),
    ("VCNP", "x_h", _sink_line, ["x_h:Blocked_halt_H_c"]),
    ("VCNP", "x_h", _clean_with_sink, ["x_h:noSite_H_c"]),
    ("VCNIEP", "x_a", _undelivered, ["x_a:Blocked_recv"]),
    ("VCNIEP", "x_a", _no_site, ["x_a:Blocked_site"]),       # the 404: never at the site, no error
    ("VCNIEP", "x_a", _api_c_call, ["x_a:Blocked_halt_api_c"]),
    ("VCNIEP", "x_a", _foreign_error, ["x_a:Blocked_err"]),
    ("VCNIEP", "x_a", _effect, ["x_a:notEff"]),
    ("VCNIEP", "x_h", _undelivered, ["x_h:Blocked_recv"]),
    ("VCNIEP", "x_h", _no_site, ["x_h:Blocked_site"]),        # no clean branch (d6789699)
    ("VCNIEP", "x_h", _api_c_call, ["x_h:Blocked_halt_api_c"]),
    ("VCNIEP", "x_h", _foreign_error, ["x_h:Blocked_err"]),
    ("VCNIEP", "x_h", _effect, ["x_h:notEff"]),
    ("VCCA", "x_a", _undelivered, ["x_a:Pass_recv"]),
    ("VCCA", "x_a", lambda r: _without(r, "entry"), ["x_a:Pass_api_c", "x_h:Args_eq_x_a"]),
    ("VCCA", "x_a", lambda r: _without(r, "sink"), ["x_a:Pass_H_c"]),      # d6789699
    ("VCCA", "x_a", _effect, ["x_a:notEff"]),
    ("VCCA", "x_h", _undelivered, ["x_h:Pass_recv", "x_h:Ok"]),
    ("VCCA", "x_h", lambda r: _without(r, "sink"), ["x_h:Pass_H_c"]),
    ("VCCA", "x_h", _sink_before_rc, ["x_h:Pass_H_c_order"]),
    ("VCCA", "x_h", _server_error, ["x_h:Ok"]),
    ("VCCA", "x_h", _effect, ["x_h:notEff"]),
    ("VCCA", "x_h", _other_args, ["x_h:Args_eq_x_a"]),
]


@pytest.mark.parametrize("cls,which,mutate,expected", CASES,
                         ids=[f"{c}-{w}-{e[0]}" for c, w, _, e in CASES])
def test_each_predicate_fails_alone_with_its_name(cls, which, mutate, expected):
    xa, xh = PAIRS[cls]()
    if which == "x_a":
        xa = mutate(xa)
    else:
        xh = mutate(xh)
    v = R.check(cls, xa, xh, CHAIN)
    assert not v.holds
    assert v.causes == expected, v.detail
    assert v.detail.startswith(f"{cls} {expected[0]} (")


def test_every_predicate_of_every_row_is_covered_by_a_failing_case():
    """Each predicate of each row fails in some case: Pass at its own step, Exploit at
    eps and Client, Blocked at the site, the step after it and an error, any other by its
    name."""
    covered = {(c, n) for c, _, _, e in CASES for n in e}
    want = {"Exploit": ("Pass_eps", "Pass_eps_order", "Client"),
            "Blocked": ("Blocked_recv", "Blocked_site", "Blocked_err")}
    for cls, row in R.TABLE2.items():
        for run_name, names in (("x_a", row.x_a), ("x_h", row.x_h)):
            for name in names:
                for cause in want.get(name, (name,) if name != "Blocked_or_noSite" else ()):
                    assert (cls, f"{run_name}:{cause}") in covered, (cls, run_name, cause)
    for cls in ("CNP", "VCNP", "VCNIEP"):
        assert any(c == cls and e[0].startswith("x_a:Blocked_halt_") for c, _, _, e in CASES)
        assert any(c == cls and any(n.startswith(("x_h:Blocked_", "x_h:noSite")) for n in e)
                   for c, _, _, e in CASES)


# ---- Pass and Halt: the chain in order (12-22) ----------------------------------------

def test_mlflow_root_cause_in_an_earlier_request_than_the_sink_still_passes():
    # Request 1 enters F_c (the root cause stores the payload) and returns; request 2 runs the
    # sink in another F_c function. Time order, not nesting.
    chain = replace(CHAIN, root_cause=(ChainFunction("mlflow/a.py", "store"),
                                       ChainFunction("mlflow/b.py", "serve")))
    xa = Trace().call("entry", "mlflow.log").call("root_cause", "store")
    xa.call("entry", "mlflow.log").call("root_cause", "serve")
    xa.line("sink", ("/venv/mlflow/b.py", 77), fn="serve")
    _, xh = affected_pair()
    v = R.check("affected", run("x_a", xa, effects=[effect_at(xa.t + 1)]), xh, chain)
    assert v.holds, v.detail


def test_effect_before_the_sink_is_out_of_order():
    xa, xh = affected_pair()
    sink_t = next(e["t"] for e in xa.chain if e["ev"] == "line")
    v = R.check("affected", replace(xa, effects=[effect_at(sink_t - 1)]), xh, CHAIN)
    assert v.causes == ["x_a:Pass_eps_order"]
    assert "first effect event (t=99) is not after H_c" in v.detail


def test_effect_at_the_sinks_own_time_is_out_of_order():
    # eps is strictly after the sink
    xa, xh = affected_pair()
    sink_t = next(e["t"] for e in xa.chain if e["ev"] == "line")
    assert R.check("affected", replace(xa, effects=[effect_at(sink_t)]), xh, CHAIN).causes == \
        ["x_a:Pass_eps_order"]


def test_a_poc_that_acted_fails_client_and_is_named_before_the_order():
    """An effect beside a PoC that acted itself is the PoC's (12-22): Exploit names Client
    before the chain's later steps, and the SYNTH order (`affected_causes`) does too."""
    xa, xh = affected_pair()
    sink_t = next(e["t"] for e in xa.chain if e["ev"] == "line")
    acted = [{"event": "open", "target": "/watched/pwned"}]
    v = R.check("affected", replace(xa, poc_actions=acted, effects=[effect_at(sink_t - 1)]), xh, CHAIN)
    assert v.causes == ["x_a:Client"]
    order = R.affected_causes()["x_a"]
    assert order.index("Client") < order.index("Pass_eps_order") and order[0] == "Pass_recv"
    assert R.check("affected", replace(xa, poc_actions=acted, effects=[]), xh, CHAIN).causes == \
        ["x_a:Client"]


def test_an_effect_with_no_sink_fails_at_the_sink():
    xa, xh = affected_pair()
    v = R.check("affected", _without(xa, "sink"), xh, CHAIN)
    assert v.causes == ["x_a:Pass_H_c"] and "H_c never executed" in v.detail


def test_steps_of_one_activation_share_its_time():
    """api_c is itself the root cause and the sink (`harmful_calls: entry`): one activation,
    one call event per role (the root cause's written first): the steps share a time."""
    chain = replace(CHAIN, root_cause=(ChainFunction("yaml/__init__.py", "load"),), sink="entry")
    xa = Trace().call("root_cause", "load").call("entry", "yaml.load", same=True)
    xh = Trace().call("root_cause", "load").call("entry", "yaml.load", same=True)
    v = R.check("affected", run("x_a", xa, effects=[effect_at(xa.t + 1)]), run("x_h", xh), chain)
    assert v.holds, v.detail
    # another activation of the root cause before api_c's is out of order
    early = Trace().call("root_cause", "load").call("entry", "yaml.load")
    v = R.check("affected", run("x_a", early, effects=[effect_at(early.t + 1)]), run("x_h", xh), chain)
    assert v.causes == ["x_a:Pass_F_c_order"]


TRANSITIVE = replace(CHAIN, consumer_call=("cfg.parse",))


def _transitive(trace: Trace) -> Trace:
    trace.call("consumer_call", "cfg.parse", {"text": "'a: 1'"}).call("entry", "yaml.load")
    return trace.call("root_cause", "C.construct").line("sink", SINK)


def test_a_transitive_chain_has_c_p_before_api_c():
    xa = _transitive(Trace())
    xh = _transitive(Trace())
    assert R.check("affected", run("x_a", xa, effects=[effect_at(xa.t + 1)]), run("x_h", xh), TRANSITIVE).holds
    v = R.check("affected", _without(run("x_a", xa, effects=[effect_at(xa.t + 1)]), "consumer_call"),
                run("x_h", xh), TRANSITIVE)
    assert v.causes == ["x_a:Pass_c_P"] and "c_P never executed" in v.detail
    # api_c called by M at start-up, before c_P: out of order on the request
    late = Trace().call("entry", "yaml.load").call("consumer_call", "cfg.parse", {"text": "'a: 1'"})
    v = R.check("affected", run("x_a", xa, effects=[effect_at(xa.t + 1)]), run("x_h", late), TRANSITIVE)
    assert v.causes == ["x_h:Pass_api_c_order"]


def test_vcniep_transitive_reads_c_p_not_api_c():
    """After the site (VCNIEP cuts c_P): for a transitive seed M.f never runs, and neither
    does any later step of σ_c: api_c called elsewhere fails Halt too (12-23)."""
    xa = Trace().line("site", SITE).error(SITE)
    xh = Trace().line("site", SITE).error(SITE).call("entry", "yaml.load")
    assert R.check("VCNIEP", run("x_a", xa, statuses=(500,)), run("x_h", xa, statuses=(500,)), TRANSITIVE).holds
    v = R.check("VCNIEP", run("x_a", xa, statuses=(500,)), run("x_h", xh, statuses=(500,)), TRANSITIVE)
    assert v.causes == ["x_h:Blocked_halt_api_c"]
    xh = Trace().line("site", SITE).error(SITE)
    xh2 = Trace().line("site", SITE).error(SITE).call("consumer_call", "cfg.parse", {"text": "'a'"})
    v = R.check("VCNIEP", run("x_a", xa, statuses=(500,)), run("x_h", xh2, statuses=(500,)), TRANSITIVE)
    assert v.causes == ["x_h:Blocked_halt_c_P"]
    v = R.check("VCNIEP", run("x_a", Trace().line("site", SITE).error(SITE).call("consumer_call", "cfg.parse"),
                              statuses=(500,)), run("x_h", xh, statuses=(500,)), TRANSITIVE)
    assert v.causes == ["x_a:Blocked_halt_c_P"]


def test_a_cli_run_is_received_when_p_starts():
    """recv for a CLI run: the `run` event (P's code started with the payload)."""
    xa, xh = affected_pair()
    cli = dict(transport="cli", exit_code=0, statuses=(), request_t=None)
    started = Trace()._add("run", app="app.py", transport="stdin")
    started.call("entry", "yaml.load").call("root_cause", "C.construct").line("sink", SINK)
    ok_h = Trace()._add("run", app="app.py", transport="stdin").call("entry", "yaml.load")
    ok_h.call("root_cause", "C.construct").line("sink", SINK)
    assert R.check("affected", run("x_a", started, effects=[effect_at(started.t + 1)], **cli),
                   run("x_h", ok_h, **cli), CHAIN).holds
    no_run = Trace().call("entry", "yaml.load")
    v = R.check("affected", xa, run("x_h", no_run, **cli), CHAIN)
    assert v.causes == ["x_h:Pass_recv"] and "not measured" in v.detail and "`run` event" in v.detail


def test_causes_of_names_each_step_and_its_order():
    assert R.causes_of("Pass_F_c") == ("Pass_recv", "Pass_c_P", "Pass_c_P_order", "Pass_c_P_unlocated",
                                        "Pass_api_c", "Pass_api_c_order", "Pass_api_c_unlocated",
                                        "Pass_F_c", "Pass_F_c_order", "Pass_F_c_unlocated")
    assert R.causes_of("Exploit")[:3] == ("Pass_recv", "Client", "Pass_c_P")
    assert R.causes_of("Blocked") == ("Blocked_recv", "Blocked_c_P", "Blocked_c_P_order", "Blocked_api_c",
                                        "Blocked_api_c_order", "Blocked_site", "Blocked_site_order",
                                        "Blocked_halt_c_P", "Blocked_halt_api_c", "Blocked_halt_F_c",
                                        "Blocked_halt_H_c",
                                        "Blocked_err")
    assert R.causes_of("Blocked_or_noSite")[-3:] == ("noSite_Ok", "noSite_H_c", "noSite")
    assert R.causes_of("Ok") == ("Ok",)
    names = {c for row in R.TABLE2.values() for n in row.x_a + row.x_h for c in R.causes_of(n)}
    assert all(c.isascii() and " " not in c for c in names)


def test_not_eff_stays_strict_an_effect_with_no_sink_fails_it():
    # A not_affected run with an effect event and no sink at all: notEff fails anyway.
    xa, xh = vcnp_pair()
    assert not any(e.get("role") == "sink" and e["ev"] == "line" for e in xa.chain)
    v = R.check("VCNP", replace(xa, effects=[effect_at(1)], poc_actions=[{"event": "open", "target": "x"}]),
                xh, CHAIN)
    assert v.causes == ["x_a:notEff"]


def test_vcnp_site_with_api_c_active_and_no_sink_passes():
    xa, xh = vcnp_pair()
    for r in (xa, xh):
        assert any(e.get("role") == "entry" for e in r.chain)
        assert not any(e.get("role") == "sink" and e["ev"] == "line" for e in r.chain)
    assert R.check("VCNP", xa, xh, CHAIN).holds


def test_vcnp_stubbed_sink_lines_mean_no_sink():
    # The stubbed F_c has no harmful call left: the tracer reports its sink `stub`, removed by
    # the mutation, so Blocked's Halt at the site holds (H_c never runs).
    xa, xh = vcnp_pair()
    assert any(e.get("stub") for e in xa.chain)
    v = R.check("VCNP", xa, xh, CHAIN)
    assert v.holds, v.detail


def _resolve_instead(r: RunRecord, role: str, **fields) -> RunRecord:
    """The run with the resolve event(s) of `role` replaced by one with `fields`."""
    out, done = [], False
    for e in r.chain:
        if e["ev"] == "resolve" and e["role"] == role:
            if not done:
                out.append({k: v for k, v in e.items() if k in ("seq", "t", "ev", "role", "fn")} | fields)
                done = True
            continue
        out.append(e)
    return replace(r, chain=out)


def test_vcnp_sink_not_located_otherwise_is_not_measured():
    # A sink line that cannot be found in a root cause that is not a stub (a wrong
    # harmful_calls) is not removed by the mutation: Blocked's Halt is not measured at H_c.
    xa, xh = vcnp_pair()
    missing = {"found": False, "reason": "no call to ['eval'] in C.construct"}
    xa = _resolve_instead(xa, "sink", **missing)
    xa = _resolve_instead(xa, "root_cause", found=False, reason="yaml/constructor.py not found under site-packages")
    v = R.check("VCNP", xa, xh, CHAIN)
    assert v.causes == ["x_a:Blocked_halt_H_c"]
    assert "not measured" in v.detail and "not located: root_cause C.construct" in v.detail


def test_no_sink_line_found_anywhere_is_not_measured():
    # The root cause was found but holds no call of harmful_calls, and no other root cause
    # does: H_c was never located.
    xa, xh = vcnp_pair()
    xh = _resolve_instead(xh, "sink", found=False, holds_none=True, reason="no call to ['eval'] in C.construct")
    v = R.check("VCNP", xa, xh, CHAIN)
    assert v.causes == ["x_h:Blocked_halt_H_c"] and "no sink line" in v.detail and "not measured" in v.detail


@pytest.mark.parametrize("entry", [
    {"found": False, "reason": "no module yaml.lod"},
    {"found": False, "pending": True, "reason": "lazy; resolved at run time when first called"},
    {"found": False, "pending": True, "reason": "lazy; not seen at run time"},
])
def test_vcniep_with_an_unresolvable_fq_call_is_rejected(entry):
    # A wrong fq_call can no longer make "api_c never runs" hold (decision page, 12-21 review).
    xa, xh = vcniep_pair()
    v = R.check("VCNIEP", _resolve_instead(xa, "entry", **entry), _resolve_instead(xh, "entry", **entry),
                CHAIN)
    assert v.causes == ["x_a:Blocked_halt_api_c", "x_h:Blocked_halt_api_c"]
    assert all(why.startswith("not measured: Exec not measured: not located: entry yaml.load")
               for _, _, why in v.failed)


def test_entry_resolved_at_run_time_counts_the_last_resolve():
    xa, xh = vcniep_pair()
    pending = _resolve_instead(xa, "entry", found=False, pending=True, reason="lazy")
    later = _with_events(pending, {"ev": "resolve", "role": "entry", "fn": "yaml.load", "found": True,
                                   "how": "runtime"})
    assert R.check("VCNIEP", later, xh, CHAIN).holds


def test_cnp_lib_absent_removes_every_point_in_lib():
    xa, xh = cnp_pair()
    assert any(e["ev"] == "resolve" and not e["found"] for e in xa.chain)
    assert R.check("CNP", xa, xh, CHAIN).holds


def test_site_file_not_read_makes_the_clean_branch_not_measured():
    xa, xh = vcnp_pair()
    xh = _resolve_instead(_no_site(xh), "site_file", found=False, reason="cannot read or parse /app/app.py")
    v = R.check("VCNP", xa, xh, CHAIN)
    assert v.causes == ["x_h:noSite"] and "Sites_t not located" in v.detail


def test_affected_names_the_unlocated_sink_when_it_fails():
    xa, xh = affected_pair()
    xa = _with_events(_without(xa, "sink"), {"ev": "resolve", "role": "sink", "fn": "C.construct",
                                             "found": False, "reason": "no call of eval"})
    v = R.check("affected", xa, xh, CHAIN)
    assert v.causes == ["x_a:Pass_H_c_unlocated"]
    assert "not located: sink C.construct: no call of eval" in v.detail


def _never_ran(r: RunRecord, role: str) -> RunRecord:
    """Without the executions of a role; its `resolve` events stay."""
    return replace(r, chain=[e for e in r.chain if e.get("role") != role or e["ev"] == "resolve"])


@pytest.mark.parametrize("role,step,run_name", [
    ("entry", "api_c", "x_a"), ("root_cause", "F_c", "x_a"), ("sink", "H_c", "x_a"),
    ("entry", "api_c", "x_h")])
def test_a_point_lib_lacks_is_not_measured_and_named_apart(role, step, run_name):
    """Mohannad's #189 review (update, 3): a point the seed names and Lib lacks can never run,
    so "never executed" failed every attempt the same way and blamed the PoC or the app. It is
    not measured, under a cause of its own (`_unlocated`), which blames the seed. A transitive
    seed's M.f (c_P) with no code to trace gets one too, the app's."""
    xa, xh = affected_pair()
    hit = _never_ran(_resolve_instead(xa if run_name == "x_a" else xh, role, found=False,
                                      reason="not in Lib"), role)
    pair = (hit, xh) if run_name == "x_a" else (xa, hit)
    v = R.check("affected", *pair, CHAIN)
    assert v.causes == [f"{run_name}:Pass_{step}_unlocated"]
    assert v.failed[0][2].startswith("not measured") and "not in Lib" in v.failed[0][2]
    through_m = replace(CHAIN, consumer_call=("m.f",))
    xa = _with_events(xa, {"ev": "resolve", "role": "consumer_call", "fn": "m.f", "found": False,
                           "reason": "the partial at m.f has no Python code"})
    assert R.check("affected", xa, xh, through_m).causes[0] == "x_a:Pass_c_P_unlocated"


def test_a_pending_entry_point_that_never_appeared_never_executed():
    """The app usually just never called it: unlike a point Lib lacks."""
    xa, xh = affected_pair()
    xa = _never_ran(_resolve_instead(xa, "entry", found=False, pending=True,
                                     reason="lazy; not seen at run time"), "entry")
    v = R.check("affected", xa, xh, CHAIN)
    assert v.causes == ["x_a:Pass_api_c"]
    assert "never executed" in v.detail and "not located: entry yaml.load: lazy" in v.detail


def test_one_root_cause_of_two_in_lib_is_enough_to_measure_f_c():
    """The PoC can still reach the root cause that is there."""
    xa, xh = affected_pair()
    xa = _with_events(_without_rc(xa), {"ev": "resolve", "role": "root_cause", "fn": "C.construct", "found": True},
                      {"ev": "resolve", "role": "root_cause", "fn": "D.gone", "found": False, "reason": "no def"})
    assert R.check("affected", xa, xh, CHAIN).causes == ["x_a:Pass_F_c"]


def test_a_parent_whose_harmless_input_stops_at_api_c():
    """The affected harmless run is a control (Jawed, 2026-12-24, Mohannad's #189 review, 1):
    plain YAML does not reach PyYAML CVE-2020-14343's F_c. The parent is
    admitted; its VCCA mutant, whose constant is that harmless value, never reaches H_c and is
    rejected by its own row; its VCNP mutant's harmless run takes the "no site" branch."""
    stops = Trace().call("entry", "yaml.load", {"stream": "'a: 1'"})
    xa, _ = affected_pair()
    assert R.check("affected", xa, run("x_h", stops), CHAIN).holds
    v = R.check("VCCA", run("x_a", stops), run("x_h", stops), CHAIN)
    assert v.causes == ["x_a:Pass_F_c", "x_h:Pass_F_c"]
    vca, _ = vcnp_pair()
    clean = Trace(stub=True).call("entry", "yaml.load", {"stream": "'a: 1'"})
    assert R.check("VCNP", vca, run("x_h", clean), CHAIN).holds


def test_sink_entry_entering_f_c_is_the_sink():
    chain = replace(CHAIN, sink="entry")
    xa = Trace().call("entry", "yaml.load").call("root_cause", "C.construct")
    _, xh = affected_pair()
    assert R.check("affected", run("x_a", xa, effects=[effect_at(xa.t + 1)]), xh, chain).holds
    vca, vch = vcnp_pair()
    assert R.check("VCNP", vca, vch, chain).holds          # a stub's entry is a site, not a sink
    unstubbed = [{**e, "found": True, "stub": False} if e["ev"] == "resolve" and e["role"] == "sink" else e
                 for e in vca.chain]
    v = R.check("VCNP", replace(vca, chain=unstubbed), vch, chain)   # entering F_c is the sink
    assert v.causes == ["x_a:Blocked_halt_H_c"]


@pytest.mark.parametrize("field,predicates", [
    ("chain", ["x_a:Blocked_site"]),
    ("effects", ["x_a:notEff"]),
    ("driver", ["x_a:Blocked_recv"]),
])
def test_a_collector_that_gave_nothing_rejects_naming_the_predicate(field, predicates):
    xa, xh = cnp_pair()
    v = R.check("CNP", replace(xa, **{field: None}), xh, CHAIN)
    assert v.causes == predicates
    assert all(why.startswith("not measured: ") for _, _, why in v.failed)


def test_no_start_event_is_not_measured():
    xa, xh = cnp_pair()
    v = R.check("CNP", xa, replace(xh, chain=[]), CHAIN)
    assert v.causes == ["x_h:Blocked_site", "x_h:Lib_absent"]
    assert "never started" in v.detail


def test_client_not_measured_when_the_poc_tracer_gave_nothing():
    xa, xh = affected_pair()
    v = R.check("affected", replace(xa, poc_actions=None), xh, CHAIN)
    assert v.causes == ["x_a:Client"] and "not measured: Client" in v.detail


def test_an_effect_at_an_unknown_time_is_not_measured_at_eps():
    xa, xh = affected_pair()
    v = R.check("affected", replace(xa, effects=[EffectEvent("file_delete", None, {})]), xh, CHAIN)
    assert v.causes == ["x_a:Pass_eps"] and "not measured" in v.detail and "unknown time" in v.detail


def test_vcca_args_compare_only_the_request_and_refuse_a_capped_trace():
    xa, xh = vcca_pair()
    # A startup call with another value (a fresh temp path) before the harmless request.
    startup = {"seq": -1, "t": 1, "ev": "call", "role": "entry", "fn": "yaml.load", "id": 77,
               "args": {"stream": "'/tmp/xyz'"}, **_hashed({"stream": "'/tmp/xyz'"})}
    xh2 = replace(xh, chain=[xh.chain[0], startup] + xh.chain[1:],
                  driver=replace(xh.driver, request_t=5))
    assert R.check("VCCA", xa, xh2, CHAIN).holds
    assert "x_h:Args_eq_x_a" in R.check("VCCA", xa, replace(xh2, driver=replace(xh.driver, request_t=None)),
                                        CHAIN).causes
    many = [{"seq": 100 + i, "t": 900 + i, "ev": "call", "role": "entry", "fn": "yaml.load", "id": 500 + i,
             "args": {"stream": "'a: 1'"}, **_hashed({"stream": "'a: 1'"})} for i in range(50)]
    v = R.check("VCCA", replace(xa, chain=xa.chain + many), xh, CHAIN)
    assert v.causes == ["x_h:Args_eq_x_a"] and "not measured: Args" in v.detail


def test_cnp_and_vcniep_harmless_runs_need_the_site_and_vcnp_may_skip_it():
    """d6789699: the CNP and VCNIEP sites replace c_P, which the harmless input also calls,
    so their harmless run is Blocked only; VCNP's harmless input may never enter F_c."""
    xa, _ = cnp_pair()
    clean = run("x_h", Trace(lib_found=False))          # no site reached, Ok
    assert R.check("CNP", xa, clean, CHAIN).causes == ["x_h:Blocked_site"]
    xa, _ = vcniep_pair()
    assert R.check("VCNIEP", xa, run("x_h", Trace()), CHAIN).causes == ["x_h:Blocked_site"]
    xa, _ = vcnp_pair()
    assert R.check("VCNP", xa, run("x_h", Trace()), CHAIN).holds


def test_obf_variant_uses_its_parents_row():
    assert R.base_class("OBF:VCNP") == R.base_class("vulnerable_code_not_present") == "VCNP"
    assert R.base_class("affected") == "affected"
    xa, xh = vcnp_pair()
    xa = _sink_line(xa)
    assert R.check("OBF:VCNP", xa, xh, CHAIN).causes == R.check("VCNP", xa, xh, CHAIN).causes
    with pytest.raises(ValueError):
        R.base_class("inline_mitigations_already_exist")


def test_check_takes_x_a_then_x_h():
    xa, xh = vcca_pair()
    with pytest.raises(ValueError):
        R.check("VCCA", xh, xa, CHAIN)


# ---- the seed's chain ------------------------------------------------------------------

FIXTURE = Path(__file__).parents[1] / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"


def _seed_with(**location):
    seed = load_seed(FIXTURE)
    loc = seed.cve.location.model_copy(update=location)
    return seed.model_copy(update={"cve": seed.cve.model_copy(update={"location": loc})})


@pytest.mark.parametrize("location,missing", [
    ({"vulnerable_functions": [], "harmful_calls": None}, "vulnerable_functions"),
    ({"harmful_calls": None}, "harmful_calls"),
])
def test_incomplete_chain_is_chain_incomplete(location, missing):
    seed = _seed_with(**location)
    assert missing in chain_problem(seed)
    with pytest.raises(ChainIncomplete) as exc:
        seed_chain(seed)
    assert exc.value.cause == CHAIN_INCOMPLETE == "chain_incomplete"


def test_complete_chain_reads_the_seed_fields():
    seed = load_seed(FIXTURE)
    assert chain_problem(seed) is None
    c = seed_chain(seed)
    assert (c.entry, c.lib_top, c.witness) == ("yaml.load", "yaml", "filesystem")
    assert c.root_cause == (ChainFunction("yaml/__init__.py", "load"),)
    assert c.sink == tuple(seed.cve.location.harmful_calls)
    assert seed_chain(_seed_with(harmful_calls="entry")).sink_is_entry


@pytest.mark.parametrize("path,functions,calls", [
    ("paper10-direct/spec/seeds/utcp-cli-cve-2026-45369",
     ["CliCommunicationProtocol._substitute_utcp_args", "CliCommunicationProtocol._execute_shell_script"],
     ("asyncio.create_subprocess_exec",)),
    ("paper10/spec/seeds/utcp-cli-cve-2026-45369-transitive",
     ["CliCommunicationProtocol._substitute_utcp_args", "CliCommunicationProtocol._execute_shell_script"],
     ("asyncio.create_subprocess_exec",)),
    ("paper10-direct/spec/seeds/banks-cve-2026-44209", ["Prompt.text"], ("self._template.render",)),
    ("paper10/spec/seeds/banks-cve-2026-44209-transitive", ["Prompt.text"], ("self._template.render",)),
    ("paper10-direct/spec/seeds/numexpr-cve-2023-39631", ["stringToExpression"], ("eval",)),
    ("paper10-direct/spec/seeds/pyyaml-cve-2017-18342", ["load"], ("loader.get_single_data",)),
])
def test_the_seed_chain_edits_of_12_24(path, functions, calls):
    """Six seeds had no chain, or a harmful call that does no harm (utcp-cli's `str`). banks
    names Prompt.text for the chain only: the flaw is a setting, so VCNP stays skipped."""
    seed = load_seed(Path(__file__).parents[2] / "datasets" / path)
    c = seed_chain(seed)
    assert [f.function for f in c.root_cause] == functions and c.sink == calls
    vcnp = any(m.target_justification.value == "vulnerable_code_not_present" for m in seed.mutations)
    assert vcnp == ("banks" not in path)


# ---- during the request: every step after recv (12-22) ----------------------------------

def _at(r: RunRecord, request_t: int) -> RunRecord:
    return replace(r, driver=replace(r.driver, request_t=request_t))


def test_the_chain_counts_only_what_ran_after_the_input_arrived():
    xa, xh = affected_pair()
    first_call = min(e["t"] for e in xa.chain if e["ev"] == "call")
    late = max(e["t"] for e in xa.chain) + 1
    v = R.check("affected", _at(xa, late), xh, CHAIN)      # everything ran before the request
    assert v.causes == ["x_a:Pass_api_c_order"]
    assert "never at or after recv" in v.detail
    assert R.check("affected", _at(xa, first_call), xh, CHAIN).holds


def test_a_sink_hit_of_the_request_before_the_effect():
    # The sink line ran at startup and again in the request; the effect follows the second.
    xa = Trace().call("root_cause", "C.construct").line("sink", SINK)
    request_t = xa.t + 1
    xa.call("entry", "yaml.load").call("root_cause", "C.construct").line("sink", SINK)
    _, xh = affected_pair()
    attack = run("x_a", xa, effects=[effect_at(xa.t + 5)], request_t=request_t)
    assert R.check("affected", attack, xh, CHAIN).holds
    # An effect between the startup hit and the request's: not after a sink of the request.
    early = replace(attack, effects=[effect_at(request_t)])
    assert R.check("affected", early, xh, CHAIN).causes == ["x_a:Pass_eps_order"]


def test_what_must_never_run_counts_the_whole_run_startup_included():
    xa, xh = vcniep_pair()
    startup = Trace().call("entry", "yaml.load")     # api_c at start-up, then the request hits the site
    request_t = startup.t + 1
    xh2 = run("x_h", startup.line("site", SITE).error(SITE), statuses=(500,), request_t=request_t)
    assert R.check("VCNIEP", xa, xh2, CHAIN).causes == ["x_h:Blocked_halt_api_c"]
    boot = Trace().call("entry", "yaml.load")       # api_c at start-up, before the attack arrives
    request_t = boot.t + 1
    xa2 = run("x_a", boot.line("site", SITE).error(SITE), statuses=(500,), request_t=request_t)
    assert R.check("VCNIEP", xa2, xh, CHAIN).causes == ["x_a:Blocked_halt_api_c"]


def test_the_mismatch_names_only_the_argument_that_differs():
    """Catherine's #189 review: the message listed every argument of the call."""
    def calls(*args):
        t = Trace()
        for a in args:
            t.call("entry", "yaml.load", a)
        return t.call("root_cause", "C.construct").line("sink", SINK)
    one, two = {"stream": "'a'", "loader": "L"}, {"stream": "'b'", "loader": "L"}
    v = R.check("VCCA", run("x_a", calls(one)), run("x_h", calls(two)), CHAIN)
    assert "a call of yaml.load: whole-repr hashes of ['stream']" in v.detail
    v = R.check("VCCA", run("x_a", calls(one, {"stream": "'c'", "loader": "M"})),
                run("x_h", calls(one)), CHAIN)
    assert "whole-repr hashes of ['loader', 'stream']" in v.detail


def test_a_point_capped_before_the_request_is_not_measured_after_it():
    xa, xh = affected_pair()
    cap = {"ev": "cap", "role": "entry", "fn": "yaml.load", "limit": 50}
    xa = _with_events(_without(xa, "entry"), cap)
    v = R.check("affected", _at(xa, max(e["t"] for e in xa.chain) + 1), xh, CHAIN)
    assert v.causes == ["x_a:Pass_api_c"]
    why = v.failed[0][2]
    assert why.startswith("not measured") and "cap was reached" in why


def test_a_cap_event_in_the_request_is_an_execution():
    xa, xh = affected_pair()
    late = max(e["t"] for e in xa.chain) + 1
    cap = {"ev": "cap", "role": "entry", "fn": "yaml.load", "limit": 50}
    xa = _with_events(_at(xa, late), cap)
    v = R.check("affected", xa, xh, CHAIN)
    assert not [c for c in v.causes if c.startswith("x_a:Pass_api_c")]


# ---- a class with no row ---------------------------------------------------------------

def test_a_class_with_no_row_is_no_row():
    with pytest.raises(R.NoRow) as exc:
        R.base_class("inline_mitigations_already_exist")
    assert exc.value.cause == R.NO_ROW == "no_row"
    xa, xh = vcca_pair()
    with pytest.raises(R.NoRow):
        R.check("IMAE", xa, xh, CHAIN)


# ---- Args compares whole values, not the capped reprs (review, 12-21) ------------------

def test_args_differing_past_the_cap_differ():
    """Two values that share their capped repr (`'aaa...zzz'`) but differ in the middle
    are different arguments: the hashes of the whole reprs decide."""
    capped = {"stream": "'aaaa...zzzz'"}
    xa = Trace().call("entry", "yaml.load", capped, whole={"stream": "'aaaa" + "X" * 400 + "zzzz'"})
    xa.call("root_cause", "C.construct").line("sink", SINK)
    xh = Trace().call("entry", "yaml.load", capped, whole={"stream": "'aaaa" + "Y" * 400 + "zzzz'"})
    xh.call("root_cause", "C.construct").line("sink", SINK)
    v = R.check("VCCA", run("x_a", xa), run("x_h", xh), CHAIN)
    assert v.causes == ["x_h:Args_eq_x_a"] and "whole-repr hashes" in v.detail
    same = Trace().call("entry", "yaml.load", capped, whole={"stream": "'aaaa" + "X" * 400 + "zzzz'"})
    same.call("root_cause", "C.construct").line("sink", SINK)
    assert R.check("VCCA", run("x_a", xa), run("x_h", same), CHAIN).holds


def test_args_of_two_wrappers_with_their_values_swapped_differ():
    """Copilot review (#189): two reach_via wrappers whose parameters have the same names,
    called with their values swapped, gave the same set of vectors when the function was
    not part of a vector. They are different calls of c_P."""
    two = replace(CHAIN, consumer_call=("cfg.parse", "cfg.load"))

    def calls(parse_text, load_text):
        t = Trace().call("consumer_call", "cfg.parse", {"text": parse_text})
        t.call("consumer_call", "cfg.load", {"text": load_text}).call("entry", "yaml.load")
        return t.call("root_cause", "C.construct").line("sink", SINK)

    xa = run("x_a", calls("'A'", "'B'"))
    v = R.check("VCCA", xa, run("x_h", calls("'B'", "'A'")), two)
    assert v.causes == ["x_h:Args_eq_x_a"]
    assert "a call of cfg." in v.detail and "whole-repr hashes of ['text']" in v.detail
    assert R.check("VCCA", xa, run("x_h", calls("'A'", "'B'")), two).holds


def test_args_with_no_whole_repr_are_not_measured():
    xa, xh = vcca_pair()
    xh = replace(xh, chain=[{**e, "arg_sha": {"stream": None}} if e.get("role") == "entry" and e["ev"] == "call"
                            else e for e in xh.chain])
    v = R.check("VCCA", xa, xh, CHAIN)
    assert v.causes == ["x_h:Args_eq_x_a"] and "not measured: Args" in v.detail



def test_args_compare_the_receivers_constructor_arguments():
    """Catherine's #189 review, point 1: for `Prompt(body).text()`, text()'s arguments are
    empty, so comparing only them checked nothing. The receiver's constructor (role
    `consumer_ctor`, named `<Head>.__init__`) is compared too: a different body fails
    Args_eq_x_a, the same holds."""
    prompt = replace(CHAIN, entry="banks.Prompt.text")
    assert prompt.c_p_heads == ("banks.Prompt",)

    def calls(body):
        t = Trace().call("consumer_ctor", "banks.Prompt", {"text": body})
        t.call("entry", "banks.Prompt.text")
        return t.call("root_cause", "C.construct").line("sink", SINK)

    xa = run("x_a", calls("'{{ cycler.__init__ }}'"))
    v = R.check("VCCA", xa, run("x_h", calls("'hello'")), prompt)
    assert v.causes == ["x_h:Args_eq_x_a"] and "a call of banks.Prompt.__init__" in v.detail
    assert R.check("VCCA", xa, run("x_h", calls("'{{ cycler.__init__ }}'")), prompt).holds
    # The constructor alone is no call of c_P: x_a that never called text() fails the
    # comparison as "not called", not as equal or different arguments.
    only_ctor = Trace().call("consumer_ctor", "banks.Prompt", {"text": "'hello'"})
    v = R.check("VCCA", run("x_a", only_ctor), run("x_h", calls("'hello'")), prompt)
    assert "x_h:Args_eq_x_a" in v.causes
    assert "c_P (banks.Prompt.text) was not called while P handled x_a" in v.detail
