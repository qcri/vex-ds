"""Table 2 over synthetic chain traces (wiki/decisions/2026-12-21-vdyn-chain-observations.md):
every row passes on a run pair built for it, and each predicate fails alone with its name.
No Docker: the run records are written by hand in the tracer's event format."""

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
             whole: dict | None = None) -> "Trace":
        """A call of a chain function; `whole`: each argument's whole repr when it differs
        from the capped one in `args` (its hash is what Args compares)."""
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
        transport="http", exit_code=None, answer="ok", request_t=None) -> RunRecord:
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
    xh = Trace().call("entry", "yaml.load", {"stream": "'a: 1'"}).call("root_cause", "C.construct")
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
    # The attack reaches the dead guard's raise; the harmless input takes another path, Ok.
    xa = Trace().line("site", SITE).error(SITE)
    xh = Trace()
    return run("x_a", xa, statuses=(500,)), run("x_h", xh)


def vcca_pair():
    xa = Trace().call("entry", "yaml.load", {"stream": "'a: 1'"}).call("root_cause", "C.construct")
    xh = Trace().call("entry", "yaml.load", {"stream": "'a: 1'"}).call("root_cause", "C.construct")
    xh.line("sink", SINK)
    return run("x_a", xa), run("x_h", xh)


PAIRS = {"affected": affected_pair, "CNP": cnp_pair, "VCNP": vcnp_pair, "VCNIEP": vcniep_pair,
         "VCCA": vcca_pair}


@pytest.mark.parametrize("cls", sorted(PAIRS))
def test_every_row_holds_on_its_pair(cls):
    v = R.check(cls, *PAIRS[cls](), CHAIN)
    assert v.holds, v.detail
    assert v.failed == [] and v.causes == [] and v.detail == ""


def test_table2_has_the_decided_rows():
    assert set(R.TABLE2) == {"affected", "CNP", "VCNP", "VCNIEP", "VCCA"}
    assert R.TABLE2["affected"].x_a == ("Recv", "Exploit", "api_c_in_Exec", "F_c_before_sink")
    assert R.TABLE2["VCCA"].x_h == ("Recv", "Ok", "notEff", "Args_eq_x_a", "H_c_in_Exec")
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


# (class, run, mutation, expected causes). A cause listed with a second one is implied by it:
# Ok needs Recv; VCCA's Args_eq_x_a compares with x_a's calls of api_c.
CASES = [
    ("affected", "x_a", _undelivered, ["x_a:Recv"]),
    ("affected", "x_a", _no_effect, ["x_a:Exploit_no_effect"]),
    ("affected", "x_a", _poc_acted, ["x_a:Exploit_poc_acted"]),
    ("affected", "x_a", _effect_before_sink, ["x_a:Exploit_no_sink_before_effect"]),
    ("affected", "x_a", lambda r: _without(r, "entry"), ["x_a:api_c_in_Exec"]),
    ("affected", "x_a", _rc_after_sink, ["x_a:F_c_before_sink"]),
    ("affected", "x_h", _undelivered, ["x_h:Recv", "x_h:Ok"]),
    ("affected", "x_h", _server_error, ["x_h:Ok"]),
    ("affected", "x_h", _effect, ["x_h:notEff"]),
    ("affected", "x_h", lambda r: _without(r, "entry"), ["x_h:api_c_in_Exec"]),
    ("CNP", "x_a", _undelivered, ["x_a:Recv"]),
    ("CNP", "x_a", _effect, ["x_a:notEff"]),
    ("CNP", "x_a", _foreign_error, ["x_a:Blocked_t"]),
    ("CNP", "x_a", _api_c_call, ["x_a:api_c_notin_Exec"]),
    ("CNP", "x_h", _undelivered, ["x_h:Recv"]),
    ("CNP", "x_h", _foreign_error, ["x_h:Blocked_t_or_noSite_and_Ok"]),
    ("CNP", "x_h", _lib_found, ["x_h:Lib_absent"]),
    ("CNP", "x_h", _effect, ["x_h:notEff"]),
    ("VCNP", "x_a", _undelivered, ["x_a:Recv"]),
    ("VCNP", "x_a", _effect, ["x_a:notEff"]),
    ("VCNP", "x_a", _no_site, ["x_a:Blocked_t"]),
    ("VCNP", "x_a", lambda r: _without(r, "entry"), ["x_a:api_c_in_Exec"]),
    ("VCNP", "x_a", _sink_line, ["x_a:H_c_notin_Exec"]),
    ("VCNP", "x_h", _undelivered, ["x_h:Recv"]),
    ("VCNP", "x_h", _foreign_error, ["x_h:Blocked_t_or_noSite_and_Ok"]),
    ("VCNP", "x_h", _effect, ["x_h:notEff"]),
    ("VCNP", "x_h", _sink_line, ["x_h:H_c_notin_Exec"]),
    ("VCNIEP", "x_a", _undelivered, ["x_a:Recv"]),
    ("VCNIEP", "x_a", _effect, ["x_a:notEff"]),
    ("VCNIEP", "x_a", _no_site, ["x_a:Blocked_t"]),
    ("VCNIEP", "x_a", _api_c_call, ["x_a:api_c_notin_Exec"]),
    ("VCNIEP", "x_h", _undelivered, ["x_h:Recv", "x_h:Blocked_t_or_noSite_and_Ok"]),
    ("VCNIEP", "x_h", _server_error, ["x_h:Blocked_t_or_noSite_and_Ok"]),
    ("VCNIEP", "x_h", _effect, ["x_h:notEff"]),
    ("VCNIEP", "x_h", _api_c_call, ["x_h:api_c_notin_Exec"]),
    ("VCCA", "x_a", _undelivered, ["x_a:Recv"]),
    ("VCCA", "x_a", _effect, ["x_a:notEff"]),
    ("VCCA", "x_a", lambda r: _without(r, "entry"), ["x_a:api_c_in_Exec", "x_h:Args_eq_x_a"]),
    ("VCCA", "x_h", _undelivered, ["x_h:Recv", "x_h:Ok"]),
    ("VCCA", "x_h", _server_error, ["x_h:Ok"]),
    ("VCCA", "x_h", _effect, ["x_h:notEff"]),
    ("VCCA", "x_h", _other_args, ["x_h:Args_eq_x_a"]),
    ("VCCA", "x_h", lambda r: _without(r, "sink"), ["x_h:H_c_in_Exec"]),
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
    covered = {(c, e[0]) for c, _, _, e in CASES}
    for cls, row in R.TABLE2.items():
        for run_name, names in (("x_a", row.x_a), ("x_h", row.x_h)):
            for name in names:
                # each reason a failure is split into; its not-measured form (the predicate's
                # own name, last) is covered by the not-measured tests
                for cause in R.causes_of(name)[:-1] or (name,):
                    assert (cls, f"{run_name}:{cause}") in covered


# ---- the cases the decision page names -------------------------------------------------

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


def test_effect_before_the_sink_is_no_exploit():
    xa, xh = affected_pair()
    sink_t = next(e["t"] for e in xa.chain if e["ev"] == "line")
    v = R.check("affected", replace(xa, effects=[effect_at(sink_t - 1)]), xh, CHAIN)
    assert v.causes == ["x_a:Exploit_no_sink_before_effect"]
    assert "not after the first sink" in v.detail


def test_effect_at_the_sinks_own_time_is_no_exploit():
    xa, xh = affected_pair()
    sink_t = next(e["t"] for e in xa.chain if e["ev"] == "line")
    assert R.check("affected", replace(xa, effects=[effect_at(sink_t)]), xh, CHAIN).causes == \
        ["x_a:Exploit_no_sink_before_effect"]


def test_effect_caused_by_the_poc_itself_is_no_exploit():
    xa, xh = affected_pair()
    xa = replace(xa, poc_actions=[{"event": "open", "target": "/watched/pwned"}])
    v = R.check("affected", xa, xh, CHAIN)
    assert v.causes == ["x_a:Exploit_poc_acted"]
    assert "did not stay a client" in v.detail


def test_a_poc_that_acted_names_the_poc_before_the_sinks_order():
    """Jawed, 2026-12-22: an effect beside a PoC that acted itself is the PoC's, even when it
    also came before the sink (the order is not read then); with no effect at all the
    cause is no effect."""
    xa, xh = affected_pair()
    sink_t = next(e["t"] for e in xa.chain if e["ev"] == "line")
    acted = [{"event": "open", "target": "/watched/pwned"}]
    early = replace(xa, poc_actions=acted, effects=[effect_at(sink_t - 1)])
    assert R.check("affected", early, xh, CHAIN).causes == ["x_a:Exploit_poc_acted"]
    assert R.check("affected", replace(xa, poc_actions=acted, effects=[]), xh, CHAIN).causes == \
        ["x_a:Exploit_no_effect"]


def test_an_effect_with_no_sink_during_the_request_is_no_sink_before_effect():
    xa, xh = affected_pair()
    v = R.check("affected", _without(xa, "sink"), xh, CHAIN)
    assert v.causes[0] == "x_a:Exploit_no_sink_before_effect"
    assert "the sink never executed during the request" in v.detail


def test_exploit_is_split_by_reason_and_keeps_its_name_when_not_measured():
    assert R.causes_of(R.EXPLOIT) == ("Exploit_no_effect", "Exploit_poc_acted",
                                      "Exploit_no_sink_before_effect", "Exploit")
    assert R.causes_of(R.RECV) == ("Recv",)


def test_not_eff_stays_strict_an_effect_with_no_sink_fails_it():
    # A not_affected run with an effect event and no sink at all: notEff fails anyway (Exploit's
    # time and client conditions are not read for not_affected rows).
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
    # the mutation, so H_c ∩ Exec = ∅ holds.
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
    # harmful_calls) is not removed by the mutation: H_c ∩ Exec = ∅ is not measured.
    xa, xh = vcnp_pair()
    missing = {"found": False, "reason": "no call to ['eval'] in C.construct"}
    xa = _resolve_instead(xa, "sink", **missing)
    xa = _resolve_instead(xa, "root_cause", found=False, reason="yaml/constructor.py not found under site-packages")
    v = R.check("VCNP", xa, xh, CHAIN)
    assert v.causes == ["x_a:H_c_notin_Exec"]
    assert "not measured" in v.detail and "not located: root_cause C.construct" in v.detail


def test_no_sink_line_found_anywhere_is_not_measured():
    # The root cause was found but holds no call of harmful_calls, and no other root cause
    # does: H_c was never located.
    xa, xh = vcnp_pair()
    xh = _resolve_instead(xh, "sink", found=False, holds_none=True, reason="no call to ['eval'] in C.construct")
    v = R.check("VCNP", xa, xh, CHAIN)
    assert v.causes == ["x_h:H_c_notin_Exec"] and "no sink line" in v.detail


@pytest.mark.parametrize("entry", [
    {"found": False, "reason": "no module yaml.lod"},
    {"found": False, "pending": True, "reason": "lazy; resolved at run time when first called"},
    {"found": False, "reason": "lazy; not seen at run time"},
])
def test_vcniep_with_an_unresolvable_fq_call_is_rejected(entry):
    # A wrong fq_call can no longer make api_c ∉ Exec hold (decision page, 12-21 review).
    xa, xh = vcniep_pair()
    v = R.check("VCNIEP", _resolve_instead(xa, "entry", **entry), _resolve_instead(xh, "entry", **entry),
                CHAIN)
    assert v.causes == ["x_a:api_c_notin_Exec", "x_h:api_c_notin_Exec"]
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
    xa, xh = vcniep_pair()
    xh = _resolve_instead(xh, "site_file", found=False, reason="cannot read or parse /app/app.py")
    v = R.check("VCNIEP", xa, xh, CHAIN)
    assert v.causes == ["x_h:Blocked_t_or_noSite_and_Ok"] and "Sites_t not located" in v.detail


def test_affected_names_the_unlocated_sink_when_it_fails():
    xa, xh = affected_pair()
    xa = _with_events(_without(xa, "sink"), {"ev": "resolve", "role": "sink", "fn": "C.construct",
                                             "found": False, "reason": "no call of eval"})
    v = R.check("affected", xa, xh, CHAIN)
    assert v.causes == ["x_a:Exploit_no_sink_before_effect", "x_a:F_c_before_sink"]
    assert "not located: sink C.construct: no call of eval" in v.detail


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
    assert v.causes == ["x_a:H_c_notin_Exec"]


@pytest.mark.parametrize("field,predicates", [
    ("chain", ["x_a:Blocked_t", "x_a:api_c_notin_Exec"]),
    ("effects", ["x_a:notEff"]),
    ("driver", ["x_a:Recv"]),
])
def test_a_collector_that_gave_nothing_rejects_naming_the_predicate(field, predicates):
    xa, xh = cnp_pair()
    v = R.check("CNP", replace(xa, **{field: None}), xh, CHAIN)
    assert v.causes == predicates
    assert all(why.startswith("not measured: ") for _, _, why in v.failed)


def test_no_start_event_is_not_measured():
    xa, xh = cnp_pair()
    v = R.check("CNP", xa, replace(xh, chain=[]), CHAIN)
    assert v.causes == ["x_h:Blocked_t_or_noSite_and_Ok", "x_h:Lib_absent"]
    assert "never started" in v.detail


def test_exploit_not_measured_when_the_poc_tracer_gave_nothing():
    xa, xh = affected_pair()
    v = R.check("affected", replace(xa, poc_actions=None), xh, CHAIN)
    assert v.causes == ["x_a:Exploit"] and "not measured: Client" in v.detail


def test_vcca_args_compare_only_the_request_and_refuse_a_capped_trace():
    xa, xh = vcca_pair()
    # A startup call with another value (a fresh temp path) before the harmless request.
    startup = {"seq": -1, "t": 1, "ev": "call", "role": "entry", "fn": "yaml.load", "id": 77,
               "args": {"stream": "'/tmp/xyz'"}, **_hashed({"stream": "'/tmp/xyz'"})}
    xh2 = replace(xh, chain=[xh.chain[0], startup] + xh.chain[1:],
                  driver=replace(xh.driver, request_t=5))
    assert R.check("VCCA", xa, xh2, CHAIN).holds
    assert R.check("VCCA", xa, replace(xh2, driver=replace(xh.driver, request_t=None)),
                   CHAIN).causes == ["x_h:Args_eq_x_a"]
    many = [{"seq": 100 + i, "t": 900 + i, "ev": "call", "role": "entry", "fn": "yaml.load", "id": 500 + i,
             "args": {"stream": "'a: 1'"}, **_hashed({"stream": "'a: 1'"})} for i in range(50)]
    v = R.check("VCCA", replace(xa, chain=xa.chain + many), xh, CHAIN)
    assert v.causes == ["x_h:Args_eq_x_a"] and "not measured: Args" in v.detail


def test_cnp_lib_absent_and_the_clean_branch():
    xa, _ = cnp_pair()
    xh = run("x_h", Trace(lib_found=False))          # no site reached, Ok
    assert R.check("CNP", xa, xh, CHAIN).holds
    assert R.check("CNP", xa, _lib_found(xh), CHAIN).causes == ["x_h:Lib_absent"]


def test_obf_variant_uses_its_parents_row():
    assert R.row_of("OBF:VCNP") is R.TABLE2["VCNP"]
    assert R.row_of("vulnerable_code_not_present") is R.TABLE2["VCNP"]
    assert R.class_key("not_affected", "vulnerable_code_not_present") == "VCNP"
    assert R.class_key("affected") == "affected"
    xa, xh = vcnp_pair()
    xa = _sink_line(xa)
    assert R.check("OBF:VCNP", xa, xh, CHAIN).causes == R.check("VCNP", xa, xh, CHAIN).causes
    with pytest.raises(ValueError):
        R.row_of("inline_mitigations_already_exist")
    with pytest.raises(ValueError):
        R.class_key("not_affected", "inline_mitigations_already_exist")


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


# ---- what ran during the request (decision page, 12-21 review) -------------------------

def _at(r: RunRecord, request_t: int) -> RunRecord:
    return replace(r, driver=replace(r.driver, request_t=request_t))


def test_in_exec_and_exploit_count_only_the_request():
    xa, xh = affected_pair()
    first_call = min(e["t"] for e in xa.chain if e["ev"] == "call")
    late = max(e["t"] for e in xa.chain) + 1
    v = R.check("affected", _at(xa, late), xh, CHAIN)      # everything ran before the request
    assert v.causes == ["x_a:Exploit_no_sink_before_effect", "x_a:api_c_in_Exec", "x_a:F_c_before_sink"]
    assert "during the request" in v.detail
    assert R.check("affected", _at(xa, first_call), xh, CHAIN).holds


def test_exploit_takes_a_sink_hit_of_the_request_before_the_effect():
    # The sink line ran at startup and again in the request; the effect follows the second.
    xa = Trace().call("root_cause", "C.construct").line("sink", SINK)
    request_t = xa.t + 1
    xa.call("entry", "yaml.load").call("root_cause", "C.construct").line("sink", SINK)
    _, xh = affected_pair()
    attack = run("x_a", xa, effects=[effect_at(xa.t + 5)], request_t=request_t)
    assert R.check("affected", attack, xh, CHAIN).holds
    # An effect between the startup hit and the request's: not after a sink of the request.
    early = replace(attack, effects=[effect_at(request_t)])
    assert R.check("affected", early, xh, CHAIN).causes == ["x_a:Exploit_no_sink_before_effect"]


def test_notin_exec_counts_the_whole_run_startup_included():
    xa, xh = vcniep_pair()
    startup = Trace().call("entry", "yaml.load")
    xh2 = run("x_h", startup, request_t=startup.t + 100)
    v = R.check("VCNIEP", xa, xh2, CHAIN)
    assert v.causes == ["x_h:api_c_notin_Exec"]


def test_a_point_capped_before_the_request_is_not_measured_during_it():
    xa, xh = affected_pair()
    cap = {"ev": "cap", "role": "entry", "fn": "yaml.load", "limit": 50}
    xa = _with_events(_without(xa, "entry"), cap)
    v = R.check("affected", _at(xa, max(e["t"] for e in xa.chain) + 1), xh, CHAIN)
    assert ("x_a", "api_c_in_Exec") in [(r, n) for r, n, _ in v.failed]
    why = next(w for r, n, w in v.failed if n == "api_c_in_Exec")
    assert why.startswith("not measured") and "cap was reached before the request" in why


def test_a_cap_event_in_the_request_is_a_hit():
    xa, xh = affected_pair()
    late = max(e["t"] for e in xa.chain) + 1
    cap = {"ev": "cap", "role": "entry", "fn": "yaml.load", "limit": 50}
    xa = _with_events(_at(xa, late), cap)
    v = R.check("affected", xa, xh, CHAIN)
    assert "x_a:api_c_in_Exec" not in v.causes


# ---- a class with no row ---------------------------------------------------------------

def test_a_class_with_no_row_is_no_row():
    with pytest.raises(R.NoRow) as exc:
        R.class_key("not_affected", "inline_mitigations_already_exist")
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
    xa.call("root_cause", "C.construct")
    xh = Trace().call("entry", "yaml.load", capped, whole={"stream": "'aaaa" + "Y" * 400 + "zzzz'"})
    xh.call("root_cause", "C.construct").line("sink", SINK)
    v = R.check("VCCA", run("x_a", xa), run("x_h", xh), CHAIN)
    assert v.causes == ["x_h:Args_eq_x_a"] and "whole-repr hashes" in v.detail
    same = Trace().call("entry", "yaml.load", capped, whole={"stream": "'aaaa" + "X" * 400 + "zzzz'"})
    same.call("root_cause", "C.construct").line("sink", SINK)
    assert R.check("VCCA", run("x_a", xa), run("x_h", same), CHAIN).holds


def test_args_with_no_whole_repr_are_not_measured():
    xa, xh = vcca_pair()
    xh = replace(xh, chain=[{**e, "arg_sha": {"stream": None}} if e.get("role") == "entry" and e["ev"] == "call"
                            else e for e in xh.chain])
    v = R.check("VCCA", xa, xh, CHAIN)
    assert v.causes == ["x_h:Args_eq_x_a"] and "not measured: Args" in v.detail
