"""The chain predicates Pass(P,x,s), Halt(P,x,s) and Blocked(P,x,t): how far a run got
along the seed's chain, in order (wiki/decisions/2026-12-21-vdyn-chain-observations.md,
"Table 2: the rows V_dyn checks (12-22: written over the chain)").

    σ_c = ⟨ recv, c_P, api_c, F_c, H_c, eps ⟩            the seed's chain
    σ_t = σ_c up to the step before cut(t), then site     the mutant's chain

    recv   x arrived: the driver's `request_t` (http: the PoC started delivering), the `run`
           event (cli: P's code started with the payload); only when Recv(P,x) holds
    c_P    a call of the consumer call (`Chain.c_p`, role `consumer_call`); a direct seed
           has no step of its own: c_P is api_c
    api_c  a call of the entry point (role `entry`)
    F_c    a root-cause function entered
    H_c    a sink line executed; with the seed's sink `entry`, a root cause entered (not a
           VCNP stub)
    eps    an effect event outside P
    site   site_t, a point of Sites_t executed (the feature-off raise t put in place of
           cut(t): c_P for CNP and VCNIEP, F_c for VCNP; VCCA cuts nothing)

Each step's time is one of its executions, except eps: its time is the first effect event
of the run (12-23: a sink before the first effect; an effect before every sink fails even
when a later one follows a sink). Pass(s): every step up to s happens, each at or after the
previous one's chosen time (strictly after it for eps); steps that are the same function may
share a time. A greedy pass, each step at its earliest execution not before the previous
step's, decides it: an earlier choice never removes a later option. Halt(s):
Pass(s), and no execution step of σ_c after s runs anywhere in the run (start-up included;
12-23, Catherine's #189 point 8). eps is not one of them: ¬Eff is its own predicate in
Table 2. After site: Lib's own steps api_c, F_c and H_c for CNP and VCNIEP, not c_P (12-24): a
transitive seed's M.f may have started when the site runs. CNP: M imports Lib inside M.f, and
the site is the `except ImportError` around P's call of M.f. VCNIEP: M is a folder beside
app.py, and the guard is around the call of api_c inside M.f. H_c only for VCNP (its site is
inside F_c, so F_c is entered). Blocked(P,x,t) =
Halt(P,x,site) ∧ Err ⊆ Sites_t: a site run at start-up, before recv, does not count.

"During the request" needs no rule of its own: every step comes after recv. An execution
past the tracer's cap is unrecorded (its `cap` event stands for the first of them): a step
whose recorded executions all come too early but that was capped is not measured. A point
the tracer could not locate counts as never executed only where the class's mutation removes
it (`predicates.removed`: CNP with Lib absent, VCNP's stubbed sink); elsewhere "never
executes" on it is not measured. Pass is not measured either at a step none of whose points
can be located (`predicates.nowhere`; `StepNotMeasured.unlocated`): for api_c, F_c and H_c
it is absent from Lib or has no Python code, no app and no PoC can change that, and the seed
is at fault; for a transitive seed's c_P, M.f has no Python code to trace, and the app is (SYNTH writes M). An entry point still pending (never bound at run time) was just
never executed.
"""

from __future__ import annotations

from dataclasses import dataclass

from vexds.verify.chain import observe as O
from vexds.verify.chain import predicates as P
from vexds.verify.chain.record import RunRecord
from vexds.verify.chain.seedchain import Chain

RECV, C_P, API_C, F_C, H_C, EPS = "recv", "c_P", "api_c", "F_c", "H_c", "eps"
#: σ_c, every step a transitive seed has; a direct seed's has no c_P (`steps_of`).
STEPS = (RECV, C_P, API_C, F_C, H_C, EPS)
#: site_t, the mutant's last step (`steps_t`).
SITE = "site"
#: The suffix of a step's failure name when the step executed, but never in order.
ORDER = "order"
#: The suffix of Pass's failure name when none of the step's points can be located.
UNLOCATED = "unlocated"
#: cut(t): the step of σ_c each feature-off class disables (VCCA cuts nothing).
CUT = {"CNP": C_P, "VCNIEP": C_P, "VCNP": F_C}


def steps_of(chain: Chain) -> tuple[str, ...]:
    """σ_c of the seed: without c_P when c_P is api_c (a direct seed)."""
    return STEPS if chain.consumer_role != "entry" else tuple(s for s in STEPS if s != C_P)


def steps_t(chain: Chain, cls: str) -> tuple[str, ...]:
    """σ_t: σ_c up to the step before cut(t), then site. CNP and VCNIEP: (recv, site);
    VCNP: (recv, [c_P,] api_c, site)."""
    sigma = steps_of(chain)
    cut = c_p_step(chain) if CUT[cls] == C_P else CUT[cls]
    return sigma[:sigma.index(cut)] + (SITE,)


def halted(chain: Chain, step: str, cls: str | None = None) -> tuple[str, ...]:
    """The execution steps of σ_c that must never run once Halt's `step` passed (12-23): every
    step of σ_c after it, eps left out (¬Eff is its own predicate). After `SITE`: Lib's steps
    (api_c, F_c, H_c) for CNP and VCNIEP (a transitive seed's M.f may have started, 12-24),
    H_c for VCNP (its site is inside F_c, which is entered)."""
    sigma = steps_of(chain)
    if step == SITE:
        first = {"CNP": API_C, "VCNIEP": API_C, "VCNP": H_C}[cls]
        rest = sigma[sigma.index(first):]
    else:
        rest = sigma[sigma.index(step) + 1:]
    return tuple(s for s in rest if s not in (RECV, EPS))


def c_p_step(chain: Chain) -> str:
    """The step that is c_P: its own for a transitive seed, api_c for a direct one."""
    return C_P if C_P in steps_of(chain) else API_C


class StepNotMeasured(O.NotMeasured):
    """A step's executions cannot be read: the step names the failure. `unlocated`: because
    none of its points can be located (`predicates.nowhere`)."""

    def __init__(self, step: str, observation: str, reason: str, unlocated: bool = False):
        super().__init__(observation, reason)
        self.step = step
        self.unlocated = unlocated


@dataclass(frozen=True)
class Outcome:
    """Pass, Halt or Blocked: `holds`, else the step that failed, `order` when it executed
    but never in order (else it never executed), `ran` when it is the step after Halt's
    that executed, `err` for Blocked's error outside the sites, and why."""
    holds: bool
    step: str | None = None
    order: bool = False
    reason: str = ""
    ran: bool = False
    err: bool = False

    def name(self, predicate: str) -> str:
        """The failure's name: `<predicate>_<step>`, `_order` added for an order failure
        (`Pass_F_c`, `Pass_eps_order`, `Blocked_site`), `<predicate>_halt_<step>` for the
        step after Halt's that ran (`Blocked_halt_H_c`), `<predicate>_err`."""
        if self.err:
            return f"{predicate}_err"
        if self.ran:
            return f"{predicate}_halt_{self.step}"
        return f"{predicate}_{self.step}" + (f"_{ORDER}" if self.order else "")


@dataclass(frozen=True)
class _Execs:
    times: tuple[int, ...]          # the recorded executions, in time order
    capped: bool = False            # past the tracer's cap: later executions unrecorded
    unknown: bool = False           # eps: an effect event whose time is not known


def _roles(chain: Chain, step: str) -> tuple[str, ...]:
    """The tracer roles of a step's points (for the unlocated-point rule)."""
    return {C_P: (chain.consumer_role,), API_C: ("entry",), F_C: ("root_cause",),
            H_C: ("sink", "root_cause")}.get(step, ())


def _execs(r: RunRecord, chain: Chain, step: str, every: bool = False) -> _Execs:
    """Every execution of `step` in the whole run. Raises `StepNotMeasured`.

    For H_c with `sink.sink_functions`, a hit of a harmful call with no root-cause call on the
    stack (`under_rc` false) is not H_c where H_c must run (Pass): it ran by another path.
    `every` counts it too, for the checks where H_c must not run (Halt's later steps, VCNP's
    harmless run): any execution of Cut_t shows the vulnerable code ran by another path, so the
    transformation did not stop it (the paper's Cut_t; #207 review, point 1)."""
    if step == RECV:
        try:
            received = O.recv(r)
        except O.NotMeasured as nm:
            raise StepNotMeasured(RECV, nm.observation, nm.reason) from None
        if not received:
            return _Execs(())
        if r.driver.transport == "http":
            if r.driver.request_t is None:
                raise StepNotMeasured(RECV, "Recv", "the driver recorded no request time")
            return _Execs((r.driver.request_t,))
        runs = sorted(O._t(e) for e in O._chain(r, "Recv") if e.get("ev") == "run")
        if not runs:
            raise StepNotMeasured(RECV, "Recv", "no `run` event: when P's code started is not known")
        return _Execs(tuple(runs))
    if step == EPS:
        try:
            effects = O.eff(r)
        except O.NotMeasured as nm:
            raise StepNotMeasured(EPS, nm.observation, nm.reason) from None
        return _Execs(tuple(sorted(e.t for e in effects if e.t is not None)),
                      unknown=any(e.t is None for e in effects))
    try:
        events = O._chain(r, "Exec")
    except O.NotMeasured as nm:
        raise StepNotMeasured(step, nm.observation, nm.reason) from None
    if step == SITE:
        found = [e for e in events if e.get("ev") in ("line", "cap") and e.get("role") == "site"
                 and "file" in e]
    elif step == H_C and chain.sink_is_entry:
        stubs = {str(e.get("fn")) for e in events if e.get("ev") == "resolve"
                 and e.get("role") == "sink" and e.get("stub")}
        found = [e for e in events if e.get("ev") in ("call", "cap") and e.get("role") == "root_cause"
                 and "file" not in e and str(e.get("fn")) not in stubs]
    elif step == H_C:
        found = [e for e in events if e.get("ev") in ("line", "cap") and e.get("role") == "sink"
                 and "file" in e and (every or e.get("under_rc") is not False)]
    else:
        role = {C_P: chain.consumer_role, API_C: "entry", F_C: "root_cause"}[step]
        found = [e for e in events if e.get("ev") in ("call", "cap") and e.get("role") == role
                 and "file" not in e and (step != C_P or str(e.get("fn")) in chain.c_p)]
    # One activation of a function that is two chain points (an entry point that is also a
    # root cause) writes one call event per role, a few ns apart: they share its first time.
    first: dict[tuple, int] = {}
    for e in events:
        if e.get("ev") == "call":
            k = (e.get("pid"), e.get("id"))
            first[k] = min(first.get(k, O._t(e)), O._t(e))
    return _Execs(tuple(sorted(first[(e.get("pid"), e.get("id"))] if e.get("ev") == "call"
                               else O._t(e) for e in found)),
                  capped=any(e.get("ev") == "cap" for e in found))


def _unresolved_note(r: RunRecord, chain: Chain, step: str) -> str:
    try:
        ex = O.exec_(r, chain)
    except O.NotMeasured:
        return ""
    if step == SITE:
        return f" (site files not read: {'; '.join(ex.sites_unmeasured)})" if ex.sites_unmeasured else ""
    return P.unresolved_note(ex, *_roles(chain, step))


def _nowhere(r: RunRecord, chain: Chain, step: str) -> str | None:
    """`predicates.nowhere` of one of σ_c's steps in the code; None for recv, site and eps."""
    roles = _roles(chain, step)
    return P.nowhere(O.exec_(r, chain), roles[0]) if roles else None


def passes(r: RunRecord, chain: Chain, step: str, cls: str | None = None) -> Outcome:
    """Pass(P,x,step) on the run, along σ_c, or along σ_t for the feature-off class `cls`
    (where `step` may be `SITE`). eps is the run's first effect event: it must come strictly
    after the sink's chosen time (12-23). Raises `StepNotMeasured` (the step whose executions
    cannot be read, or that was capped before any order could be found, or an effect at an
    unknown time when no known effect already fails the order)."""
    sigma = steps_t(chain, cls) if cls in CUT and step == SITE else steps_of(chain)
    step = c_p_step(chain) if step == C_P else step
    prev: int | None = None
    prev_step = None
    for s in sigma[:sigma.index(step) + 1]:
        ex = _execs(r, chain, s)
        strict = s == EPS
        if strict:
            # eps is the first effect event, not any one: an effect at or before the previous
            # step fails the order even when a later effect follows it (12-23).
            if ex.times and (prev is None or ex.times[0] > prev) and not ex.unknown:
                prev, prev_step = ex.times[0], s
                continue
            if ex.times and prev is not None and ex.times[0] <= prev:
                return Outcome(False, s, True,
                               f"the first effect event (t={ex.times[0]}) is not after "
                               f"{prev_step} (t={prev})")
            if ex.unknown:
                raise StepNotMeasured(s, "Eff", f"{s} after {prev_step} (t={prev}): an effect "
                                                "occurred at an unknown time, so the first "
                                                "effect's time is not known")
            return Outcome(False, s, False, "no effect event")
        later = [t for t in ex.times if prev is None or t >= prev]
        if later:
            prev, prev_step = later[0], s
            continue
        if ex.capped:
            raise StepNotMeasured(s, "Exec", f"{s} after {prev_step} (t={prev}): the tracer's "
                                             "cap was reached: later executions were not recorded")
        if not ex.times and s == H_C:
            off = _execs(r, chain, s, every=True)
            if off.times:                # it ran, only by another path (#207 review, point 4)
                return Outcome(False, s, False,
                               f"{s} executed (first at t={off.times[0]}) but never with a root-cause "
                               "call on the stack (sink.reached: later if the root cause only passes "
                               "the data on)")
        if not ex.times:
            gap = _nowhere(r, chain, s)
            if gap:
                raise StepNotMeasured(s, "Exec", gap, unlocated=True)
            what = {RECV: "P did not start or did not receive x"}.get(s, f"{s} never executed")
            return Outcome(False, s, False, what + _unresolved_note(r, chain, s))
        return Outcome(False, s, True,
                       f"{s} executed (first at t={ex.times[0]}) but never at or after "
                       f"{prev_step} (t={prev})")
    return Outcome(True)


def executions(r: RunRecord, chain: Chain, step: str, cls: str) -> tuple[int, ...]:
    """The whole run's executions of `step` (start-up included), () when it never executed.
    An unlocated point counts as never executed only where `cls`'s mutation removes it.
    Raises `StepNotMeasured`."""
    step = c_p_step(chain) if step == C_P else step
    ex = _execs(r, chain, step, every=True)      # must not run: any path counts
    if ex.times:
        return ex.times
    try:
        gap = P.not_located(O.exec_(r, chain), cls, *_roles(chain, step))
    except O.NotMeasured as nm:
        raise StepNotMeasured(step, nm.observation, nm.reason) from None
    if gap:
        raise StepNotMeasured(step, "Exec", gap)
    return ()


def halt(r: RunRecord, chain: Chain, step: str, cls: str) -> Outcome:
    """Halt(P,x,step): Pass(step), and no step of σ_c after it (`halted`: eps left out)
    executes in the whole run (12-23). A step that ran fails it, named (`ran`), the first in
    σ_c's order; one that cannot be read raises `StepNotMeasured` naming it, unless a later
    step ran (a definite failure wins over a not-measured one)."""
    step = c_p_step(chain) if step == C_P else step
    got = passes(r, chain, step, cls)
    if not got.holds:
        return got
    unread: StepNotMeasured | None = None
    for nxt in halted(chain, step, cls):
        try:
            ran = executions(r, chain, nxt, cls)
        except StepNotMeasured as nm:
            unread = unread or nm
            continue
        if ran:
            return Outcome(False, nxt, reason=f"{nxt} executed (first at t={ran[0]})", ran=True)
    if unread is not None:
        raise unread
    return Outcome(True)


def blocked(r: RunRecord, chain: Chain, cls: str) -> Outcome:
    """Blocked(P,x,t) = Halt(P,x,site_t) ∧ Err ⊆ Sites_t: the site ran after the input
    arrived, the chain went no further, and the only errors escaping P were raised at a
    site (an error raised at a site line means that line ran). Raises `StepNotMeasured`
    (`step` "err" for Err)."""
    got = halt(r, chain, SITE, cls)
    if not got.holds:
        return got
    try:
        sites = O.exec_(r, chain).sites
        foreign = [e.point for e in O.err(r) if e.point not in sites]
    except O.NotMeasured as nm:
        raise StepNotMeasured("err", nm.observation, nm.reason) from None
    if foreign:
        return Outcome(False, reason=f"an error escaped P outside the sites: {foreign[0]}", err=True)
    return Outcome(True)


def exploit(r: RunRecord, chain: Chain) -> tuple[bool, str | None]:
    """Exploit(P,x) = Pass(P,x,eps) ∧ Client(PoC): (holds, why not). The #188 audit's
    reference run on Lib@vuln decides it. Raises `observe.NotMeasured`."""
    got = passes(r, chain, EPS)
    if not got.holds:
        return False, f"{got.name('Pass')}: {got.reason}"
    if not O.client(r):
        return False, "Client: the PoC did not stay a client (it acted itself)"
    return True, None
