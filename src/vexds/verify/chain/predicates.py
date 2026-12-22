"""The derived predicates over the observations (no collector of their own), and what the
#188 fixed-release audit reads from them (wiki/decisions/2026-12-21-vdyn-chain-observations.md).

    Blocked_t(P,x) <=> Exec ∩ Sites_t != ∅  and  Err ⊆ Sites_t           (the paper's)
    Exploit(P,x)   <=> Eff and H_c ∩ Exec != ∅ and t(first eps_c event) > t(first sink)
                       and Client(PoC)                                    (new)

"Before" is time order, not call nesting. Err ⊆ Sites_t is read against the sites that
executed: an error raised at a site line means that line ran.

What ran during the request (decision page, "Settled during the code review"): Exploit,
"∈ Exec" and "F_c before the sink" read `exec_(..., request=True)` (from the PoC's first
request on, http; the whole run, cli); the "∉ Exec" and "H_c ∩ Exec = ∅" predicates read the
whole run. A chain point the tracer could not locate counts as not executed only where the
mutation removes it (`removed`); anywhere else a "∉" predicate on it is not measured.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vexds.verify.chain import observe as O
from vexds.verify.chain.record import RunRecord
from vexds.verify.chain.seedchain import Chain

#: The classes whose mutation removes chain points: CNP uninstalls Lib (api_c, F_c and H_c
#: cannot be located), VCNP stubs the root cause (its sink lines are gone).
CNP = "CNP"
VCNP = "VCNP"


def blocked(ex: O.Exec, errors: list[O.ErrorPoint]) -> bool:
    """Blocked_t: a site of t executed, and every escaping error was raised at a site."""
    return bool(ex.sites) and all(e.point in ex.sites for e in errors)


def blind(ex: O.Exec, *kinds: str) -> str | None:
    """Why `ex` cannot tell whether a point of `kinds` ran during the request (its recorded
    hits ended at the tracer's cap before the request), None when it can."""
    names = [b for b in ex.blind if b.split(" ", 1)[0] in kinds]
    return (f"the tracer's cap was reached before the request for {'; '.join(names)}"
            if names else None)


#: Why Exploit(P,x) fails, one rejection cause each (Jawed, 2026-12-22): no effect at all
#: (the PoC's), the PoC acted itself, so the effect may be its own (the PoC's), an effect with
#: no sink hit before it during the request (P made it without Lib's sink: the consumer's).
NO_EFFECT = "no_effect"
POC_ACTED = "poc_acted"
NO_SINK_BEFORE_EFFECT = "no_sink_before_effect"


def exploit_failure(r: RunRecord, chain: Chain) -> tuple[str, str] | None:
    """Why Exploit(P,x) does not hold, as (`NO_EFFECT` | `POC_ACTED` |
    `NO_SINK_BEFORE_EFFECT`, reason), None when it holds. Each observation is read only
    when the ones before it leave Exploit open: no effect is a failure whatever the trace;
    with an effect, Client comes before the sink's order, since an effect beside a PoC that
    acted itself says nothing about P. Raises `observe.NotMeasured` (Eff's time, Client,
    or Exec unknown)."""
    effects = O.eff(r)
    if not effects:
        return NO_EFFECT, "no effect event"
    if not O.client(r):
        return POC_ACTED, "the PoC did not stay a client (it acted itself)"
    if effects[0].t is None:
        raise O.NotMeasured("Eff", f"the effect ({effects[0].channel}) occurred at an unknown time: "
                                   "no event names when, so its order after the sink cannot be read")
    ex = O.exec_(r, chain, request=True)
    if ex.first_sink_t is None:
        why = blind(ex, "sink", "root_cause")
        if why:
            raise O.NotMeasured("Exec", why)
        return NO_SINK_BEFORE_EFFECT, ("the sink never executed during the request"
                                       + unresolved_note(ex, "sink", "root_cause"))
    if not effects[0].t > ex.first_sink_t:
        return NO_SINK_BEFORE_EFFECT, (f"the first effect ({effects[0].channel}, t={effects[0].t}) "
                                       f"is not after the first sink of the request (t={ex.first_sink_t})")
    return None


def unresolved_note(ex: O.Exec, *roles: str) -> str:
    """The chain points of `roles` the tracer could not locate, for a failure reason."""
    names = [str(u) for u in ex.unresolved if u.role in roles]
    return f" (not located: {'; '.join(names)})" if names else ""


def removed(u: O.Unlocated, ex: O.Exec, cls: str) -> bool:
    """Whether the class's mutation removes the unlocated point `u`, so that it counts as
    not executed: CNP with Lib absent (every point in Lib), VCNP's stubbed root cause's sink
    lines. A root cause found but holding no call of `harmful_calls` holds no sink (H_c is
    located elsewhere, mlflow) and is never a gap."""
    if u.holds_none:
        return True
    if cls == CNP and not ex.lib_found:
        return True
    return cls == VCNP and u.role == "sink" and u.stub


def not_located(ex: O.Exec, cls: str, *roles: str) -> str | None:
    """Why a "∉ Exec" predicate over `roles` is not measured on `ex` (whole-run Exec), None
    when every point of those roles was located or removed by the class's mutation. H_c is
    not located either when no sink line was found at all (and none was stubbed away)."""
    gaps = [str(u) for u in ex.unresolved if u.role in roles and not removed(u, ex, cls)]
    if "sink" in roles and not ex.sink_located and not (cls == CNP and not ex.lib_found) \
            and not any(u.role == "sink" and removed(u, ex, cls) and not u.holds_none
                        for u in ex.unresolved):
        gaps.append("sink: no sink line of the seed's harmful_calls was found in F_c")
    return f"not located: {'; '.join(gaps)}" if gaps else None


# ---- the #188 audit --------------------------------------------------------------------

@dataclass(frozen=True)
class FixedAttack:
    """What the audit's attack on Lib@fix reads: Eff, Recv and api_c in Exec, each None
    when not measured (`not_measured` names why). The decision page's mapping:

        eff                                      effect_persists
        not eff, recv and api_c_executed         blocked  (api_c ∈ Exec during the request)
        otherwise                                as #188 (no_reading when eff is None,
                                                 attack_not_delivered, delivery_not_recorded)
    Args at every level is recorded (`observe.args`), never decided on."""
    eff: bool | None
    recv: bool | None
    api_c_executed: bool | None
    not_measured: dict[str, str] = field(default_factory=dict)


def fixed_attack(xa_fix: RunRecord, chain: Chain) -> FixedAttack:
    """The Lib@fix attack's readings (`FixedAttack`)."""
    missing: dict[str, str] = {}

    def read(name, fn):
        try:
            return fn()
        except O.NotMeasured as nm:
            missing[name] = nm.reason
            return None

    effects = read("Eff", lambda: O.eff(xa_fix))
    got = read("Recv", lambda: O.recv(xa_fix))
    ex = read("Exec", lambda: O.exec_(xa_fix, chain, request=True))
    ran = None if ex is None else ex.entry is not None
    if ran is False and blind(ex, "entry"):
        missing["Exec"] = blind(ex, "entry")
        ran = None
    elif ran is False and any(u.role == "entry" for u in ex.unresolved):
        # api_c not located on Lib@fix (a fix that moved or renamed it): "not called" is not
        # measured, so the outcome is delivery_not_recorded, never attack_not_delivered.
        missing["Exec"] = "not located: " + "; ".join(str(u) for u in ex.unresolved if u.role == "entry")
        ran = None
    return FixedAttack(eff=None if effects is None else bool(effects), recv=got,
                       api_c_executed=ran, not_measured=missing)
