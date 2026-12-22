"""The derived predicates over the observations that the chain predicates (`reach`) do not
cover, the unlocated-point rule, and what the #188 fixed-release audit reads
(wiki/decisions/2026-12-21-vdyn-chain-observations.md).

    Blocked_t(P,x) <=> Exec ∩ Sites_t != ∅  and  Err ⊆ Sites_t           (the paper's)

Err ⊆ Sites_t is read against the sites that executed: an error raised at a site line means
that line ran. Blocked_t reads the sites that ran from the request on (`exec_(...,
request=True)`). Exploit(P,x) = Reach(P,x,eps) ∧ Client(PoC) is `reach.exploit`. A chain
point the tracer could not locate counts as not executed only where the mutation removes it
(`removed`); anywhere else "never executes" on it is not measured (`not_located`).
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
    """What the audit's attack on Lib@fix reads: Eff, Recv and Reach(api_c), each None
    when not measured (`not_measured` names why). The decision page's mapping:

        eff                                      effect_persists
        not eff, recv and api_c_executed         blocked  (Reach(P,x,api_c))
        otherwise                                as #188 (no_reading when eff is None,
                                                 attack_not_delivered, delivery_not_recorded)
    Args at every level is recorded (`observe.args`), never decided on."""
    eff: bool | None
    recv: bool | None
    api_c_executed: bool | None
    not_measured: dict[str, str] = field(default_factory=dict)


def fixed_attack(xa_fix: RunRecord, chain: Chain) -> FixedAttack:
    """The Lib@fix attack's readings (`FixedAttack`): api_c ∈ Exec is Reach(P,x,api_c)."""
    from vexds.verify.chain import reach as S      # here: reach imports this module
    missing: dict[str, str] = {}

    def read(name, fn):
        try:
            return fn()
        except O.NotMeasured as nm:
            missing[name] = nm.reason
            return None

    effects = read("Eff", lambda: O.eff(xa_fix))
    got = read("Recv", lambda: O.recv(xa_fix))
    reached = read("Exec", lambda: S.reach(xa_fix, chain, S.API_C))
    ran = None if reached is None else reached.holds
    if ran is False and reached.step == S.API_C and not reached.order and "not located" in reached.reason:
        # api_c not located on Lib@fix (a fix that moved or renamed it): "not called" is not
        # measured, so the outcome is delivery_not_recorded, never attack_not_delivered.
        missing["Exec"] = reached.reason
        ran = None
    return FixedAttack(eff=None if effects is None else bool(effects), recv=got,
                       api_c_executed=ran, not_measured=missing)
