"""The unlocated-point rule the chain predicates (`steps`) read, and what the #188
fixed-release audit reads (wiki/decisions/2026-12-21-vdyn-chain-observations.md).

A chain point the tracer could not locate counts as not executed only where the mutation
removes it (`removed`); anywhere else "never executes" on it is not measured
(`not_located`). Blocked and Exploit are `steps.blocked` and `steps.exploit`.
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
#: The tracer roles of Lib's own points, the ones CNP's uninstall removes. A transitive
#: seed's wrapper M.f (`consumer_call`) and its class's constructor stay installed: an
#: unlocated one is not measured, even with Lib absent (Catherine's #189 review).
LIB_ROLES = frozenset(("entry", "root_cause", "sink"))


def unresolved_note(ex: O.Exec, *roles: str) -> str:
    """The chain points of `roles` the tracer could not locate, for a failure reason."""
    names = [str(u) for u in ex.unresolved if u.role in roles]
    return f" (not located: {'; '.join(names)})" if names else ""


def removed(u: O.Unlocated, ex: O.Exec, cls: str) -> bool:
    """Whether the class's mutation removes the unlocated point `u`, so that it counts as
    not executed: CNP with Lib absent (every point in Lib: `LIB_ROLES`, not a transitive
    seed's M.f, which stays installed), VCNP's stubbed root cause's sink lines. A root cause
    found but holding no call of `harmful_calls` holds no sink (H_c is located elsewhere,
    mlflow) and is never a gap."""
    if u.holds_none:
        return True
    if cls == CNP and not ex.lib_found:
        return u.role in LIB_ROLES
    return cls == VCNP and u.role == "sink" and u.stub


def not_located(ex: O.Exec, cls: str, *roles: str) -> str | None:
    """Why a "∉ Exec" predicate over `roles` is not measured on `ex` (whole-run Exec), None
    when every point of those roles was located or removed by the class's mutation. H_c is
    not located either when no sink line was found at all (and none was stubbed away)."""
    gaps = [str(u) for u in ex.unresolved if u.role in roles and not removed(u, ex, cls)]
    if "sink" in roles and "sink" not in ex.located and not (cls == CNP and not ex.lib_found) \
            and not any(u.role == "sink" and removed(u, ex, cls) and not u.holds_none
                        for u in ex.unresolved):
        gaps.append("sink: no sink line of the seed's harmful_calls was found in F_c or the sink's functions")
    return f"not located: {'; '.join(gaps)}" if gaps else None


def nowhere(ex: O.Exec, role: str) -> str | None:
    """Why a chain step whose points have the tracer role `role` cannot run at all: the seed
    names points for it and the tracer located none of them (Lib, or M for c_P, lacks them, or they have no
    Python code to trace). None when one was located, or when one is only `pending`."""
    gaps = [u for u in ex.unresolved if u.role == role]
    if role in ex.located or not gaps or any(u.pending for u in gaps):
        return None
    return f"not located: {'; '.join(map(str, gaps))}"


# ---- the #188 audit --------------------------------------------------------------------

@dataclass(frozen=True)
class FixedAttack:
    """What the audit's attack on Lib@fix reads: Eff, Recv, Pass(api_c) and Client(PoC), each
    None when not measured (`not_measured` names why). The decision page's mapping:

        eff and client                           effect_persists
        eff, client false or not measured        no_reading (the effect may be the PoC's)
        not eff, recv and api_c_executed         blocked  (Pass(P,x,api_c))
        otherwise                                as #188 (no_reading when eff is None,
                                                 attack_not_delivered, delivery_not_recorded)
    Args at every level is recorded (`observe.args`), never decided on."""
    eff: bool | None
    recv: bool | None
    api_c_executed: bool | None
    client: bool | None = None
    not_measured: dict[str, str] = field(default_factory=dict)


def fixed_attack(xa_fix: RunRecord, chain: Chain) -> FixedAttack:
    """The Lib@fix attack's readings (`FixedAttack`): api_c ∈ Exec is Pass(P,x,api_c)."""
    from vexds.verify.chain import steps as S      # here: steps imports this module
    missing: dict[str, str] = {}

    def read(name, fn):
        try:
            return fn()
        except O.NotMeasured as nm:
            missing[name] = nm.reason
            return None

    effects = read("Eff", lambda: O.eff(xa_fix))
    got = read("Recv", lambda: O.recv(xa_fix))
    reached = read("Exec", lambda: S.passes(xa_fix, chain, S.API_C))
    ran = None if reached is None else reached.holds
    if ran is False and reached.step in (S.C_P, S.API_C) and not reached.order \
            and "not located" in reached.reason:
        # api_c not located on Lib@fix (a fix that moved or renamed it), or a transitive
        # seed's c_P (M.f) not located: "not called" is not measured, so the outcome is
        # delivery_not_recorded, never attack_not_delivered.
        missing["Exec"] = reached.reason
        ran = None
    return FixedAttack(eff=None if effects is None else bool(effects), recv=got,
                       api_c_executed=ran, client=read("Client", lambda: O.client(xa_fix)), not_measured=missing)
