"""The derived predicates over the observations (no collector of their own), and what the
#188 fixed-release audit reads from them (wiki/decisions/2026-12-21-vdyn-chain-observations.md).

    Blocked_t(P,x) <=> Exec ∩ Sites_t != ∅  and  Err ⊆ Sites_t           (the paper's)
    Exploit(P,x)   <=> Eff and H_c ∩ Exec != ∅ and t(first eps_c event) > t(first sink)
                       and Client(PoC)                                    (new)

"Before" is time order, not call nesting. Err ⊆ Sites_t is read against the sites that
executed: an error raised at a site line means that line ran.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vexds.verify.chain import observe as O
from vexds.verify.chain.record import EffectEvent, RunRecord
from vexds.verify.chain.seedchain import Chain


def blocked(ex: O.Exec, errors: list[O.ErrorPoint]) -> bool:
    """Blocked_t: a site of t executed, and every escaping error was raised at a site."""
    return bool(ex.sites) and all(e.point in ex.sites for e in errors)


def exploit(effects: list[EffectEvent], ex: O.Exec, client_ok: bool) -> bool:
    """Exploit: an effect, a sink executed, the first effect strictly after the first sink,
    and the PoC stayed a client (P, not the PoC, caused eps_c)."""
    first_sink = ex.first_sink_t
    return (bool(effects) and first_sink is not None
            and min(e.t for e in effects) > first_sink and client_ok)


def exploit_failure(r: RunRecord, chain: Chain) -> str | None:
    """Why Exploit(P,x) does not hold, None when it does. Each observation is read only
    when the ones before it leave Exploit open (no effect is false whatever the trace).
    Raises `observe.NotMeasured`."""
    effects = O.eff(r)
    if not effects:
        return "no effect event"
    ex = O.exec_(r, chain)
    if ex.first_sink_t is None:
        return "the sink never executed" + unresolved_note(ex, "sink", "root_cause")
    if not effects[0].t > ex.first_sink_t:
        return (f"the first effect ({effects[0].channel}, t={effects[0].t}) is not after the "
                f"first sink (t={ex.first_sink_t})")
    if not O.client(r):
        return "the PoC did not stay a client (it acted itself)"
    return None


def unresolved_note(ex: O.Exec, *roles: str) -> str:
    """The chain points of `roles` the tracer could not locate, for a failure reason."""
    names = [u for u in ex.unresolved if u.split(" ", 1)[0] in roles]
    return f" (not located: {'; '.join(names)})" if names else ""


# ---- the #188 audit --------------------------------------------------------------------

def audit_reference(xa_vuln: RunRecord, chain: Chain) -> bool:
    """The audit's attack on Lib@vuln (the reference run) decides Exploit; False is
    `effect_not_reproduced`. Raises `observe.NotMeasured` when a collector gave nothing."""
    return exploit_failure(xa_vuln, chain) is None


@dataclass(frozen=True)
class FixedAttack:
    """What the audit's attack on Lib@fix reads: Eff, Recv and api_c in Exec, each None
    when not measured (`not_measured` names why). The decision page's mapping:

        eff                                      effect_persists
        not eff, recv and api_c_executed         blocked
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
    ex = read("Exec", lambda: O.exec_(xa_fix, chain))
    return FixedAttack(eff=None if effects is None else bool(effects), recv=got,
                       api_c_executed=None if ex is None else ex.entry is not None,
                       not_measured=missing)
