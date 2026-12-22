"""Table 2 (`tab:roles`) as data: the predicates V_dyn checks on the attack run x_a and the
harmless run x_h of each class, written over the chain (wiki/decisions/2026-12-21-vdyn-chain-
observations.md, "Table 2: the rows V_dyn checks (12-22: written over the chain)"). Every
predicate of a row is required; one that cannot be evaluated (a collector gave nothing) fails,
so the sample is rejected, naming it.

    class     x_a                  x_h
    affected  Exploit              Reach(H_c); Ok; notEff
    VCCA      Reach(api_c); notEff Reach(H_c); Ok; notEff; Args = Args(P,x_a)
    VCNP      Blocked_t; notEff    Reach(recv); notEff; Blocked_t, or (no site, Ok, H_c not in Exec)
    VCNIEP    Blocked_t; notEff    Reach(recv); notEff; Blocked_t, or (no site, Ok, c_P not in Exec)
    CNP       Blocked_t; notEff    Reach(recv); notEff; Lib not in E(P); Blocked_t, or (no site, Ok)

Predicate names (ASCII, stable):

    Exploit              Exploit(P,x) = Reach(P,x,eps) ∧ Client(PoC)
    Reach_<s>            Reach(P,x,s), s a step of σ_c (`reach.STEPS`)
    Blocked_t            Blocked_t(P,x) = Halt(P,x,site_t) ∧ Err ⊆ Sites_t, along σ_t
    Blocked_t_or_noSite  Blocked_t, or Exec ∩ Sites_t = ∅, Ok and (VCNP) H_c ∉ Exec /
                         (VCNIEP) c_P ∉ Exec, the whole run
    Ok                   Ok(P,x)
    notEff               not Eff(P,x): no effect event at all
    Lib_absent           Lib ∉ E(P)
    Args_eq_x_a          Args(P,x_h,c_P) = Args(P,x_a,c_P), c_P the consumer call

A failed predicate is a rejection cause `<run>:<name>` (`causes_of`) that names the step or
part that failed. Reach: `Reach_<step>` (`x_a:Reach_F_c`), with `_order` when the step
executed but never in order (`x_a:Reach_eps_order`: an effect, none after the sink).
Exploit: its Reach failure, or `Client` (named right after `Reach_recv`: an effect beside a
PoC that acted itself says nothing about P). Blocked_t: `Blocked_<step>[_order]` along σ_t
(`Blocked_site`: no site after recv), `Blocked_halt_<step>` (the step after the site ran),
`Blocked_err` (an error raised elsewhere). Its clean branch: `noSite_Ok`, `noSite_H_c`,
`noSite_c_P` (the part that failed), `noSite` (Sites_t not readable). A step that cannot be
read names the step, its reason `not measured: ...`. Any other predicate is its own name.

An OBF variant takes its parent class's row (`base_class("OBF:VCNP")` is VCNP).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from vexds.verify.chain import observe as O
from vexds.verify.chain import predicates as P
from vexds.verify.chain import reach as S
from vexds.verify.chain.record import RUN_ATTACK, RUN_HARMLESS, RunRecord
from vexds.verify.chain.seedchain import Chain

AFFECTED = "affected"
CNP = "CNP"
VCNP = "VCNP"
VCNIEP = "VCNIEP"
VCCA = "VCCA"
#: A not_affected sample's justification (OpenVEX) -> its class.
CLASS_OF_JUSTIFICATION = {
    "component_not_present": CNP,
    "vulnerable_code_not_present": VCNP,
    "vulnerable_code_not_in_execute_path": VCNIEP,
    "vulnerable_code_cannot_be_controlled_by_adversary": VCCA,
}
#: The prefix of an OBF variant's class, before its parent's (`OBF:VCNP`).
OBF_PREFIX = "OBF:"

REACH = "Reach"
EXPLOIT = "Exploit"
CLIENT = "Client"
BLOCKED = "Blocked_t"
#: Blocked_t's causes are named `Blocked_...` (`Blocked_site`, `Blocked_halt_H_c`).
BLOCKED_CAUSE = "Blocked"
BLOCKED_OR_CLEAN = "Blocked_t_or_noSite"
NO_SITE = "noSite"
OK = "Ok"
NOT_EFF = "notEff"
LIB_ABSENT = "Lib_absent"
ARGS_EQ = "Args_eq_x_a"
#: What the clean branch of a feature-off harmless run also needs, by class: the step of
#: σ_c that must never run there (VCNP: H_c; VCNIEP: c_P; CNP: nothing, Lib is absent).
CLEAN_NOT_IN = {VCNP: S.H_C, VCNIEP: S.C_P}


def reach_(step: str) -> str:
    """The name of Reach(P,x,step) (`Reach_eps`)."""
    return f"{REACH}_{step}"


@dataclass(frozen=True)
class Row:
    cls: str
    x_a: tuple[str, ...]
    x_h: tuple[str, ...]


#: Table 2, one row per class (the decision page's 12-22 table).
TABLE2: dict[str, Row] = {r.cls: r for r in (
    Row(AFFECTED, (EXPLOIT,),
                  (reach_(S.H_C), OK, NOT_EFF)),
    Row(VCCA,     (reach_(S.API_C), NOT_EFF),
                  (reach_(S.H_C), OK, NOT_EFF, ARGS_EQ)),
    Row(VCNP,     (BLOCKED, NOT_EFF),
                  (reach_(S.RECV), NOT_EFF, BLOCKED_OR_CLEAN)),
    Row(VCNIEP,   (BLOCKED, NOT_EFF),
                  (reach_(S.RECV), NOT_EFF, BLOCKED_OR_CLEAN)),
    Row(CNP,      (BLOCKED, NOT_EFF),
                  (reach_(S.RECV), NOT_EFF, LIB_ABSENT, BLOCKED_OR_CLEAN)),
)}


def _step_causes(predicate: str, steps: tuple[str, ...]) -> list[str]:
    """The failures at each of `steps`: never executed, out of order (recv is first: never
    out of order)."""
    out = []
    for s in steps:
        out += [f"{predicate}_{s}"] + ([] if s == S.RECV else [f"{predicate}_{s}_{S.ORDER}"])
    return out


#: Blocked_t's causes over every class's σ_t: a step before the site, the site, the step
#: after the site that ran (c_P or api_c for CNP/VCNIEP, H_c for VCNP), an error elsewhere.
_BLOCKED_CAUSES = (tuple(_step_causes(BLOCKED_CAUSE, (S.RECV, S.C_P, S.API_C, S.SITE)))
                   + tuple(f"{BLOCKED_CAUSE}_halt_{s}" for s in (S.C_P, S.API_C, S.H_C))
                   + (f"{BLOCKED_CAUSE}_err",))
_CLEAN_CAUSES = (f"{NO_SITE}_{OK}", f"{NO_SITE}_{S.H_C}", f"{NO_SITE}_{S.C_P}", NO_SITE)


def causes_of(name: str) -> tuple[str, ...]:
    """The names a failed predicate `name` is recorded under, in the chain's order. Reach_s:
    each step up to s (`Reach_<t>`, `Reach_<t>_order`). Exploit: Reach_eps's, Client right
    after Reach_recv. Blocked_t: `_BLOCKED_CAUSES`; its clean branch adds `_CLEAN_CAUSES`.
    Any other predicate: its own name."""
    pred, _, step = name.partition("_")
    if pred == REACH and step in S.STEPS:
        return tuple(_step_causes(REACH, S.STEPS[:S.STEPS.index(step) + 1]))
    if name == EXPLOIT:
        reach = causes_of(reach_(S.EPS))
        return reach[:1] + (CLIENT,) + reach[1:]
    if name == BLOCKED:
        return _BLOCKED_CAUSES
    if name == BLOCKED_OR_CLEAN:
        return _BLOCKED_CAUSES + _CLEAN_CAUSES
    return (name,)


def affected_causes() -> dict[str, tuple[str, ...]]:
    """The affected row's causes per run, in the order a SYNTH attempt's cause is picked
    (`store.rejection.V_DYN_CHECKS`, which keeps a copy): the row's, each predicate expanded
    by `causes_of`."""
    row = TABLE2[AFFECTED]
    return {RUN_ATTACK: tuple(c for p in row.x_a for c in causes_of(p)),
            RUN_HARMLESS: tuple(c for p in row.x_h for c in causes_of(p))}


#: The rejection cause of a sample whose class has no row in Table 2 (IMAE, which
#: `check_before_call` / `insert_sanitizer` can build but no paper seed declares): refused
#: before any run.
NO_ROW = "no_row"


class NoRow(ValueError):
    """The class has no row in Table 2 (`NO_ROW`)."""
    cause = NO_ROW


def base_class(cls: str) -> str:
    """The Table 2 key of a class name: `affected`, `CNP`, `VCNP`, `VCNIEP`, `VCCA`, a
    justification's full name, or an OBF variant `OBF:<parent class>` (its parent's).
    Raises `NoRow`."""
    key = cls[len(OBF_PREFIX):] if cls.startswith(OBF_PREFIX) else cls
    key = CLASS_OF_JUSTIFICATION.get(key, key)
    if key not in TABLE2:
        raise NoRow(f"no Table 2 row for class {cls!r}")
    return key


# ---- the predicates: (record, the other run's record, chain, class) -> reason, None = holds.
# A predicate whose failure names its step or part (`causes_of`) returns (name, reason).

Pred = Callable[[RunRecord, RunRecord, Chain, str], "str | tuple[str, str] | None"]


def _ok(r, _o, _c, _k):
    return O._ok_failure(r)


def _not_eff(r, _o, _c, _k):
    effects = O.eff(r)
    return f"effect event(s): {effects[0].channel} at t={effects[0].t}" if effects else None


def _blocked(r, _o, c, k):
    try:
        got = S.blocked(r, c, k)
    except S.StepNotMeasured as nm:
        steps = S.steps_t(c, k)
        name = (f"{BLOCKED_CAUSE}_{nm.step}" if nm.step in steps or nm.step == "err"
                else f"{BLOCKED_CAUSE}_halt_{nm.step}")
        return name, f"not measured: {nm}"
    return None if got.holds else (got.name(BLOCKED_CAUSE), got.reason)


def _blocked_or_clean(r, o, c, k):
    """Blocked_t when a site of t ran (the whole run); else the clean branch: P Ok, and the
    step `CLEAN_NOT_IN` names never ran (no site, so the chain went past where t cut it)."""
    whole = O.exec_(r, c)
    if whole.sites:
        return _blocked(r, o, c, k)
    if whole.sites_unmeasured:
        return NO_SITE, f"not measured: Sites_t not located: {'; '.join(whole.sites_unmeasured)}"
    failure = O._ok_failure(r)
    if failure is not None:
        return f"{NO_SITE}_{OK}", f"no site of t executed, and not Ok: {failure}"
    step = CLEAN_NOT_IN.get(k)
    if step is not None:
        try:
            ran = S.executions(r, c, step, k)
        except S.StepNotMeasured as nm:
            return f"{NO_SITE}_{step}", f"not measured: {nm}"
        if ran:
            return f"{NO_SITE}_{step}", f"no site of t executed, and {step} executed (first at t={ran[0]})"
    return None


def _exploit(r, _o, c, _k):
    """Exploit = Reach(eps) ∧ Client: an undelivered attack names recv, then an acting PoC
    names Client before the chain's later steps."""
    try:
        got = S.reach(r, c, S.EPS)
        failure = None if got.holds else (got.name(REACH), got.reason)
    except S.StepNotMeasured as nm:
        failure = (reach_(nm.step), f"not measured: {nm}")
    if failure is not None and failure[0] == reach_(S.RECV):
        return failure
    try:
        if not O.client(r):
            return CLIENT, "the PoC did not stay a client (it acted itself)"
    except O.NotMeasured as nm:
        return CLIENT, f"not measured: {nm}"
    return failure


def _reach(step: str) -> Pred:
    def pred(r, _o, c, _k):
        try:
            got = S.reach(r, c, step)
        except S.StepNotMeasured as nm:
            return reach_(nm.step), f"not measured: {nm}"
        return None if got.holds else (got.name(REACH), got.reason)
    return pred


def _lib_absent(r, _o, _c, _k):
    return "Lib's top module was found when P started" if O.env(r) else None


def _c_p_args(r: RunRecord, chain: Chain) -> tuple[set, bool]:
    """The argument vectors the consumer call c_P (`Chain.c_p`: api_c, or the wrapper M.f
    when transitive) was called with while P handled x, each as the sorted (name, sha256 of
    the whole repr) pairs, and whether capped. The capped reprs cannot tell apart two values
    that differ past the cap (a long string's middle, item 11 of a list), so the hashes
    decide. A repr that could not be made, a call recorded with no hashes, or a c_P the
    tracer could not locate and saw no call of, is not measured."""
    vectors, capped = set(), False
    slots = [slot for fn, slot in O.args(r).items()
             if slot["role"] == chain.consumer_role and fn in chain.c_p]
    if not any(slot["calls"] for slot in slots):
        gaps = [str(u) for u in O.exec_(r, chain).unresolved
                if u.role == chain.consumer_role and u.fn in chain.c_p]
        if gaps:
            raise O.NotMeasured("Args", f"c_P not located: {'; '.join(gaps)}")
    for slot in slots:
        capped = capped or slot["capped"]
        for call in slot["calls"]:
            sha = call.get("sha")
            if sha is None or set(sha) != set(call["args"]) or None in sha.values():
                missing = sorted(n for n in call["args"] if not (sha or {}).get(n))
                raise O.NotMeasured("Args", f"the whole repr of c_P's argument(s) {missing} on "
                                            f"{r.run} was not recorded")
            vectors.add(tuple(sorted(sha.items())))
    return vectors, capped


def _args_eq(r, o, c, _k):
    mine, mine_capped = _c_p_args(r, c)
    theirs, theirs_capped = _c_p_args(o, c)
    c_p = "/".join(c.c_p)
    if mine_capped or theirs_capped:
        which = " and ".join(n for n, cap in ((r.run, mine_capped), (o.run, theirs_capped)) if cap)
        raise O.NotMeasured("Args", f"the tracer's per-function cap was reached on {which}: "
                                    f"calls of c_P ({c_p}) may be missing")
    if not theirs:
        return f"c_P ({c_p}) was not called while P handled {o.run}"
    if mine != theirs:
        diff = sorted(map(dict, theirs - mine), key=repr)[:1] or sorted(map(dict, mine - theirs), key=repr)[:1]
        names = sorted(n for n, h in diff[0].items())
        return f"c_P's ({c_p}) arguments differ from {o.run}'s (whole-repr hashes of {names})"
    return None


_FIXED: dict[str, Pred] = {
    EXPLOIT: _exploit, BLOCKED: _blocked, BLOCKED_OR_CLEAN: _blocked_or_clean, OK: _ok,
    NOT_EFF: _not_eff, LIB_ABSENT: _lib_absent, ARGS_EQ: _args_eq,
}


def _predicate(name: str) -> Pred:
    pred, _, step = name.partition("_")
    if pred == REACH and step in S.STEPS:
        return _reach(step)
    return _FIXED[name]


#: Every predicate of Table 2, by name.
PREDICATES: dict[str, Pred] = {n: _predicate(n) for row in TABLE2.values() for n in row.x_a + row.x_h}


@dataclass(frozen=True)
class RowVerdict:
    """The row's verdict: `holds`, and each failed predicate as (run, name, reason): the
    predicate's name, or the name of why it failed (`causes_of`)."""
    cls: str
    holds: bool
    failed: list[tuple[str, str, str]]

    @property
    def causes(self) -> list[str]:
        """The failed predicates as rejection causes, `<run>:<predicate>`."""
        return [f"{run}:{name}" for run, name, _ in self.failed]

    @property
    def detail(self) -> str:
        """`<class> <run>:<predicate> (<reason>); ...`, empty when the row holds."""
        return "; ".join(f"{self.cls} {run}:{name} ({why})" for run, name, why in self.failed)


def check(cls: str, xa: RunRecord, xh: RunRecord, chain: Chain) -> RowVerdict:
    """Check every predicate of `cls`'s row on the attack run `xa` and the harmless run
    `xh` of the seed's `chain`. Every predicate is evaluated (all failures are listed);
    a not-measured one fails with the reason `not measured: ...`. Raises `NoRow` for a
    class with no row (refused before any run, so never reached from V_dyn)."""
    if xa.run != RUN_ATTACK or xh.run != RUN_HARMLESS:
        raise ValueError(f"check takes the x_a run then the x_h run, got {xa.run!r}, {xh.run!r}")
    key = base_class(cls)
    row = TABLE2[key]
    failed = []
    for rec, other, names in ((xa, xh, row.x_a), (xh, xa, row.x_h)):
        for name in names:
            try:
                why = PREDICATES[name](rec, other, chain, key)
            except O.NotMeasured as nm:
                why = f"not measured: {nm}"
            if isinstance(why, tuple):
                failed.append((rec.run, *why))
            elif why is not None:
                failed.append((rec.run, name, why))
    return RowVerdict(cls=cls, holds=not failed, failed=failed)
