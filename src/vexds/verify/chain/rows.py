"""Table 2 (`tab:roles`) as data: the predicates V_dyn checks on the attack run x_a and the
harmless run x_h of each class, written over the chain (wiki/decisions/2026-12-21-vdyn-chain-
observations.md, "Table 2: the rows V_dyn checks (12-22: written over the chain)"). Every
predicate of a row is required; one that cannot be evaluated (a collector gave nothing) fails,
so the sample is rejected, naming it.

    class     x_a                              x_h
    affected  Reach(eps); Client               Reach(api_c); Ok; notEff
    VCCA      Reach(api_c); notEff             Reach(H_c); Ok; notEff; Args = Args(P,x_a)
    VCNP      Halt(F_c); Blocked_t; notEff     Reach(recv); Blocked_t or no site and Ok; notEff;
                                               H_c not in Exec
    VCNIEP    Halt(recv); Blocked_t; notEff    ... ; c_P not in Exec
    CNP       Halt(recv); Blocked_t; notEff    ... ; Lib not in E(P)

Predicate names (ASCII, stable):

    Reach_<s>                    Reach(P,x,s), s a step of the chain (`reach.STEPS`)
    Halt_<s>                     Halt(P,x,s)
    Client                       Client(PoC)
    Ok                           Ok(P,x)
    notEff                       not Eff(P,x): no effect event at all
    Blocked_t                    Blocked_t(P,x)
    Blocked_t_or_noSite_and_Ok   Blocked_t, or Exec ∩ Sites_t = ∅ and Ok
    H_c_notin_Exec               H_c ∩ Exec = ∅ (the whole run)
    c_P_notin_Exec               c_P ∉ Exec (the whole run; api_c for a direct seed)
    Lib_absent                   Lib ∉ E(P)
    Args_eq_x_a                  Args(P,x_h,c_P) = Args(P,x_a,c_P), c_P the consumer call

A failed predicate is a rejection cause `<run>:<name>` (`causes_of`): Reach and Halt name
the step that failed, `<predicate>_<step>` (`x_a:Reach_F_c`, `x_a:Halt_H_c`), with `_order`
when the step executed but never in order (`x_a:Reach_eps_order`: an effect, none after the
sink); a step that cannot be read names the step, its reason `not measured: ...`. Any other
predicate is its own name.

An OBF variant takes its parent class's row (`row_of("OBF:VCNP")` is VCNP's).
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
HALT = "Halt"
CLIENT = "Client"
OK = "Ok"
NOT_EFF = "notEff"
BLOCKED = "Blocked_t"
BLOCKED_OR_CLEAN = "Blocked_t_or_noSite_and_Ok"
H_C_NOTIN = "H_c_notin_Exec"
C_P_NOTIN = "c_P_notin_Exec"
LIB_ABSENT = "Lib_absent"
ARGS_EQ = "Args_eq_x_a"


def reach_(step: str) -> str:
    """The name of Reach(P,x,step) (`Reach_eps`)."""
    return f"{REACH}_{step}"


def halt_(step: str) -> str:
    """The name of Halt(P,x,step) (`Halt_F_c`)."""
    return f"{HALT}_{step}"


@dataclass(frozen=True)
class Row:
    cls: str
    x_a: tuple[str, ...]
    x_h: tuple[str, ...]


#: Table 2, one row per class (the decision page's 12-22 table).
TABLE2: dict[str, Row] = {r.cls: r for r in (
    Row(AFFECTED, (reach_(S.EPS), CLIENT),
                  (reach_(S.API_C), OK, NOT_EFF)),
    Row(VCCA,     (reach_(S.API_C), NOT_EFF),
                  (reach_(S.H_C), OK, NOT_EFF, ARGS_EQ)),
    Row(VCNP,     (halt_(S.F_C), BLOCKED, NOT_EFF),
                  (reach_(S.RECV), BLOCKED_OR_CLEAN, NOT_EFF, H_C_NOTIN)),
    Row(VCNIEP,   (halt_(S.RECV), BLOCKED, NOT_EFF),
                  (reach_(S.RECV), BLOCKED_OR_CLEAN, NOT_EFF, C_P_NOTIN)),
    Row(CNP,      (halt_(S.RECV), BLOCKED, NOT_EFF),
                  (reach_(S.RECV), BLOCKED_OR_CLEAN, NOT_EFF, LIB_ABSENT)),
)}


def _step_causes(predicate: str, upto: str) -> list[str]:
    """The failures of Reach/Halt at each step up to `upto`: never executed, out of order
    (recv is first: never out of order)."""
    out = []
    for s in S.STEPS[:S.STEPS.index(upto) + 1]:
        out.append(f"{predicate}_{s}")
        if s != S.RECV:
            out.append(f"{predicate}_{s}_{S.ORDER}")
    return out


def causes_of(name: str) -> tuple[str, ...]:
    """The names a failed predicate `name` is recorded under, in the chain's order. Reach_s:
    each step up to s (`Reach_<t>`, `Reach_<t>_order`). Halt_s: the same as `Halt_<t>`, and
    the next step that executed (`Halt_c_P` or, for a direct seed, `Halt_api_c` after recv).
    Any other predicate: its own name."""
    pred, _, step = name.partition("_")
    if pred == REACH and step in S.STEPS:
        return tuple(_step_causes(REACH, step))
    if pred == HALT and step in S.STEPS:
        nxt = S.STEPS[S.STEPS.index(step) + 1:S.STEPS.index(step) + 2]
        if step == S.RECV:
            nxt = (S.C_P, S.API_C)
        return tuple(_step_causes(HALT, step) + [f"{HALT}_{s}" for s in nxt])
    return (name,)


def affected_causes() -> dict[str, tuple[str, ...]]:
    """The affected row's causes per run, in the order a SYNTH attempt's cause is picked
    (`store.rejection.V_DYN_CHECKS`, which keeps a copy): the row's, each predicate expanded
    by `causes_of`, except that x_a's Client comes right after the attack's delivery: an
    effect beside a PoC that acted itself says nothing about P, so the PoC is named first
    (Jawed, 12-22)."""
    row = TABLE2[AFFECTED]
    xa = [c for p in row.x_a for c in causes_of(p) if p != CLIENT]
    xa.insert(1, f"{CLIENT}")
    return {RUN_ATTACK: tuple(xa), RUN_HARMLESS: tuple(c for p in row.x_h for c in causes_of(p))}


#: The rejection cause of a sample whose class has no row in Table 2 (IMAE, which
#: `check_before_call` / `insert_sanitizer` can build but no paper seed declares): refused
#: before any run.
NO_ROW = "no_row"


class NoRow(ValueError):
    """The class has no row in Table 2 (`NO_ROW`)."""
    cause = NO_ROW


def class_key(status: str, justification: str | None = None) -> str:
    """The Table 2 class of a sample's label: `affected`, or a not_affected sample's
    justification's class. An OBF variant carries its parent's label, so its parent's.
    Raises `NoRow` for any other label."""
    if status == "affected":
        return AFFECTED
    if status == "not_affected" and justification in CLASS_OF_JUSTIFICATION:
        return CLASS_OF_JUSTIFICATION[justification]
    raise NoRow(f"no Table 2 row for status {status!r}, justification {justification!r}")


def base_class(cls: str) -> str:
    """The Table 2 key of a class name: `affected`, `CNP`, `VCNP`, `VCNIEP`, `VCCA`, a
    justification's full name, or an OBF variant `OBF:<parent class>` (its parent's).
    Raises `NoRow`."""
    key = cls[len(OBF_PREFIX):] if cls.startswith(OBF_PREFIX) else cls
    key = CLASS_OF_JUSTIFICATION.get(key, key)
    if key not in TABLE2:
        raise NoRow(f"no Table 2 row for class {cls!r}")
    return key


def row_of(cls: str) -> Row:
    """The row of a class (`base_class`). Raises `NoRow`."""
    return TABLE2[base_class(cls)]


# ---- the predicates: (record, the other run's record, chain, class) -> reason, None = holds.
# A predicate whose failure is split by reason (`CAUSES_OF`) returns (name, reason).

Pred = Callable[[RunRecord, RunRecord, Chain, str], "str | tuple[str, str] | None"]


def _ok(r, _o, _c, _k):
    return O._ok_failure(r)


def _not_eff(r, _o, _c, _k):
    effects = O.eff(r)
    return f"effect event(s): {effects[0].channel} at t={effects[0].t}" if effects else None


def _blocked(r, _o, c, _k):
    ex, errors = O.exec_(r, c, request=True), O.err(r)
    if P.blocked(ex, errors):
        return None
    if not ex.sites:
        why = P.blind(ex, "site")
        if why:
            raise O.NotMeasured("Exec", why)
        note = f" (site files not read: {'; '.join(ex.sites_unmeasured)})" if ex.sites_unmeasured else ""
        return "no site of t executed during the request" + note
    foreign = [e.point for e in errors if e.point not in ex.sites]
    return f"an error escaped P outside the sites: {foreign[0]}"


def _blocked_or_clean(r, o, c, k):
    if O.exec_(r, c, request=True).sites:
        return _blocked(r, o, c, k)
    whole = O.exec_(r, c)
    if whole.sites:
        return (f"no site of t executed during the request, but {min(whole.sites, key=whole.sites.get)} "
                "ran before it, so Exec ∩ Sites_t is not empty")
    if whole.sites_unmeasured:
        raise O.NotMeasured("Exec", f"Sites_t not located: {'; '.join(whole.sites_unmeasured)}")
    failure = O._ok_failure(r)
    return None if failure is None else f"no site of t executed, and not Ok: {failure}"


def _client(r, _o, _c, _k):
    return None if O.client(r) else "the PoC did not stay a client (it acted itself)"


def _reach(step: str) -> Pred:
    def pred(r, _o, c, _k):
        try:
            got = S.reach(r, c, step)
        except S.StepNotMeasured as nm:
            return reach_(nm.step), f"not measured: {nm}"
        return None if got.holds else (got.name(REACH), got.reason)
    return pred


def _halt(step: str) -> Pred:
    def pred(r, _o, c, k):
        try:
            got = S.halt(r, c, step, k)
        except S.StepNotMeasured as nm:
            return halt_(nm.step), f"not measured: {nm}"
        return None if got.holds else (got.name(HALT), got.reason)
    return pred


def _not_in(step: str, label: str) -> Pred:
    """`step` never executes in the whole run (start-up included)."""
    def pred(r, _o, c, k):
        ran = S.executions(r, c, step, k)
        return f"{label} executed (first at t={ran[0]})" if ran else None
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
    CLIENT: _client, OK: _ok, NOT_EFF: _not_eff, BLOCKED: _blocked,
    BLOCKED_OR_CLEAN: _blocked_or_clean, H_C_NOTIN: _not_in(S.H_C, "a sink line"),
    C_P_NOTIN: _not_in(S.C_P, "c_P"), LIB_ABSENT: _lib_absent, ARGS_EQ: _args_eq,
}


def _predicate(name: str) -> Pred:
    pred, _, step = name.partition("_")
    if pred == REACH and step in S.STEPS:
        return _reach(step)
    if pred == HALT and step in S.STEPS:
        return _halt(step)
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
