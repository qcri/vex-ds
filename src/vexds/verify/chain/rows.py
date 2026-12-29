"""Table 2 (`tab:roles`) as data: the predicates V_dyn checks on the attack run x_a and the
harmless run x_h of each class, written over the chain (wiki/decisions/2026-12-21-vdyn-chain-
observations.md, "Table 2: the rows V_dyn checks (12-22: written over the chain)"). Every
predicate of a row is required; one that cannot be evaluated (a collector gave nothing) fails,
so the sample is rejected, naming it.

    class     x_a                  x_h
    affected  Exploit              Pass(api_c); Ok; notEff
    VCCA      Pass(H_c); notEff   Pass(H_c); Ok; notEff; Args = Args(P,x_a)
    VCNP      Blocked; notEff      notEff; Blocked, or (no site, Ok, H_c not in Exec)
    VCNIEP    Blocked; notEff      Blocked; notEff
    CNP       Blocked; notEff      Blocked; notEff; Lib not in E(P)

The affected harmless input is a control: it must enter Lib by the attack's own API with ordinary
data, and show no effect (Jawed, 2026-12-24). It need not reach F_c: whether it does depends on
the chosen input and on where F_c is drawn (plain YAML does not reach PyYAML 2020's F_c), and an
input picked to reach it can be refused by Lib@fix, which breaks the audit. VCCA's
constant must reach H_c on both runs.

Blocked is Blocked(P,x,t), t the row's class (the paper writes Blocked_t(P,x); decision
page, 6e1a4987).

Predicate names (ASCII, stable):

    Exploit              Exploit(P,x) = Pass(P,x,eps) ∧ Client(PoC)
    Pass_<s>            Pass(P,x,s), s a step of σ_c (`steps.STEPS`)
    Blocked              Blocked(P,x,t) = Halt(P,x,site_t) ∧ Err ⊆ Sites_t, along σ_t
    Blocked_or_noSite    Blocked, or Exec ∩ Sites_t = ∅, Ok and H_c ∉ Exec, the whole
                         run (VCNP's harmless input may never enter F_c)
    Ok                   Ok(P,x)
    notEff               not Eff(P,x): no effect event at all
    Lib_absent           Lib ∉ E(P)
    Args_eq_x_a          Args(P,x_h,c_P) = Args(P,x_a,c_P), c_P the consumer call, with the
                         arguments of its receiver's constructor (`consumer_ctor`)

A failed predicate is a rejection cause `<run>:<name>` (`causes_of`) that names the step or
part that failed. Pass: `Pass_<step>` (`x_a:Pass_F_c`), with `_order` when the step
executed but never in order (`x_a:Pass_eps_order`: the first effect event not after the sink),
and with `_unlocated` when none of the step's points can be located (not measured:
`x_a:Pass_F_c_unlocated`, absent from Lib or no Python code, the seed's fault; `x_a:Pass_c_P_unlocated`, M.f has no
Python code to trace, the app's).
Exploit: its Pass failure, or `Client` (named right after `Pass_recv`: an effect beside a
PoC that acted itself says nothing about P). Blocked: `Blocked_<step>[_order]` along σ_t
(`Blocked_site`: no site after recv), `Blocked_halt_<step>` (a step of σ_c after the site
ran, the first in σ_c's order: api_c, F_c or H_c for CNP and VCNIEP, H_c for VCNP),
`Blocked_err` (an error raised elsewhere). Its clean branch: `noSite_Ok`, `noSite_H_c`
(the part that failed), `noSite` (Sites_t not readable). A step that cannot be
read names the step, its reason `not measured: ...`. Any other predicate is its own name.

An OBF variant takes its parent class's row (`base_class("OBF:VCNP")` is VCNP).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from vexds.verify.chain import observe as O
from vexds.verify.chain import predicates as P
from vexds.verify.chain import steps as S
from vexds.verify.chain.record import RUN_ATTACK, RUN_HARMLESS, RunRecord
from vexds.verify.chain.seedchain import CONSUMER_CTOR, Chain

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

PASS = "Pass"
EXPLOIT = "Exploit"
CLIENT = "Client"
BLOCKED = "Blocked"
#: Blocked's causes are named `Blocked_...` (`Blocked_site`, `Blocked_halt_H_c`).
BLOCKED_CAUSE = "Blocked"
BLOCKED_OR_CLEAN = "Blocked_or_noSite"
NO_SITE = "noSite"
OK = "Ok"
NOT_EFF = "notEff"
LIB_ABSENT = "Lib_absent"
ARGS_EQ = "Args_eq_x_a"


def pass_(step: str) -> str:
    """The name of Pass(P,x,step) (`Pass_eps`)."""
    return f"{PASS}_{step}"


@dataclass(frozen=True)
class Row:
    cls: str
    x_a: tuple[str, ...]
    x_h: tuple[str, ...]


#: Table 2, one row per class (the decision page's table; the affected x_h since 12-24).
TABLE2: dict[str, Row] = {r.cls: r for r in (
    Row(AFFECTED, (EXPLOIT,),
                  (pass_(S.API_C), OK, NOT_EFF)),
    Row(VCCA,     (pass_(S.H_C), NOT_EFF),
                  (pass_(S.H_C), OK, NOT_EFF, ARGS_EQ)),
    Row(VCNP,     (BLOCKED, NOT_EFF),
                  (NOT_EFF, BLOCKED_OR_CLEAN)),
    Row(VCNIEP,   (BLOCKED, NOT_EFF),
                  (BLOCKED, NOT_EFF)),
    Row(CNP,      (BLOCKED, NOT_EFF),
                  (BLOCKED, NOT_EFF, LIB_ABSENT)),
)}


def _step_causes(predicate: str, steps: tuple[str, ...]) -> list[str]:
    """The failures at each of `steps`: never executed, out of order (recv is first: never
    out of order)."""
    out = []
    for s in steps:
        out += [f"{predicate}_{s}"] + ([] if s == S.RECV else [f"{predicate}_{s}_{S.ORDER}"])
    return out


#: Blocked's causes over every class's σ_t: a step before the site, the site, a step after
#: the site that ran (`steps.halted`: api_c, F_c or H_c for CNP and VCNIEP, H_c for VCNP;
#: 12-24), an error elsewhere.
_BLOCKED_CAUSES = (tuple(_step_causes(BLOCKED_CAUSE, (S.RECV, S.C_P, S.API_C, S.SITE)))
                   + tuple(f"{BLOCKED_CAUSE}_halt_{s}" for s in (S.API_C, S.F_C, S.H_C))
                   + (f"{BLOCKED_CAUSE}_err",))
_CLEAN_CAUSES = (f"{NO_SITE}_{OK}", f"{NO_SITE}_{S.H_C}", NO_SITE)


def _pass_causes(steps: tuple[str, ...]) -> tuple[str, ...]:
    """Pass's failures at each of `steps`: `_step_causes`, and `_unlocated` for a step in the
    code."""
    out = []
    for s in steps:
        out += _step_causes(PASS, (s,))
        if s not in (S.RECV, S.EPS):
            out.append(f"{pass_(s)}_{S.UNLOCATED}")
    return tuple(out)


def causes_of(name: str) -> tuple[str, ...]:
    """The names a failed predicate `name` is recorded under, in the chain's order. Pass_s:
    each step up to s (`Pass_<t>`, `Pass_<t>_order`, `Pass_<t>_unlocated`). Exploit: Pass_eps's, Client right
    after Pass_recv. Blocked: `_BLOCKED_CAUSES`; its clean branch adds `_CLEAN_CAUSES`.
    Any other predicate: its own name."""
    pred, _, step = name.partition("_")
    if pred == PASS and step in S.STEPS:
        return _pass_causes(S.STEPS[:S.STEPS.index(step) + 1])
    if name == EXPLOIT:
        passed = causes_of(pass_(S.EPS))
        return passed[:1] + (CLIENT,) + passed[1:]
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
    """VCNP's harmless run: Blocked when a site of t ran (the whole run); else the clean
    branch: P Ok, and H_c never ran (the harmless input did not enter F_c, so the chain
    stopped before the stubs)."""
    whole = O.exec_(r, c)
    if whole.sites:
        return _blocked(r, o, c, k)
    if whole.sites_unmeasured:
        return NO_SITE, f"not measured: Sites_t not located: {'; '.join(whole.sites_unmeasured)}"
    failure = O._ok_failure(r)
    if failure is not None:
        return f"{NO_SITE}_{OK}", f"no site of t executed, and not Ok: {failure}"
    try:
        ran = S.executions(r, c, S.H_C, k)
    except S.StepNotMeasured as nm:
        return f"{NO_SITE}_{S.H_C}", f"not measured: {nm}"
    if ran:
        return f"{NO_SITE}_{S.H_C}", f"no site of t executed, and H_c executed (first at t={ran[0]})"
    return None


def _pass_not_measured(nm: S.StepNotMeasured) -> tuple[str, str]:
    """Pass's failure at a step that cannot be read: (name, reason)."""
    return pass_(nm.step) + (f"_{S.UNLOCATED}" if nm.unlocated else ""), f"not measured: {nm}"


def _exploit(r, _o, c, _k):
    """Exploit = Pass(eps) ∧ Client: an undelivered attack names recv, then an acting PoC
    names Client before the chain's later steps."""
    try:
        got = S.passes(r, c, S.EPS)
        failure = None if got.holds else (got.name(PASS), got.reason)
    except S.StepNotMeasured as nm:
        failure = _pass_not_measured(nm)
    if failure is not None and failure[0] == pass_(S.RECV):
        return failure
    try:
        if not O.client(r):
            return CLIENT, "the PoC did not stay a client (it acted itself)"
    except O.NotMeasured as nm:
        return CLIENT, f"not measured: {nm}"
    return failure


def _pass(step: str) -> Pred:
    def pred(r, _o, c, _k):
        try:
            got = S.passes(r, c, step)
        except S.StepNotMeasured as nm:
            return _pass_not_measured(nm)
        return None if got.holds else (got.name(PASS), got.reason)
    return pred


def _lib_absent(r, _o, _c, _k):
    return "Lib's top module was found when P started" if O.env(r) else None


def _c_p_args(r: RunRecord, chain: Chain) -> tuple[set, bool, bool]:
    """The argument vectors the consumer call c_P (`Chain.c_p`: api_c, or the wrapper M.f
    when transitive) was called with while P handled x, each as (the function called, the
    sorted (name, sha256 of the whole repr) pairs), whether capped, and whether c_P itself
    was called. The function is part of the vector: two reach_via wrappers with the same
    parameter names, called with their values swapped, are different calls (Copilot review,
    #189). The calls of the constructor of the class c_P is a method of (role
    `consumer_ctor`, `Chain.c_p_heads`) are vectors too, named `<Head>.__init__`: for
    `Prompt(body).text()`, text()'s arguments are empty and the receiver's constructor took
    the input (Catherine's #189 review, point 1). The capped reprs cannot tell apart two
    values that differ past the cap (a long string's middle, item 11 of a list), so the
    hashes decide. A repr that could not be made, a call recorded with no hashes, or a c_P
    the tracer could not locate and saw no call of, is not measured."""
    vectors, capped = set(), False
    recorded = O.args(r)
    slots = [(fn, slot) for fn, slot in recorded.items()
             if slot["role"] == chain.consumer_role and fn in chain.c_p]
    called = any(slot["calls"] for _fn, slot in slots)
    if not called:
        gaps = [str(u) for u in O.exec_(r, chain).unresolved
                if u.role == chain.consumer_role and u.fn in chain.c_p]
        if gaps:
            raise O.NotMeasured("Args", f"c_P not located: {'; '.join(gaps)}")
    ctors = [(f"{fn}.__init__", slot) for fn, slot in recorded.items()
             if slot["role"] == CONSUMER_CTOR and fn in chain.c_p_heads]
    for fn, slot in slots + ctors:
        capped = capped or slot["capped"]
        for call in slot["calls"]:
            sha = call.get("sha")
            if sha is None or set(sha) != set(call["args"]) or None in sha.values():
                missing = sorted(n for n in call["args"] if not (sha or {}).get(n))
                raise O.NotMeasured("Args", f"the whole repr of {fn}'s argument(s) {missing} on "
                                            f"{r.run} was not recorded")
            vectors.add((fn, tuple(sorted(sha.items()))))
    return vectors, capped, called


def _differing(mine: set, theirs: set) -> tuple[str, list[str]]:
    """(function, arguments) of a call one of two unequal sets of vectors lacks: the arguments
    that differ from the nearest call of that function in the other set, [] when it has none."""
    only, others = (theirs - mine, mine) if theirs - mine else (mine - theirs, theirs)
    fn, pairs = min(only, key=repr)
    diffs = [sorted({n for n, _h in set(pairs) ^ set(q)}) for f, q in others if f == fn]
    return fn, min(diffs, key=lambda names: (len(names), names), default=[])


def _args_eq(r, o, c, _k):
    mine, mine_capped, _ = _c_p_args(r, c)
    theirs, theirs_capped, theirs_called = _c_p_args(o, c)
    c_p = "/".join(c.c_p)
    if mine_capped or theirs_capped:
        which = " and ".join(n for n, cap in ((r.run, mine_capped), (o.run, theirs_capped)) if cap)
        raise O.NotMeasured("Args", f"the tracer's per-function cap was reached on {which}: "
                                    f"calls of c_P ({c_p}) or its receiver's constructor may be missing")
    if not theirs_called:
        return f"c_P ({c_p}) was not called while P handled {o.run}"
    if mine != theirs:
        fn, names = _differing(mine, theirs)
        return (f"c_P's ({c_p}) arguments differ from {o.run}'s (a call of {fn}"
                + (f": whole-repr hashes of {names})" if names else " that the other run never made)"))
    return None


_FIXED: dict[str, Pred] = {
    EXPLOIT: _exploit, BLOCKED: _blocked, BLOCKED_OR_CLEAN: _blocked_or_clean, OK: _ok,
    NOT_EFF: _not_eff, LIB_ABSENT: _lib_absent, ARGS_EQ: _args_eq,
}


def _predicate(name: str) -> Pred:
    pred, _, step = name.partition("_")
    if pred == PASS and step in S.STEPS:
        return _pass(step)
    return _FIXED[name]


#: Every predicate of Table 2, by name.
PREDICATES: dict[str, Pred] = {n: _predicate(n) for row in TABLE2.values() for n in row.x_a + row.x_h}


@dataclass(frozen=True)
class RowVerdict:
    """The row's verdict: `holds`, and each failed predicate as (run, name, reason): the
    predicate's name, or the name of why it failed (`causes_of`). `warnings`: what does not
    change the verdict but is probably a mistake in the seed (a `sink_functions` entry that
    is missing or holds none of the `harmful_calls`, #207 review)."""
    cls: str
    holds: bool
    failed: list[tuple[str, str, str]]
    warnings: list[str] = field(default_factory=list)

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
    return RowVerdict(cls=cls, holds=not failed, failed=failed,
                      warnings=sink_function_warnings(xa, chain) if key in (AFFECTED, VCCA) else [])


def sink_function_warnings(r: RunRecord, chain: Chain) -> list[str]:
    """The seed's `sink_functions` entries the tracer did not find, or found holding none
    of the `harmful_calls`, on the run `r`. `Pass` can still hold through the other entries,
    but in a list written by hand such an entry is probably a mistake (#207 review). Only
    the rows where H_c must run ask: a mutant may remove a function on purpose."""
    if chain.sink_functions is None:
        return []
    try:
        ex = O.exec_(r, chain)
    except O.NotMeasured:
        return []
    return [f"sink_functions entry {u.fn}: {u.reason}" for u in ex.unresolved
            if u.role == "sink" and not u.stub and not u.pending]
