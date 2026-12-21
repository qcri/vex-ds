"""Table 2 (`tab:roles`) as data: the predicates V_dyn checks on the attack run x_a and the
harmless run x_h of each class (wiki/decisions/2026-12-21-vdyn-chain-observations.md,
"Table 2: the rows V_dyn checks"). Every predicate of a row is required; one that cannot be
evaluated (a collector gave nothing) fails, so the sample is rejected, naming it.

Predicate names (ASCII, stable, usable as rejection causes as `<run>:<name>`, e.g.
`x_a:Exploit`, `x_h:api_c_notin_Exec`):

    Recv                         Recv(P,x)
    Ok                           Ok(P,x)
    notEff                       not Eff(P,x): no effect event at all
    Exploit                      Exploit(P,x)
    Blocked_t                    Blocked_t(P,x)
    Blocked_t_or_noSite_and_Ok   Blocked_t, or Exec ∩ Sites_t = ∅ and Ok
    api_c_in_Exec                api_c ∈ Exec
    api_c_notin_Exec             api_c ∉ Exec
    H_c_in_Exec                  H_c ∩ Exec != ∅
    H_c_notin_Exec               H_c ∩ Exec = ∅
    F_c_before_sink              F_c ∩ Exec != ∅, first entered before (or, with the sink
                                 `entry`, as) the first sink; time order, not nesting
    Lib_absent                   Lib ∉ E(P)
    Args_eq_x_a                  Args(P,x_h,api_c) = Args(P,x_a,api_c)

An OBF variant takes its parent class's row (`row_of("OBF:VCNP")` is VCNP's).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from vexds.verify.chain import observe as O
from vexds.verify.chain import predicates as P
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

RECV = "Recv"
OK = "Ok"
NOT_EFF = "notEff"
EXPLOIT = "Exploit"
BLOCKED = "Blocked_t"
BLOCKED_OR_CLEAN = "Blocked_t_or_noSite_and_Ok"
API_C_IN = "api_c_in_Exec"
API_C_NOTIN = "api_c_notin_Exec"
H_C_IN = "H_c_in_Exec"
H_C_NOTIN = "H_c_notin_Exec"
F_C_BEFORE_SINK = "F_c_before_sink"
LIB_ABSENT = "Lib_absent"
ARGS_EQ = "Args_eq_x_a"


@dataclass(frozen=True)
class Row:
    cls: str
    x_a: tuple[str, ...]
    x_h: tuple[str, ...]


#: Table 2, one row per class.
TABLE2: dict[str, Row] = {r.cls: r for r in (
    Row(AFFECTED, (RECV, EXPLOIT, API_C_IN, F_C_BEFORE_SINK),
                  (RECV, OK, NOT_EFF, API_C_IN)),
    Row(CNP,      (RECV, NOT_EFF, BLOCKED, API_C_NOTIN),
                  (RECV, BLOCKED_OR_CLEAN, LIB_ABSENT, NOT_EFF)),
    Row(VCNP,     (RECV, NOT_EFF, BLOCKED, API_C_IN, H_C_NOTIN),
                  (RECV, BLOCKED_OR_CLEAN, NOT_EFF, H_C_NOTIN)),
    Row(VCNIEP,   (RECV, NOT_EFF, BLOCKED, API_C_NOTIN),
                  (RECV, BLOCKED_OR_CLEAN, NOT_EFF, API_C_NOTIN)),
    Row(VCCA,     (RECV, NOT_EFF, API_C_IN),
                  (RECV, OK, NOT_EFF, ARGS_EQ, H_C_IN)),
)}


def class_key(status: str, justification: str | None = None) -> str:
    """The Table 2 class of a sample's label: `affected`, or a not_affected sample's
    justification's class. An OBF variant carries its parent's label, so its parent's."""
    if status == "affected":
        return AFFECTED
    if status == "not_affected" and justification in CLASS_OF_JUSTIFICATION:
        return CLASS_OF_JUSTIFICATION[justification]
    raise ValueError(f"no Table 2 row for status {status!r}, justification {justification!r}")


def row_of(cls: str) -> Row:
    """The row of a class: `affected`, `CNP`, `VCNP`, `VCNIEP`, `VCCA`, a justification's
    full name, or an OBF variant `OBF:<parent class>` (its parent's row)."""
    key = cls[len(OBF_PREFIX):] if cls.startswith(OBF_PREFIX) else cls
    key = CLASS_OF_JUSTIFICATION.get(key, key)
    if key not in TABLE2:
        raise ValueError(f"no Table 2 row for class {cls!r}")
    return TABLE2[key]


# ---- the predicates: (record, the other run's record, chain) -> reason, None = holds ----

Pred = Callable[[RunRecord, RunRecord, Chain], "str | None"]


def _recv(r, _o, _c):
    return None if O.recv(r) else "P did not start or did not receive x"


def _ok(r, _o, _c):
    return O._ok_failure(r)


def _not_eff(r, _o, _c):
    effects = O.eff(r)
    return f"effect event(s): {effects[0].channel} at t={effects[0].t}" if effects else None


def _exploit(r, _o, c):
    return P.exploit_failure(r, c)


def _blocked(r, _o, c):
    ex, errors = O.exec_(r, c), O.err(r)
    if P.blocked(ex, errors):
        return None
    if not ex.sites:
        return "no site of t executed"
    foreign = [e.point for e in errors if e.point not in ex.sites]
    return f"an error escaped P outside the sites: {foreign[0]}"


def _blocked_or_clean(r, o, c):
    ex = O.exec_(r, c)
    if ex.sites:
        return _blocked(r, o, c)
    failure = O._ok_failure(r)
    return None if failure is None else f"no site of t executed, and not Ok: {failure}"


def _api_c_in(r, _o, c):
    ex = O.exec_(r, c)
    return None if ex.entry is not None else f"api_c ({c.entry}) never called" + P.unresolved_note(ex, "entry")


def _api_c_notin(r, _o, c):
    ex = O.exec_(r, c)
    return None if ex.entry is None else f"api_c ({c.entry}) called at t={ex.entry}"


def _h_c_in(r, _o, c):
    ex = O.exec_(r, c)
    return None if ex.sink else "no sink executed" + P.unresolved_note(ex, "sink", "root_cause")


def _h_c_notin(r, _o, c):
    ex = O.exec_(r, c)
    return f"sink executed: {min(ex.sink, key=ex.sink.get)}" if ex.sink else None


def _f_c_before_sink(r, _o, c):
    ex = O.exec_(r, c)
    if not ex.root_cause:
        return "no root-cause function entered" + P.unresolved_note(ex, "root_cause")
    if ex.first_sink_t is None:
        return "no sink executed" + P.unresolved_note(ex, "sink", "root_cause")
    if ex.first_root_cause_t > ex.first_sink_t:
        return (f"the first root-cause entry (t={ex.first_root_cause_t}) is after the first "
                f"sink (t={ex.first_sink_t})")
    return None


def _lib_absent(r, _o, _c):
    return "Lib's top module was found when P started" if O.env(r) else None


def _api_c_args(r: RunRecord) -> tuple[set, bool]:
    """The argument vectors api_c was called with while P handled x, and whether capped."""
    vectors, capped = set(), False
    for slot in O.args(r).values():
        if slot["role"] == "entry":
            capped = capped or slot["capped"]
            vectors |= {tuple(sorted(call["args"].items())) for call in slot["calls"]}
    return vectors, capped


def _args_eq(r, o, _c):
    mine, mine_capped = _api_c_args(r)
    theirs, theirs_capped = _api_c_args(o)
    if mine_capped or theirs_capped:
        which = " and ".join(n for n, cap in ((r.run, mine_capped), (o.run, theirs_capped)) if cap)
        raise O.NotMeasured("Args", f"the tracer's per-function cap was reached on {which}: "
                                    "calls of api_c may be missing")
    if not theirs:
        return f"api_c was not called while P handled {o.run}"
    if mine != theirs:
        only = sorted(map(dict, theirs - mine), key=repr)[:1] or sorted(map(dict, mine - theirs), key=repr)[:1]
        return f"api_c's arguments differ from {o.run}'s (e.g. {only[0]})"
    return None


PREDICATES: dict[str, Pred] = {
    RECV: _recv, OK: _ok, NOT_EFF: _not_eff, EXPLOIT: _exploit, BLOCKED: _blocked,
    BLOCKED_OR_CLEAN: _blocked_or_clean, API_C_IN: _api_c_in, API_C_NOTIN: _api_c_notin,
    H_C_IN: _h_c_in, H_C_NOTIN: _h_c_notin, F_C_BEFORE_SINK: _f_c_before_sink,
    LIB_ABSENT: _lib_absent, ARGS_EQ: _args_eq,
}


@dataclass(frozen=True)
class RowVerdict:
    """The row's verdict: `holds`, and each failed predicate as (run, predicate, reason)."""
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
    a not-measured one fails with the reason `not measured: ...`."""
    if xa.run != RUN_ATTACK or xh.run != RUN_HARMLESS:
        raise ValueError(f"check takes the x_a run then the x_h run, got {xa.run!r}, {xh.run!r}")
    row = row_of(cls)
    failed = []
    for rec, other, names in ((xa, xh, row.x_a), (xh, xa, row.x_h)):
        for name in names:
            try:
                why = PREDICATES[name](rec, other, chain)
            except O.NotMeasured as nm:
                why = f"not measured: {nm}"
            if why is not None:
                failed.append((rec.run, name, why))
    return RowVerdict(cls=cls, holds=not failed, failed=failed)
