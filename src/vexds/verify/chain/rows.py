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
    Args_eq_x_a                  Args(P,x_h,c_P) = Args(P,x_a,c_P), c_P the consumer call
                                 (api_c, or the wrapper M.f when transitive; 12-22)

A failed Exploit is named by why it failed (Jawed, 2026-12-22; `causes_of`):

    Exploit_no_effect              no effect event at all
    Exploit_poc_acted              an effect, and the PoC acted itself (not Client(PoC))
    Exploit_no_sink_before_effect  an effect with no sink hit before it during the request
    Exploit                        not measured (the effect's time, Client or Exec unknown)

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
EXPLOIT_NO_EFFECT = f"{EXPLOIT}_{P.NO_EFFECT}"
EXPLOIT_POC_ACTED = f"{EXPLOIT}_{P.POC_ACTED}"
EXPLOIT_NO_SINK_BEFORE_EFFECT = f"{EXPLOIT}_{P.NO_SINK_BEFORE_EFFECT}"
#: The names a failed predicate is recorded under when its failure is split by reason, the
#: predicate's own name last (its not-measured form). Any other predicate: its own name.
CAUSES_OF = {EXPLOIT: (EXPLOIT_NO_EFFECT, EXPLOIT_POC_ACTED, EXPLOIT_NO_SINK_BEFORE_EFFECT, EXPLOIT)}


def causes_of(name: str) -> tuple[str, ...]:
    """The names a failed predicate `name` can be recorded under (`CAUSES_OF`)."""
    return CAUSES_OF.get(name, (name,))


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


def _recv(r, _o, _c, _k):
    return None if O.recv(r) else "P did not start or did not receive x"


def _ok(r, _o, _c, _k):
    return O._ok_failure(r)


def _not_eff(r, _o, _c, _k):
    effects = O.eff(r)
    return f"effect event(s): {effects[0].channel} at t={effects[0].t}" if effects else None


def _exploit(r, _o, c, _k):
    failure = P.exploit_failure(r, c)
    return None if failure is None else (f"{EXPLOIT}_{failure[0]}", failure[1])


def _unknown(ex: O.Exec, *kinds: str) -> None:
    """A point of `kinds` that may have run during the request unseen: not measured."""
    why = P.blind(ex, *kinds)
    if why:
        raise O.NotMeasured("Exec", why)


def _blocked(r, _o, c, _k):
    ex, errors = O.exec_(r, c, request=True), O.err(r)
    if P.blocked(ex, errors):
        return None
    if not ex.sites:
        _unknown(ex, "site")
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


def _api_c_in(r, _o, c, _k):
    ex = O.exec_(r, c, request=True)
    if ex.entry is not None:
        return None
    _unknown(ex, "entry")
    return f"api_c ({c.entry}) never called during the request" + P.unresolved_note(ex, "entry")


def _api_c_notin(r, _o, c, k):
    ex = O.exec_(r, c)
    if ex.entry is not None:
        return f"api_c ({c.entry}) called at t={ex.entry}"
    gap = P.not_located(ex, k, "entry")
    if gap:
        raise O.NotMeasured("Exec", gap)
    return None


def _h_c_in(r, _o, c, _k):
    ex = O.exec_(r, c, request=True)
    if ex.sink:
        return None
    _unknown(ex, "sink", "root_cause")
    return "no sink executed during the request" + P.unresolved_note(ex, "sink", "root_cause")


def _h_c_notin(r, _o, c, k):
    ex = O.exec_(r, c)
    if ex.sink:
        return f"sink executed: {min(ex.sink, key=ex.sink.get)}"
    gap = P.not_located(ex, k, "sink", "root_cause")
    if gap:
        raise O.NotMeasured("Exec", gap)
    return None


def _f_c_before_sink(r, _o, c, _k):
    ex = O.exec_(r, c, request=True)
    if not ex.root_cause:
        _unknown(ex, "root_cause")
        return "no root-cause function entered during the request" + P.unresolved_note(ex, "root_cause")
    if ex.first_sink_t is None:
        _unknown(ex, "sink", "root_cause")
        return "no sink executed during the request" + P.unresolved_note(ex, "sink", "root_cause")
    if ex.first_root_cause_t > ex.first_sink_t:
        _unknown(ex, "root_cause")
        return (f"the first root-cause entry (t={ex.first_root_cause_t}) is after the first "
                f"sink (t={ex.first_sink_t})")
    return None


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


PREDICATES: dict[str, Pred] = {
    RECV: _recv, OK: _ok, NOT_EFF: _not_eff, EXPLOIT: _exploit, BLOCKED: _blocked,
    BLOCKED_OR_CLEAN: _blocked_or_clean, API_C_IN: _api_c_in, API_C_NOTIN: _api_c_notin,
    H_C_IN: _h_c_in, H_C_NOTIN: _h_c_notin, F_C_BEFORE_SINK: _f_c_before_sink,
    LIB_ABSENT: _lib_absent, ARGS_EQ: _args_eq,
}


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
