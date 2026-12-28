"""Why a program is in D_rej: its kind, its cause and who is blamed
(wiki/decisions/2026-11-25-separate-stores.md, Jawed's change of 2026-11-26).

Every D_rej program carries the same four fields twice: in its `programs` row
(`rej_kind`, `rej_cause`, `rej_blamed`, `rej_reused`; NULL outside D_rej) and in `rejection.json`
in its folder. They are set where the candidate is rejected (build/run.py, `vexds
run`) or, for a dataset built before them, by `vexds migrate-stores`.

    rej_kind   synth_rejected | mut_rejected | obf_rejected | obf_refused
    rej_cause  synth: the first failed check of V (`SYNTH_CHECKS` order: v_spec, V_dyn's
                      `<run>:<predicate>`, v_stat; `x_h:Ok` before a PoC fallback:
                      `deciding_cause`), or comment_strip, unverified,
                      other; fixed_run in a build made before #186
               mut, obf_rejected: the failed roles, e.g. `v_dyn` or `v_stat+v_dyn`, or
                      V_dyn's refusal before any run (`chain_incomplete`, `no_row`)
               obf_refused: reversal_failed | not_runnable
    rej_blamed synth only: consumer | poc | seed (the attempt's blame; seed: its own
               fault, `seed_cause`), NULL when unknown;
               the comment strip blames the consumer, a pre-#186 fixed run the seed
               (`BLAMED_BY_CAUSE`, `blamed_by`)
    rej_reused 1 for a candidate taken from an earlier build (`vexds build --reuse-app`)
               and rejected by the current gate, else 0 (true/false in rejection.json).
               Its cause is the check that failed, as in a fresh run (Jawed, 2026-11-26).

Only a candidate that produced a program is in D_rej: an infrastructure error (the
verify run failed twice) is not (`is_infra_error`).
"""

from __future__ import annotations

import json
from pathlib import Path

SYNTH_REJECTED = "synth_rejected"
MUT_REJECTED = "mut_rejected"
OBF_REJECTED = "obf_rejected"
OBF_REFUSED = "obf_refused"
KINDS = (SYNTH_REJECTED, MUT_REJECTED, OBF_REJECTED, OBF_REFUSED)
#: The kind of a candidate V rejected, by its program step.
KIND_OF_STEP = {"synth": SYNTH_REJECTED, "mutate": MUT_REJECTED, "obfuscate": OBF_REJECTED}

#: V's checks a SYNTH attempt is rejected by, first deciding one first (the order of
#: `report paper`'s CAUSES). V_dyn's are the causes `VDynResult.causes` names: a refusal
#: before any run (the seed's chain is incomplete), then the affected row of Table 2 as
#: `<run>:<predicate>`, Pass named by the step that failed (`Pass_F_c`, `Pass_eps_order`;
#: wiki/decisions/2026-12-21-vdyn-chain-observations.md, 12-22: written over the chain), in
#: the order `rows.affected_causes` gives (this module cannot import vexds.verify: a test
#: ties the copy). V_stat is named only when V_dyn passed: then it decided. The
#: fixed-release run is not one of them since #186 (Jawed, 2026-12-17): that run is
#: recorded only, an audit of the admitted PoCs.
CHAIN_INCOMPLETE = "chain_incomplete"
NO_ROW = "no_row"
_TO_API_C, _TO_H_C = (tuple(f"Pass_{s}{o}" for s in steps for o in ("", "_order", "_unlocated"))
                      for steps in (("c_P", "api_c"), ("F_c", "H_c")))
_AFFECTED = (("x_a", ("Pass_recv", "Client") + _TO_API_C + _TO_H_C + ("Pass_eps", "Pass_eps_order")),
             ("x_h", ("Pass_recv",) + _TO_API_C + ("Ok", "notEff")))
V_DYN_CHECKS = (CHAIN_INCOMPLETE,) + tuple(f"{run}:{p}" for run, preds in _AFFECTED for p in preds)
SYNTH_CHECKS = ("v_spec",) + V_DYN_CHECKS + ("v_stat",)
#: SYNTH causes outside V's checks: the comment strip (P12), a PoC without --benign
#: (never verified). FIXED_RUN is read only: a parent the fixed run rejected (#34) in a
#: build made before #186; no build writes it now.
FIXED_RUN = "fixed_run"
COMMENT_STRIP = "comment_strip"
UNVERIFIED = "unverified"
#: The coding-agent baseline's post-session check refused the try before V (build/baseline.py:
#: an import outside the lock, the given app or the pin changed, no poc.py).
BASELINE_CHECK = "baseline_check"
OTHER = "other"
#: An OBF rewrite refused as faulty (P11): the rename-back check fails, or its app
#: does not start.
REVERSAL_FAILED = "reversal_failed"
NOT_RUNNABLE = "not_runnable"
#: metrics.json's `refused` text for a twin whose app did not start.
NOT_RUNNABLE_TEXT = "not runnable"

#: A SYNTH attempt's blame (build/run.py `blame`: the target to regenerate) as rej_blamed.
#: `seed`: V_dyn refused the seed before any run (`chain_incomplete`, `no_row`), or none
#: of the points the seed names for api_c, F_c or H_c can be located in Lib (absent, or no Python
#: code; `Pass_<step>_unlocated`); nothing is
#: regenerated, the seed's SYNTH stops.
BLAMED = {"app": "consumer", "poc": "poc", "seed": "seed"}
#: A key `<cause>+effect` of BLAMED_BY_CAUSE: who `<cause>` blames when the attack run had an
#: effect (`blamed_by`); without such a key the effect does not change the cause's blame.
WITH_EFFECT = "+effect"
_CHAIN_STEPS = tuple(f"Pass_{s}{o}" for s in ("c_P", "api_c", "F_c", "H_c") for o in ("", "_order"))
#: Who each cause blames: the one table SYNTH's `blame` (build/run.py), its retry feedback
#: (build/feedback.py) and the reports (`report paper`'s CAUSES) read, through `blamed_by`
#: and `deciding_cause`. Also who a cause blames when the attempt has no blame of its own: a
#: pre-#186 fixed run (the effect also fired on the fixed release, so the seed's CVE/version
#: facts were wrong), the comment strip (the consumer's code does not survive it; the PoC is
#: not stripped), and a --reuse-app parent recorded before its blame was kept. `other`
#: names no one.
BLAMED_BY_CAUSE = {"v_spec": "consumer", CHAIN_INCOMPLETE: "seed", NO_ROW: "seed",
                   # the attack: not delivered, no effect at all (Pass_eps, also when its
                   # time is not measured), or the PoC acted itself (Client): the PoC's (retry
                   # it). A first effect with no sink hit before it (Pass_eps_order: P made it
                   # without Lib's sink): the consumer's (regenerate the app)
                   "x_a:Pass_recv": "poc", "x_a:Client": "poc", "x_a:Pass_eps": "poc",
                   "x_a:Pass_eps_order": "consumer",
                   # the chain stopped inside P (c_P, api_c, F_c or a sink line not reached in
                   # order) with no effect, while V_spec and V_stat find the app sound: the
                   # PoC's input did not go far enough (Jawed, 2026-12-23; 3eda3dbc's blame).
                   # With an effect, P made it without the chain: the consumer's
                   **{f"x_a:{s}": "poc" for s in _CHAIN_STEPS},
                   **{f"x_a:{s}{WITH_EFFECT}": "consumer" for s in _CHAIN_STEPS},
                   # none of the step's points can be located in Lib (absent, or no Python
                   # code): no app and no PoC can change that, the seed's (Jawed,
                   # 2026-12-24, from Mohannad's #189 review). c_P has this cause only when it is
                   # M.f, which SYNTH writes with the app: one with no Python code to trace is the
                   # consumer's, effect or not
                   **{f"x_a:Pass_{s}_unlocated": "seed" for s in ("api_c", "F_c", "H_c")},
                   "x_h:Pass_api_c_unlocated": "seed",
                   "x_a:Pass_c_P_unlocated": "consumer", "x_h:Pass_c_P_unlocated": "consumer",
                   # the harmless input: not delivered, or an exploit: the PoC's; P not Ok on it,
                   # or c_P / api_c not run for it: the consumer's. It need not go past api_c
                   # (Jawed, 2026-12-24)
                   "x_h:Pass_recv": "poc", "x_h:Ok": "consumer", "x_h:notEff": "poc",
                   **{f"x_h:Pass_{s}{o}": "consumer" for s in ("c_P", "api_c") for o in ("", "_order")},
                   "v_stat": "consumer", UNVERIFIED: "poc", BASELINE_CHECK: "poc", FIXED_RUN: "seed",
                   COMMENT_STRIP: "consumer"}
#: P not Ok on the harmless input. It decides before a cause that only says the PoC's input
#: fell short (Jawed, 2026-12-23: checked before any PoC fallback, as 3eda3dbc's blame did),
#: not before the PoC's own faults: it acted itself, or its harmless input made the effect.
HARMLESS_NOT_OK = "x_h:Ok"
_BEFORE_NOT_OK = ("x_a:Client", "x_h:notEff")


def blamed_by(cause: str | None, effect: bool = False) -> str | None:
    """Who `cause` blames (rej_blamed), `effect`: the attack run had an effect. The table's
    `<cause>+effect` entry when there is one and an effect, else `<cause>`'s; None for no
    cause or one the table does not name."""
    if cause is None:
        return None
    if effect and f"{cause}{WITH_EFFECT}" in BLAMED_BY_CAUSE:
        return BLAMED_BY_CAUSE[f"{cause}{WITH_EFFECT}"]
    return BLAMED_BY_CAUSE.get(cause)


def seed_cause(causes) -> str | None:
    """The first of `causes` that blames the seed (a refusal before any run, or api_c, F_c or
    H_c with no point in Lib), None when none does. It decides before every other check, V_spec's
    too: no new app or PoC can change it."""
    return next((c for c in causes if BLAMED_BY_CAUSE.get(c) == BLAMED["seed"]), None)


def deciding_cause(causes, effect: bool = False) -> str | None:
    """V_dyn's deciding cause among the failed `causes`, the attempt's rej_cause: the seed's
    own fault (`seed_cause`), else the first of `V_DYN_CHECKS`, except when P was not Ok on the harmless input (`HARMLESS_NOT_OK`) and
    the first cause blames the PoC (or is that one): then the PoC's own fault decides when
    there is one (`_BEFORE_NOT_OK`: it acted itself, its harmless input made the effect),
    else `HARMLESS_NOT_OK`; 3eda3dbc's blame order. `effect`: the attack run had one. None
    when no cause failed."""
    causes = list(causes)
    seeds = seed_cause(causes)
    if seeds is not None:
        return seeds
    first = first_v_dyn_cause(causes)
    if HARMLESS_NOT_OK in causes and (first == HARMLESS_NOT_OK
                                      or blamed_by(first, effect) == BLAMED["poc"]):
        return first_v_dyn_cause(c for c in causes if c in _BEFORE_NOT_OK) or HARMLESS_NOT_OK
    return first


FILE = "rejection.json"


def record(kind: str, cause: str, blamed: str | None = None, reused: bool = False) -> dict:
    """The four fields, checked."""
    if kind not in KINDS:
        raise ValueError(f"unknown rejection kind {kind!r}")
    if blamed is not None and blamed not in BLAMED.values():
        raise ValueError(f"unknown blame {blamed!r}")
    return {"rej_kind": kind, "rej_cause": cause, "rej_blamed": blamed, "rej_reused": bool(reused)}


def blamed(target: str | None) -> str | None:
    """rej_blamed of an attempt whose blame was `target` (app | poc | seed), None when unknown."""
    return BLAMED.get(target) if target else None


#: The error prefix of an attempt the coding-agent baseline's post-session check refused
#: (build/baseline.py: an import outside the lock, the given app or the pin changed).
CHECK_ERROR = "check: "


def is_unverified(error: str | None) -> bool:
    """The error of an attempt rejected before V: its PoC does not take --benign, or the
    baseline's post-session check refused it."""
    return bool(error) and ("--benign" in error or error.startswith(CHECK_ERROR))


def is_infra_error(stored: dict) -> bool:
    """A stored attempt (verdict.json) with no verify run that is not a rejection: the
    verify errored (twice). Only a PoC without --benign is rejected with no run."""
    return stored.get("verdict") is None and not is_unverified(stored.get("error"))


def synth_cause(verdict: dict | None, error: str | None = None) -> str:
    """The cause of a rejected SYNTH attempt from its stored verdict (`db.verdict_summary`):
    the seed's own fault (`seed_cause`), else the first check of `SYNTH_CHECKS` that failed
    (V_dyn's: `deciding_cause`); `unverified` with no verdict. A verdict
    stored before V_dyn's chain trace (probe readings) is not read: `dyn.OldVerdict`."""
    if verdict is None:
        if error and error.startswith(CHECK_ERROR):
            return BASELINE_CHECK
        return UNVERIFIED if is_unverified(error) else OTHER
    v_dyn = _v_dyn(verdict)
    seeds = seed_cause(v_dyn.get("causes") or ())
    if seeds is not None:
        return seeds
    if verdict.get("v_spec_ok") is False:
        return "v_spec"
    cause = deciding_cause(v_dyn.get("causes") or (), attack_effect(v_dyn.get("runs")))
    if cause is not None:
        return cause
    if verdict.get("v_stat_ok") is False and verdict.get("v_dyn_ok"):
        return "v_stat"
    return OTHER


def attack_effect(runs) -> bool:
    """Eff on the attack run of V_dyn's stored `runs` (`VDynResult.side_effect_observed`)."""
    attack = next((r for r in runs or () if r.get("run") == "x_a"), None) or {}
    return bool(attack.get("eff"))


def first_v_dyn_cause(causes) -> str | None:
    """V_dyn's deciding cause among the failed `causes` (`<run>:<predicate>`): the first of
    `V_DYN_CHECKS`, None when none of them failed."""
    failed = set(causes)
    return next((c for c in V_DYN_CHECKS if c in failed), None)


def _v_dyn(verdict: dict) -> dict:
    """V_dyn's stored record in a verdict's evidence; raises OldVerdict for one stored
    before the chain trace."""
    from vexds.verify.dyn import OldVerdict, is_old_v_dyn   # here: vexds.verify imports the store
    ev = verdict.get("evidence") or {}
    if isinstance(ev, str):
        ev = json.loads(ev)
    v_dyn = ev.get("v_dyn") or {}
    if is_old_v_dyn(v_dyn):
        raise OldVerdict("a stored verdict")
    return v_dyn


def failed_roles(v_spec_ok, v_stat_ok, v_dyn_ok, v_stat_required: bool = True) -> str:
    """rej_cause of a mutant or variant V rejected: the roles that failed, `+`-joined in
    V's order. An advisory V_stat (`v_stat.mode` not hard) never rejects, so it is not named."""
    roles = [name for name, ok in (("v_spec", v_spec_ok), ("v_stat", v_stat_ok or not v_stat_required),
                                   ("v_dyn", v_dyn_ok)) if not ok]
    return "+".join(roles) or OTHER


def roles_of(breakdown) -> str:
    """`failed_roles` of a VerdictBreakdown; a sample V_dyn refused before any run (its
    chain incomplete, its class with no row) has V_dyn's cause instead (nothing ran)."""
    refused = getattr(breakdown.v_dyn, "refused", None)
    if refused:
        return refused
    return failed_roles(breakdown.v_spec.ok, breakdown.v_stat.ok, breakdown.v_dyn.ok,
                        getattr(breakdown, "v_stat_required", True))


def verified(step: str, breakdown) -> dict:
    """The record of a mutant or variant V rejected."""
    return record(KIND_OF_STEP[step], roles_of(breakdown))


def refused(reason: str) -> dict:
    """The record of a rewrite refused as faulty, from its reason (metrics.json `refused`)."""
    return record(OBF_REFUSED, NOT_RUNNABLE if reason == NOT_RUNNABLE_TEXT else REVERSAL_FAILED)


def write(program_dir: Path, rec: dict, detail: str | None = None) -> None:
    """`rejection.json` in a D_rej program folder: the record and, when given, `detail`
    (a refusal's message, the comment strip's)."""
    Path(program_dir).mkdir(parents=True, exist_ok=True)
    (Path(program_dir) / FILE).write_text(json.dumps(
        {**rec, **({"detail": detail} if detail else {})}, indent=2))


def read(program_dir: Path) -> dict | None:
    """The record in a folder's `rejection.json` (without `detail`), or None. One written
    before `rej_reused` reads as not reused."""
    f = Path(program_dir) / FILE
    if not f.is_file():
        return None
    stored = json.loads(f.read_text())
    return record(stored["rej_kind"], stored["rej_cause"], stored.get("rej_blamed"),
                  bool(stored.get("rej_reused")))
