"""Why a program is in D_rej: its kind, its cause and who is blamed
(wiki/decisions/2026-11-25-separate-stores.md, Jawed's change of 2026-11-26).

Every D_rej program carries the same four fields twice: in its `programs` row
(`rej_kind`, `rej_cause`, `rej_blamed`, `rej_reused`; NULL outside D_rej) and in `rejection.json`
in its folder. They are set where the candidate is rejected (build/run.py, `vexds
run`) or, for a dataset built before them, by `vexds migrate-stores`.

    rej_kind   synth_rejected | mut_rejected | obf_rejected | obf_refused
    rej_cause  synth: the first failed check of V (`SYNTH_CHECKS` order), or fixed_run,
                      fixed_run_unavailable, comment_strip, unverified, other
               mut, obf_rejected: the failed roles, e.g. `v_dyn` or `v_stat+v_dyn`
               obf_refused: reversal_failed | not_runnable
    rej_blamed synth only: consumer | poc | seed (the attempt's blame), NULL when unknown;
               the fixed run (both causes) blames the seed, the comment strip the consumer
               (`BLAMED_BY_CAUSE`)
    rej_reused 1 for a candidate taken from an earlier build (`vexds build --reuse-app`)
               and rejected by the current gate, else 0 (true/false in rejection.json).
               Its cause is the check that failed, as in a fresh run (Jawed, 2026-11-26).

Only a candidate that produced a program is in D_rej: an infrastructure error (the
verify run failed twice) is not (`is_infra_error`).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

SYNTH_REJECTED = "synth_rejected"
MUT_REJECTED = "mut_rejected"
OBF_REJECTED = "obf_rejected"
OBF_REFUSED = "obf_refused"
KINDS = (SYNTH_REJECTED, MUT_REJECTED, OBF_REJECTED, OBF_REFUSED)
#: The kind of a candidate V rejected, by its program step.
KIND_OF_STEP = {"synth": SYNTH_REJECTED, "mutate": MUT_REJECTED, "obfuscate": OBF_REJECTED}

#: V's checks a SYNTH attempt is rejected by, first deciding one first (the order of
#: `report paper`'s CAUSES). V_dyn's are in the order of SYNTH's own blame (build/run.py
#: `blame`): the PoC acting itself before the harmless input, and no effect (`fs_region`,
#: the PoC's) before `library_reach`, so a failed library_reach is named only once the
#: effect appeared, without the library's code: the consumer's. V_stat is named only
#: when V_dyn passed: then it decided.
SYNTH_CHECKS = ("v_spec", "fixed_no_effect", "poc_client", "benign_handled", "fs_region",
                "library_reach", "v_stat")
#: The checks read from V_dyn's probes (V_spec and V_stat are their own fields).
V_DYN_CHECKS = ("fixed_no_effect", "poc_client", "benign_handled", "fs_region", "library_reach")
#: SYNTH causes outside V's checks: the fixed run (#34: the effect also fires on the fixed
#: version), the fixed run with no reading (Jawed, 2026-12-13: no fixed version, the app
#: fails the harmless input on it, the image did not build, no reading; the reason goes to
#: rejection.json's detail), the comment strip (P12), a PoC without --benign (never verified).
FIXED_RUN = "fixed_run"
FIXED_RUN_UNAVAILABLE = "fixed_run_unavailable"
COMMENT_STRIP = "comment_strip"
UNVERIFIED = "unverified"
OTHER = "other"
#: An OBF rewrite refused as faulty (P11): the rename-back check fails, or its app
#: does not start.
REVERSAL_FAILED = "reversal_failed"
NOT_RUNNABLE = "not_runnable"
#: metrics.json's `refused` text for a twin whose app did not start.
NOT_RUNNABLE_TEXT = "not runnable"

#: A SYNTH attempt's blame (build/run.py `blame`: the target to regenerate) as rej_blamed.
BLAMED = {"app": "consumer", "poc": "poc", "seed": "seed"}
#: Who a cause blames when the attempt has no blame of its own: the fixed run (the effect
#: also fires on the fixed release, so the seed's CVE/version facts are wrong), the fixed
#: run with no reading (the seed: it names no fixed version, or one the parent's consumer
#: cannot run on or that does not install; regenerating the consumer or the PoC is not the
#: answer, and no new SYNTH attempt is made after a fixed-run rejection), the comment
#: strip (the consumer's code does not survive it; the PoC is not stripped), and, for a
#: --reuse-app parent recorded before its blame was kept, its failed check as `blame`
#: decides it (`report paper`'s CAUSES table). `other` names no one.
BLAMED_BY_CAUSE = {"v_spec": "consumer", "fixed_no_effect": "seed", "poc_client": "poc",
                   "benign_handled": "consumer", "fs_region": "poc", "library_reach": "consumer",
                   "v_stat": "consumer", UNVERIFIED: "poc", FIXED_RUN: "seed",
                   FIXED_RUN_UNAVAILABLE: "seed", COMMENT_STRIP: "consumer"}

FILE = "rejection.json"
#: A probe in V_dyn's detail line: `name=False(role)`. A pre-#77 role (`required`,
#: `attribution`, ...) is read as its new name (`LEGACY_ROLES`, as `report rejections` does).
_PROBE = re.compile(r"(\w+)=(False|\?)\((\w+)\)")


def record(kind: str, cause: str, blamed: str | None = None, reused: bool = False) -> dict:
    """The four fields, checked."""
    if kind not in KINDS:
        raise ValueError(f"unknown rejection kind {kind!r}")
    if blamed is not None and blamed not in BLAMED.values():
        raise ValueError(f"unknown blame {blamed!r}")
    return {"rej_kind": kind, "rej_cause": cause, "rej_blamed": blamed, "rej_reused": bool(reused)}


def blamed(target: str | None) -> str | None:
    """rej_blamed of an attempt whose blame was `target` (app | poc), None when unknown."""
    return BLAMED.get(target) if target else None


def is_unverified(error: str | None) -> bool:
    """The error of an attempt whose PoC does not take --benign (rejected before V)."""
    return bool(error) and "--benign" in error


def is_infra_error(stored: dict) -> bool:
    """A stored attempt (verdict.json) with no verify run that is not a rejection: the
    verify errored (twice). Only a PoC without --benign is rejected with no run."""
    return stored.get("verdict") is None and not is_unverified(stored.get("error"))


def synth_cause(verdict: dict | None, error: str | None = None) -> str:
    """The cause of a rejected SYNTH attempt from its stored verdict (`db.verdict_summary`):
    the first check of `SYNTH_CHECKS` that failed; `unverified` with no verdict."""
    if verdict is None:
        return UNVERIFIED if is_unverified(error) else OTHER
    if verdict.get("v_spec_ok") is False:
        return "v_spec"
    ev = verdict.get("evidence") or {}
    if isinstance(ev, str):
        ev = json.loads(ev)
    from vexds.verify.probes.base import LEGACY_ROLES      # here: vexds.verify imports the store
    failed = {m.group(1) for m in _PROBE.finditer((ev.get("v_dyn") or {}).get("detail", ""))
              if m.group(2) == "False"
              and LEGACY_ROLES.get(m.group(3), m.group(3)).startswith("decides_")}
    for check in V_DYN_CHECKS:
        if check in failed:
            return check
    if verdict.get("v_stat_ok") is False and verdict.get("v_dyn_ok"):
        return "v_stat"
    return OTHER


def failed_roles(v_spec_ok, v_stat_ok, v_dyn_ok, v_stat_required: bool = True) -> str:
    """rej_cause of a mutant or variant V rejected: the roles that failed, `+`-joined in
    V's order. An advisory V_stat (`v_stat.mode` not hard) never rejects, so it is not named."""
    roles = [name for name, ok in (("v_spec", v_spec_ok), ("v_stat", v_stat_ok or not v_stat_required),
                                   ("v_dyn", v_dyn_ok)) if not ok]
    return "+".join(roles) or OTHER


def roles_of(breakdown) -> str:
    """`failed_roles` of a VerdictBreakdown."""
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
