"""Shadow-mode V_stat metric harness (docs/DECISION-vstat-shadow-mode.md).

Decision (Option C): CodeQL V_stat runs ADVISORY, never gates. The admission gate
stays V_dyn `require_library_reach`. This harness is the instrument that:

  1. joins, per seed, the V_dyn faithfulness record (from the dynamic probe,
     `results.json`) with the CodeQL app->L record (`codeql_summary.json`);
  2. computes the "passed WITHOUT the gate" (V_dyn faithful) vs "passed WITH the
     gate" (CodeQL app->L) vs "hard gate" (V_dyn AND CodeQL) metric;
  3. logs retry / stage attribution per seed -- how many tries and where;
  4. writes ONE row per seed to the VEX DB `shadow_verdicts` table, and links every
     admitted (V_dyn-faithful) result with its closure hash + evidence;
  5. emits the metric as markdown + json.

`would_admit_hard_gate` (admitted AND CodeQL path) is the go/no-go: flip the hard
gate on only when it is non-empty across >=5 seeds (plus the MaD repair loop for
pyjwt-style unmodeled sinks + a fix to fastmcp dynamic firing).

Docker is the required backend for the *producing* runs (VEXDS_SANDBOX=docker). This
harness records the backend it was told about and refuses to silently record a venv
run as docker. Today it runs over the committed probe records; when the live
transitive Synth + closure sandbox lands, it feeds the same record schema in.

Usage:
    python experiments/transitive_vstat_shadow.py \
        --dataset datasets/transitive_synth \
        --db datasets/transitive_synth/shadow.db \
        [--sandbox docker] [--verifier-model opus-4.6@:8201/session-B]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "pipeline"))

from vexds import db  # noqa: E402


# -- record loading ---------------------------------------------------------


def _load_json(path: Path):
    if not path.exists():
        return None
    return json.loads(path.read_text())


def _best_dyn_attempt(attempts: list[dict]) -> dict:
    """Pick the seed's best V_dyn attempt: a faithful one if any, else the
    attempt that got furthest (ran + sentinel), else the first valid record."""
    valid = [a for a in attempts if a.get("ok_json")]
    if not valid:
        return attempts[0] if attempts else {}
    faithful = [a for a in valid if a.get("L_code_reached")]
    if faithful:
        return faithful[0]
    fired = [a for a in valid if a.get("sentinel_fired")]
    if fired:
        return fired[0]
    return valid[0]


def _closure_sha(dataset: Path, seed: str, attempt: dict) -> str | None:
    """Hash the fixture closure (P + wrapper M + manifest) so the DB row pins the
    exact code the verdict was computed over. Falls back to hashing the declared
    taint_path when the output dir is absent (records-only replay)."""
    out_dir = attempt.get("output_dir")
    h = hashlib.sha256()
    if out_dir:
        d = (REPO_ROOT / out_dir) if not Path(out_dir).is_absolute() else Path(out_dir)
        if d.exists():
            for f in sorted(d.rglob("*")):
                if f.is_file():
                    h.update(f.relative_to(d).as_posix().encode())
                    h.update(f.read_bytes())
            return "sha256:" + h.hexdigest()
    tp = attempt.get("taint_path")
    if tp:
        h.update(json.dumps(tp, sort_keys=True).encode())
        return "sha256:" + h.hexdigest()
    return None


# -- per-seed shadow verdict ------------------------------------------------


def _stage_fail(attempt: dict) -> str | None:
    """First gate that fails for the best attempt (attribution: 'where')."""
    if not attempt.get("ok_json"):
        return "synth (invalid output)"
    if not attempt.get("ran"):
        return "sandbox (did not run)"
    if not attempt.get("transitive_static"):
        return "V_spec (not transitive)"
    if not attempt.get("sentinel_fired"):
        return "V_dyn (exploit did not fire)"
    if not attempt.get("L_code_reached"):
        return "V_dyn (library-reach: sink ran outside L)"
    return None


def shadow_verdict(seed: str, dyn_attempts: list[dict], codeql: dict | None,
                   boundary: dict | None = None) -> dict:
    best = _best_dyn_attempt(dyn_attempts)
    v_dyn_faithful = bool(best.get("L_code_reached"))
    v_spec_ok = best.get("transitive_static")

    # index of the admitted attempt (first faithful), else -1
    admit_attempt = next(
        (a.get("attempt", i) for i, a in enumerate(dyn_attempts)
         if a.get("L_code_reached")),
        -1,
    )

    codeql = codeql or {}
    boundary = boundary or {}
    codeql_app_to_L = bool(codeql.get("app_to_L_paths", 0) >= 1)
    codeql_boundary = bool(boundary.get("boundary_paths", 0) >= 1)
    # V_stat reachability = raw sink inside L (native)  OR  the c.loc-boundary API.
    codeql_reach = codeql_app_to_L or codeql_boundary
    codeql_verdict = codeql.get("verdict")

    admitted = v_dyn_faithful and (v_spec_ok is not False)
    return {
        "seed": seed,
        "cwe": best.get("cwe"),
        "declared_sink": best.get("declared_sink"),
        "n_attempts": len(dyn_attempts),
        "admit_attempt": admit_attempt,
        "v_dyn_faithful": v_dyn_faithful,
        "v_spec_ok": v_spec_ok,
        "admitted": admitted,
        "sentinel_fired_any": any(a.get("sentinel_fired") for a in dyn_attempts),
        "codeql_app_to_L": codeql_app_to_L,
        "codeql_boundary": codeql_boundary,
        "codeql_reach": codeql_reach,
        "reach_kind": ("app→L" if codeql_app_to_L else
                       ("c.loc-boundary" if codeql_boundary else "—")),
        "codeql_verdict": codeql_verdict,
        "would_admit_hard_gate": bool(admitted and codeql_reach),
        "stage_fail": None if admitted else _stage_fail(best),
        "reach_evidence": best.get("reach_evidence"),
        "taint_path": best.get("taint_path"),
        "best": best,
    }


# -- reporting --------------------------------------------------------------


def render_table(verdicts: list[dict]) -> str:
    def yn(b):
        return "YES" if b else "no"

    has_cohort = any(v.get("cohort") for v in verdicts)
    ch = "cohort | " if has_cohort else ""
    chsep = ":---|" if has_cohort else ""
    lines = [
        f"| {ch}seed | V_dyn faithful (gate) | CodeQL app→L | +c.loc-boundary | V_stat reach | hard gate (∧) | reach kind |",
        f"|{chsep}------|:---:|:---:|:---:|:---:|:---:|------|",
    ]
    for v in verdicts:
        cval = f"{v.get('cohort','')} | " if has_cohort else ""
        lines.append(
            f"| {cval}{v['seed']} | {yn(v['v_dyn_faithful'])} | "
            f"{yn(v['codeql_app_to_L'])} | {yn(v.get('codeql_boundary'))} | "
            f"{yn(v.get('codeql_reach'))} | {yn(v['would_admit_hard_gate'])} | "
            f"{v.get('reach_kind','—')} |"
        )
    n = len(verdicts)
    dyn = sum(v["v_dyn_faithful"] for v in verdicts)
    ql = sum(v["codeql_app_to_L"] for v in verdicts)
    bd = sum(bool(v.get("codeql_boundary")) for v in verdicts)
    reach = sum(bool(v.get("codeql_reach")) for v in verdicts)
    hard = sum(v["would_admit_hard_gate"] for v in verdicts)
    tcell = "**totals** | " if has_cohort else ""
    lines.append(f"| {tcell}**{n} seeds** | **{dyn}/{n}** | **{ql}/{n}** | "
                 f"**{bd}/{n}** | **{reach}/{n}** | **{hard}/{n}** | — |")
    return "\n".join(lines)


def go_no_go(verdicts: list[dict], label: str = "") -> str:
    n = len(verdicts)
    hard = sum(v["would_admit_hard_gate"] for v in verdicts)
    dyn = sum(v["v_dyn_faithful"] for v in verdicts)
    pfx = f"[{label}] " if label else ""
    if hard == 0:
        return (f"{pfx}NO-GO: hard gate would admit 0/{n} — V_dyn faithful={dyn}/{n} but "
                f"CodeQL proves app→L on a disjoint set. Keep V_stat advisory.")
    if n < 5:
        return (f"{pfx}HOLD: hard-gate overlap = {hard}/{n} (non-empty) but need ≥5 "
                f"seeds to trust the flip.")
    return (f"{pfx}GO-candidate: hard-gate overlap = {hard}/{n} across ≥5 seeds "
            f"(V_dyn {dyn}/{n}). Review the {dyn-hard} false-negative(s) before flipping.")


# -- main -------------------------------------------------------------------


def _process_dataset(dataset: Path, cohort: str, sandbox: str,
                      verifier_model: str, rec, batch_git: str) -> list[dict]:
    """Build + persist shadow verdicts for one dataset dir. Returns the verdicts
    (each tagged with `cohort`)."""
    dyn_records = _load_json(dataset / "results.json")
    codeql_records = _load_json(dataset / "codeql_summary.json")
    # boundary summary is shared (one file for all seeds) under transitive_synth_boundary
    boundary_records = _load_json(
        REPO_ROOT / "datasets" / "transitive_synth_boundary" / "boundary_summary.json")
    if dyn_records is None:
        print(f"warning: no results.json under {dataset}, skipping", file=sys.stderr)
        return []
    by_seed: dict[str, list[dict]] = {}
    for r in dyn_records:
        by_seed.setdefault(r["seed"], []).append(r)
    codeql_by_seed = {c["seed"]: c for c in (codeql_records or [])}
    boundary_by_seed = {c["seed"]: c for c in (boundary_records or [])}

    verdicts = []
    batch = f"{dataset.name}@{batch_git[:8]}"
    for seed, attempts in sorted(by_seed.items()):
        v = shadow_verdict(seed, attempts, codeql_by_seed.get(seed),
                           boundary_by_seed.get(seed))
        v["cohort"] = cohort
        verdicts.append(v)
        rec.record_shadow_verdict(
            batch=batch, seed=v["seed"], cwe=(cohort + "/" + (v["cwe"] or "?")),
            sandbox=sandbox, closure_sha=_closure_sha(dataset, seed, v["best"]),
            v_dyn_faithful=v["v_dyn_faithful"], v_spec_ok=v["v_spec_ok"],
            codeql_app_to_L=v["codeql_reach"],  # effective V_stat reachability (native OR boundary)
            codeql_verdict=(v["codeql_verdict"] or "") + f" | reach={v['reach_kind']}",
            n_attempts=v["n_attempts"], admit_attempt=v["admit_attempt"],
            stage_fail=v["stage_fail"], mad_iters=0, mad_model_authored=False,
            verifier_model=verifier_model,
            evidence={"declared_sink": v["declared_sink"],
                      "reach_evidence": v["reach_evidence"],
                      "taint_path": v["taint_path"],
                      "codeql_native_app_to_L": v["codeql_app_to_L"],
                      "codeql_boundary": v["codeql_boundary"],
                      "reach_kind": v["reach_kind"],
                      "codeql": codeql_by_seed.get(seed),
                      "boundary": boundary_by_seed.get(seed)},
        )
    return verdicts


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dataset", action="append", default=None,
                    help="'label:path' (repeatable). Default = the two transitive cohorts.")
    ap.add_argument("--db", default="datasets/transitive_synth_f7/shadow.db",
                    help="VEX DB path (shared across cohorts)")
    ap.add_argument("--sandbox", default="docker",
                    help="backend the producing runs used (build req: docker)")
    ap.add_argument("--verifier-model", default="opus-4.6@:8201/session-B",
                    help="V_stat author; separate session from Synth (known confound)")
    ap.add_argument("--out", default=None, help="write metric markdown here")
    args = ap.parse_args()

    specs = args.dataset or [
        "faithful7-transitive:datasets/transitive_synth_f7",
        "original:datasets/transitive_synth",
    ]
    if args.sandbox != "docker":
        print(f"WARNING: sandbox={args.sandbox!r}, not 'docker' — the decision doc "
              f"requires Docker for producing runs. Recording as-is.", file=sys.stderr)

    db_path = Path(args.db)
    conn = db.connect(db_path)
    rec = db.Recorder(conn, base_dir=db_path.parent)
    git_rev = db.current_git_rev() or "nogit"

    cohorts: list[tuple[str, list[dict]]] = []
    for spec in specs:
        label, _, path = spec.partition(":") if ":" in spec else ("", "", spec)
        label = label or Path(path).name
        dataset = (REPO_ROOT / path) if not Path(path).is_absolute() else Path(path)
        vs = _process_dataset(dataset, label, args.sandbox, args.verifier_model,
                              rec, git_rev)
        if vs:
            cohorts.append((label, vs))

    verdicts = [v for _, vs in cohorts for v in vs]
    batch = f"multi@{git_rev[:8]}"
    table = render_table(verdicts)
    verdict_lines = [go_no_go(vs, label) for label, vs in cohorts]
    if len(cohorts) > 1:
        verdict_lines.append(go_no_go(verdicts, "ALL"))
    verdict_line = "\n".join(f"- {ln}" for ln in verdict_lines)
    admitted = [v["seed"] for v in verdicts if v["admitted"]]
    cohort_names = ", ".join(f"{label} ({len(vs)})" for label, vs in cohorts)
    report = (
        f"# Shadow-mode V_stat metric — batch `{batch}`\n\n"
        f"Cohorts: {cohort_names}  ·  Sandbox: `{args.sandbox}`  ·  "
        f"Verifier: `{args.verifier_model}`  ·  DB: `{db_path}` "
        f"(table `shadow_verdicts`)\n\n"
        f"{table}\n\n"
        f"**Admitted (V_dyn gate, VEX DB rows linked):** "
        f"{', '.join(admitted) or 'none'}\n\n"
        f"**Go/no-go:**\n{verdict_line}\n"
    )
    print(report)
    if args.out:
        Path(args.out).write_text(report)
    (db_path.parent / "shadow_metric.json").write_text(json.dumps(
        {"batch": batch, "sandbox": args.sandbox, "verdicts": [
            {k: v.get(k) for k in (
                "cohort", "seed", "cwe", "n_attempts", "admit_attempt",
                "v_dyn_faithful", "admitted", "codeql_app_to_L", "codeql_verdict",
                "would_admit_hard_gate", "stage_fail")}
            for v in verdicts]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
