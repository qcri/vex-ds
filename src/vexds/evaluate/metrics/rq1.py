#!/usr/bin/env python3
"""RQ1 coverage table: aggregate a frozen dataset D into the paper's per-cell
counts + abstract N/j/d. (Formerly table5.py, named for the draft's table
number; renamed so the RQ -> script mapping is discoverable.)

Reads every admitted sample in the dataset, in either layout:
<dataset>/<seed>/<lineage>/sample.json (the lineage layout, current) or
<dataset>/<seed>/vexds-*.json (vexds 0.2), and produces the
per-(status/justification x category) counts, the held-out (Obf) row, and the
disagreement stream size. The kappa column is left null here — it is filled by
the tool-disjoint re-labeler (separate step). Also writes FROZEN.json marking
the dataset as the frozen D for downstream scoring.

Usage:
    vexds report rq1 --dataset datasets/paper10
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
from collections import defaultdict
from pathlib import Path

from vexds.store import db as dbmod
from vexds.store import rejection as rej

# CISA five, in paper order.
JUSTIFS = [
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
]
CATEGORIES = ["deserialization", "taint_style"]


def load_samples(dataset: Path) -> list[dict]:
    """Every sample record in a built dataset, in either layout:
    `<seed>/<store>/<lineage>/sample.json` (store layout, wiki/decisions/
    2026-11-25-separate-stores.md) or `<seed>/vexds-*.json` (vexds 0.2)."""
    out = []
    files = (glob.glob(str(dataset / "*" / "*" / "*" / "sample.json"))
             + glob.glob(str(dataset / "*" / "*.json")))
    for f in sorted(files):
        if os.path.basename(f) in ("metrics.json", "FROZEN.json"):
            continue
        try:
            d = json.load(open(f))
        except (json.JSONDecodeError, OSError):
            continue
        # Only real sample records count. Sibling dirs written by other stages
        # (e.g. RQ2's nat_inputs/*.json, which carry scan/image keys) also match
        # the glob but are not samples; skip anything without a sample_id rather
        # than crash when a downstream experiment has populated the dataset.
        if isinstance(d, dict) and "sample_id" in d:
            out.append(d)
    return out


def _rate(num: int, den: int) -> float:
    return round(num / den, 4) if den else 0.0


def store_counts(dataset: Path) -> dict | None:
    """The paper's sets from `<dataset>/vexds.db` (`programs.store`, `programs.rej_kind`):
    |D| (P_s and P_m), |D_OBF|, |D_rej| per kind, the rejection rate of each stage and
    the pooled one (Jawed, 2026-11-26):
        r_SYNTH = |synth_rejected| / (|synth_rejected| + |P_s|)
        r_MUT   = |mut_rejected| / (|mut_rejected| + |P_m|)
        r_OBF   = (|obf_rejected| + |obf_refused|) / (|D_OBF| + both), also split
        r_rej   = |D_rej| / (|D| + |D_OBF| + |D_rej|)
    None without a DB. A DB written before the stores, or before the rejection kinds
    (a D_rej row without one, the old `refused` store), stops here: run `vexds migrate-stores`."""
    db = dataset / "vexds.db"
    if not db.is_file():
        return None
    conn = dbmod.open_readonly(db)
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(programs)")}
        unset = (conn.execute("SELECT COUNT(*) FROM programs WHERE store IS NULL").fetchone()[0]
                 if "store" in cols else None)
        if unset is None or unset:
            raise SystemExit(f"{db}: built before the stores (programs.store missing or empty); "
                             f"convert it with `vexds migrate-stores`")
        untyped = (conn.execute("SELECT COUNT(*) FROM programs WHERE store NOT IN ('D', 'D_obf', 'D_rej') "
                                "OR (store = 'D_rej' AND rej_kind IS NULL)").fetchone()[0]
                   if "rej_kind" in cols else None)
        if untyped is None or untyped:
            raise SystemExit(f"{db}: D_rej without rejection kinds (programs.rej_kind missing or empty, "
                             f"or a `refused` store); convert it with `vexds migrate-stores`")
        rows = conn.execute("SELECT store, step, rej_kind, COUNT(*) FROM programs "
                            "GROUP BY store, step, rej_kind").fetchall()
    finally:
        conn.close()
    n = defaultdict(int)
    kind = defaultdict(int)
    parents = defaultdict(int)
    for store, step, rej_kind, c in rows:
        n[store] += c
        if store == "D_rej":
            kind[rej_kind] += c
        elif store == "D":
            parents[step] += c
    p_s, p_m = parents["synth"], parents["mutate"]
    obf_rej = kind[rej.OBF_REJECTED] + kind[rej.OBF_REFUSED]
    obf_den = n["D_obf"] + obf_rej
    return {"D": n["D"], "P_s": p_s, "P_m": p_m, "D_obf": n["D_obf"], "D_rej": n["D_rej"],
            "D_rej_by_kind": {k: kind[k] for k in rej.KINDS},
            "r_SYNTH": _rate(kind[rej.SYNTH_REJECTED], kind[rej.SYNTH_REJECTED] + p_s),
            "r_MUT": _rate(kind[rej.MUT_REJECTED], kind[rej.MUT_REJECTED] + p_m),
            "r_OBF": _rate(obf_rej, obf_den),
            "r_OBF_rejected": _rate(kind[rej.OBF_REJECTED], obf_den),
            "r_OBF_refused": _rate(kind[rej.OBF_REFUSED], obf_den),
            "r_rej": _rate(n["D_rej"], n["D"] + n["D_obf"] + n["D_rej"])}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True, type=Path)
    args = ap.parse_args(argv)

    samples = load_samples(args.dataset)
    # cell[(category, rowkey)] = count, where rowkey is 'affected',
    # a justification, or 'held_out'.
    cell = defaultdict(lambda: defaultdict(int))
    disagreements = 0
    justifs_seen = set()
    models = set()
    prompt_ids = set()
    id_digest = hashlib.sha256()

    for s in sorted(samples, key=lambda d: d["sample_id"]):
        id_digest.update(s["sample_id"].encode())
        prov = s.get("provenance", {})
        st = s["vex"]["statements"][0]
        cat = s["seed"]["category"] if "category" in s.get("seed", {}) else None
        # category isn't stored on the sample seed block; derive from seed.cve? fall back:
        cat = cat or _category_from_sample(s)
        status = st["status"]
        just = st.get("justification")
        held = prov.get("held_out", False)
        # Two shapes: the nested per-target `synth` map (current) and the flat
        # synth_model / synth_prompt_id the first committed datasets carry.
        entries = list((prov.get("synth") or {}).values()) or [
            {"model": prov.get("synth_model"), "prompt_id": prov.get("synth_prompt_id")}]
        for entry in entries:
            models.add(entry.get("model"))
            prompt_ids.add(entry.get("prompt_id"))
        # A disagreement sample carries no admitted label: status is
        # under_investigation and provenance.disagreement lists the dissenting
        # oracle(s). These are the same condition, so count once (an earlier
        # version incremented on both and double-counted).
        if status == "under_investigation":
            disagreements += 1
            continue
        if held:
            cell[cat]["held_out"] += 1
        elif status == "affected":
            cell[cat]["affected"] += 1
        elif status == "not_affected" and just:
            cell[cat][just] += 1
            justifs_seen.add(just)

    n_total = len(samples)
    sets = store_counts(args.dataset)   # first: an unmigrated DB stops here, naming migrate-stores
    # ---- kappa from the tool-disjoint re-labeler(s) (if run) -----------------
    # Kept as a SEPARATE, optional read step so table5's core output never
    # depends on the re-labeler having run. Records EVERY tool present in
    # relabel_metrics.json (semgrep, codeql, ...) plus the inter-tool kappa, so
    # FROZEN.json tells the full label-validity story rather than one engine's.
    kappa_str = "<pending re-labeler>"
    kappa_obj = None
    # Only the dataset-local re-labeler output is read (there is no global
    # fallback), so another dataset's κ is never stamped here.
    metrics_path = args.dataset / "relabel_metrics.json"
    if metrics_path.exists():
        try:
            rm = json.loads(metrics_path.read_text())
            tools = rm.get("tools", {})
            if tools:
                per_tool = {}
                for tname, td in tools.items():
                    can = td["canonical"]
                    per_tool[tname] = {
                        "tool_version": can.get("tool_version"),
                        "ruleset_hash": can.get("ruleset_hash"),
                        "binary": can["kappa_binary_status"],
                        "justification": can["kappa_justification_3cat"],
                        "teeth_control": can["teeth_control"],
                    }
                kappa_obj = {"per_tool": per_tool,
                             "inter_tool_agreement": rm.get("inter_tool_agreement")}
                parts = [f"{t} bin={per_tool[t]['binary']['kappa']}/just="
                         f"{per_tool[t]['justification']['kappa']}" for t in per_tool]
                if rm.get("inter_tool_agreement"):
                    parts.append(f"inter-tool={rm['inter_tool_agreement']['kappa']}")
                kappa_str = "; ".join(parts)
        except Exception:  # noqa: BLE001
            pass

    # ---- render Table 5 ----
    rows = ["affected"] + JUSTIFS + ["held_out"]
    colw = 52
    print(f"\nTable 5 — dataset {args.dataset}  (N={n_total} samples)\n")
    header = f"{'status / justification':{colw}} {'deser.':>7} {'taint':>7} {'total':>7}"
    print(header); print("-" * len(header))
    for r in rows:
        d = cell["deserialization"].get(r, 0)
        t = cell["taint_style"].get(r, 0)
        label = r if r in ("affected", "held_out") else "  " + r
        print(f"{label:{colw}} {d:>7} {t:>7} {d+t:>7}")
    print("-" * len(header))
    print(f"{'D_disagree (under_investigation)':{colw}} {'':>7} {'':>7} {disagreements:>7}")
    print(f"\nabstract:  N={n_total}  j={len(justifs_seen)}  "
          f"d={round(disagreements/n_total*100,2) if n_total else 0}%  kappa={kappa_str}")
    if sets is not None:
        by_kind = ", ".join(f"{k} {v}" for k, v in sets["D_rej_by_kind"].items())
        print(f"sets:      |D|={sets['D']} (P_s {sets['P_s']}, P_m {sets['P_m']})  "
              f"|D_OBF|={sets['D_obf']}  |D_rej|={sets['D_rej']} ({by_kind})")
        print(f"rates:     r_SYNTH={sets['r_SYNTH']}  r_MUT={sets['r_MUT']}  r_OBF={sets['r_OBF']} "
              f"(rejected {sets['r_OBF_rejected']}, refused {sets['r_OBF_refused']})  "
              f"r_rej={sets['r_rej']} (pooled)")

    # ---- freeze marker ----
    frozen = {
        "dataset": str(args.dataset),
        "n_samples": n_total,
        "j_distinct_justifications": len(justifs_seen),
        "justifications_present": sorted(justifs_seen),
        "disagreements": disagreements,
        "disagreement_rate_pct": round(disagreements / n_total * 100, 4) if n_total else 0,
        "synth_models": sorted(m for m in models if m),
        "synth_prompt_ids": sorted(p for p in prompt_ids if p),
        "table5_cells": {c: dict(cell[c]) for c in CATEGORIES},
        "sample_id_sha256": id_digest.hexdigest(),
        "kappa": kappa_obj,
        "sets": sets,
        "frozen": True,
        "note": "Frozen D for RQ2/RQ3/RQ4 scoring. Synth is stochastic; do not "
                "regenerate. " + (
                    "kappa filled from experiments/relabel_metrics.json."
                    if kappa_obj else
                    "kappa column pending tool-disjoint re-labeler."),
    }
    (args.dataset / "FROZEN.json").write_text(json.dumps(frozen, indent=2))
    print(f"\nwrote {args.dataset/'FROZEN.json'}  (sample_id sha256 "
          f"{frozen['sample_id_sha256'][:16]}…)")


def _category_from_sample(s: dict) -> str:
    """Derive category from the CWE when not stored on the sample."""
    cwes = s.get("seed", {}).get("cve", {}).get("cwe", [])
    return "deserialization" if any(c in ("CWE-502", "CWE-915") for c in cwes) else "taint_style"


if __name__ == "__main__":
    main()
