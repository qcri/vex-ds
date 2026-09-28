#!/usr/bin/env python3
"""Per-seed breakdown of the Pysa transitive re-labeler run (reads the DB).

Reads the `relabels` rows for the current pysa ruleset_hash (from
pysa_relabel_metrics.json) and prints a per-seed table: teeth (affected ->
affected), mutation agreement, unresolved, and the confusion vs construction.
"""
from __future__ import annotations
import json
import sqlite3
import argparse
from pathlib import Path

FIDELITY_CELLS = {"vulnerable_code_not_present", "vulnerable_code_not_in_execute_path"}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("dataset", type=Path, help="dataset dir holding vexds.db + pysa_relabel_metrics.json")
    dataset = ap.parse_args(argv).dataset
    metrics = json.loads((dataset / "pysa_relabel_metrics.json").read_text())
    rh = metrics["ruleset_hash"]
    tv = metrics["tool_version"]

    conn = sqlite3.connect(str(dataset / "vexds.db"))
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        """SELECT r.construction_status cs, r.construction_justification cj,
                  r.relabel_status rs, r.relabel_justification rj, r.is_teeth_control teeth,
                  s.held_out, ru.seed_id
           FROM relabels r
           JOIN samples s ON r.sample_id = s.sample_id
           JOIN programs p ON r.program_id = p.program_id
           JOIN runs ru ON p.run_id = ru.run_id
           WHERE r.tool='pysa' AND r.tool_version=? AND r.ruleset_hash=?
           ORDER BY ru.seed_id, s.held_out""",
        (tv, rh),
    ).fetchall()

    print(f"# Pysa transitive re-labeler -- per-seed breakdown")
    print(f"tool_version={tv}  ruleset={rh}  rows={len(rows)}\n")

    seeds = {}
    for r in rows:
        s = seeds.setdefault(r["seed_id"], {"n": 0, "teeth_ok": 0, "teeth_n": 0,
                                            "agree": 0, "unresolved": 0, "aff": 0, "na": 0,
                                            "disagree": []})
        s["n"] += 1
        if r["rs"] == "unresolved":
            s["unresolved"] += 1
            continue
        if r["cs"] == "affected":
            s["aff"] += 1
            s["teeth_n"] += 1
            if r["rs"] == "affected":
                s["teeth_ok"] += 1
        else:
            s["na"] += 1
        if r["cs"] == r["rs"]:
            s["agree"] += 1
        else:
            s["disagree"].append(f"{r['cs']}->{r['rs']}({r['cj'] or ''}{'/held' if r['held_out'] else ''})")

    hdr = f"{'seed':44s} {'n':>3} {'teeth':>6} {'agree':>7} {'unres':>5}"
    print(hdr); print("-" * len(hdr))
    tot = {"n": 0, "agree": 0, "unresolved": 0, "resolved": 0, "teeth_ok": 0, "teeth_n": 0}
    for sid in sorted(seeds):
        s = seeds[sid]
        resolved = s["n"] - s["unresolved"]
        teeth = f"{s['teeth_ok']}/{s['teeth_n']}" if s["teeth_n"] else "-"
        ag = f"{s['agree']}/{resolved}" if resolved else "-"
        print(f"{sid:44s} {s['n']:>3} {teeth:>6} {ag:>7} {s['unresolved']:>5}")
        if s["disagree"]:
            print(f"      disagreements: {', '.join(s['disagree'])}")
        tot["n"] += s["n"]; tot["agree"] += s["agree"]; tot["unresolved"] += s["unresolved"]
        tot["resolved"] += resolved; tot["teeth_ok"] += s["teeth_ok"]; tot["teeth_n"] += s["teeth_n"]

    print("-" * len(hdr))
    print(f"{'TOTAL':44s} {tot['n']:>3} {tot['teeth_ok']}/{tot['teeth_n']:>3} "
          f"{tot['agree']}/{tot['resolved']:>3} {tot['unresolved']:>5}")
    print()

    for scope in ("canonical", "canonical_plus_held_out"):
        m = metrics[scope]
        b = m["kappa_binary_status"]; j = m["kappa_justification_3cat"]; t = m["teeth_control"]
        print(f"[{m['scope']}] binary kappa={b.get('kappa')} ({b.get('band')}) "
              f"p_o={b.get('p_o_raw')} Wilson95={b.get('p_o_wilson95')}")
        print(f"    justification-3cat kappa={j.get('kappa')} ({j.get('band')}) p_o={j.get('p_o_raw')}")
        print(f"    teeth={t.get('rate_raw')} healthy={t.get('healthy')} | "
              f"n={m['n_evaluated']} resolved={m['n_resolved']} unresolved_excluded={m['n_unresolved_excluded']}")
        # Independence scoping (review A3 / paper Sec 6.2 RQ1 point (i)): the
        # engine-derived cells vs the structural construction-fidelity cells.
        ts = m.get("kappa_binary_taint_scope")
        if ts is not None:
            print(f"    taint-scope binary kappa={ts.get('kappa')} ({ts.get('band')}) "
                  f"over n={m.get('n_taint_scope')} (teeth + cannot_be_controlled rows "
                  f"-- the engine-derived cells)")
        conf = m.get("justification_confusion") or {}
        if conf:
            print("    justification confusion (construction -> relabel):")
            for cj in sorted(conf):
                kind = "structural fidelity" if cj in FIDELITY_CELLS else "taint-derived"
                for rj in sorted(conf[cj]):
                    mark = "" if cj == rj else "   <-- DISAGREE"
                    print(f"      {cj or '-':50s} -> {rj or '-':50s} {conf[cj][rj]:>3}  [{kind}]{mark}")


if __name__ == "__main__":
    main()
