#!/usr/bin/env python3
"""The fixed-release audit's RQ (#186): per seed, the fixed release, the outcome and its
evidence, and the counts.

Reads the JSON that `vexds audit fixed` wrote for each part of a build (one outcome per
seed: `blocked`, `effect_persists`, or no verdict with its cause, among them
`affected_run_failed` (the app fails the harmless input on the affected image), `no_reading`
(a container gave nothing, `no_reading_image` says which, or the PoC may have made the fixed
image's effect itself), `program_broken`
(it fails on the fixed image) and `effect_not_reproduced` (the attack showed no effect on
the affected image in the same audit run)) and calls no LLM, analyzer
or Docker. Replaces the fixed-run half of `paper-figs-tmp/count_vstat_fixed.py`, which
counted the build's own fixed-run state (`metrics.json` `fixed_run`) outside `vexds`.

    vexds report fixed-audit --out results/fixed-audit \\
        --part synthetic-direct=results/audit/synthetic-direct.json \\
        --part synthetic-transitive=results/audit/synthetic-transitive.json \\
        --part realworld-direct=results/audit/realworld-direct.json \\
        --part realworld-transitive=results/audit/realworld-transitive.json

Writes, into --out:
  fixed-audit.csv    one row per seed: kind, seed, fixed release, outcome or cause, where
                     the audit stopped, flags, and the evidence (both harmless readings,
                     the answers compared, Exploit on the affected image, and Eff, Recv,
                     Pass(api_c) and Client of the attack on the fixed image)
  fixed-audit.json   the rows and every count: overall and per kind, outcomes, causes of
                     no verdict, flags
and prints the counts. A seed in two parts counts in each (the kinds differ).
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

from vexds.verify.audit import CAUSES, OUTCOMES

COLUMNS = ["kind", "seed_id", "sample_id", "affected_version", "fixed_install", "outcome", "cause",
           "no_reading_image", "stopped_at", "flags", "affected_harmless", "fixed_harmless", "fixed_not_ok",
           "fixed_statuses", "same_answer", "admission_answer", "affected_answer", "fixed_answer",
           "affected_exploit", "eff", "recv", "api_c_executed", "client", "detail"]


def _harmless(h: dict) -> str:
    """Ok on the harmless input: `ok`, `not ok`, or `not measured (why)`."""
    if not h or h.get("ok") is None:
        return "not measured" + (f" ({h['reason']})" if h and h.get("reason") else "")
    return "ok" if h["ok"] else "not ok"


def _blank(att: dict, key: str):
    return "" if not att.get("ran") or att.get(key) is None else att[key]


def csv_row(kind: str, r: dict) -> dict:
    ev = r.get("evidence") or {}
    aff, fx, att = ev.get("affected_harmless") or {}, ev.get("fixed_harmless") or {}, ev.get("attack") or {}
    aatt = ev.get("affected_attack") or {}
    return {
        "kind": kind, "seed_id": r["seed_id"], "sample_id": r.get("sample_id"),
        "affected_version": r.get("affected_version"), "fixed_install": r.get("fixed_install") or "",
        "outcome": r.get("outcome") or "", "cause": r.get("cause") or ("error" if r.get("error") else ""),
        "no_reading_image": r.get("no_reading_image") or "",
        "stopped_at": r.get("stopped_at") or "", "flags": " ".join(r.get("flags") or []),
        "affected_harmless": _harmless(aff), "fixed_harmless": _harmless(fx),
        "fixed_not_ok": fx.get("reason") or "" if fx.get("ok") is not None else "",
        "fixed_statuses": " ".join(str(s) for s in fx.get("statuses") or []),
        "same_answer": "" if ev.get("same_answer") is None else ev["same_answer"],
        "admission_answer": (ev.get("admission_answer") or "")[:200],
        "affected_answer": (aff.get("answer") or "")[:200], "fixed_answer": (fx.get("answer") or "")[:200],
        "affected_exploit": "" if not aatt.get("ran") else aatt.get("exploit"),
        "eff": _blank(att, "eff"), "recv": _blank(att, "recv"),
        "api_c_executed": _blank(att, "api_c_executed"), "client": _blank(att, "client"),
        "detail": (r.get("error") or ev.get("fixed_image_error") or ev.get("affected_container_error")
                   or ev.get("fixed_container_error")
                   or "; ".join(f"{k}: {v}" for k, v in (att.get("not_measured") or {}).items())
                   or (aatt.get("exploit_failure") if r.get("cause") == "effect_not_reproduced" else None)
                   or ""),
    }


def _made_before_the_chain_trace(r: dict) -> bool:
    """An audit row written by #188's audit (probe readings: `measured`/`handled`)."""
    h = (r.get("evidence") or {}).get("affected_harmless") or {}
    return "measured" in h and "ok" not in h


def counts(rows: list[dict]) -> dict:
    """Seeds, outcomes (every one, zero included), causes of no verdict, flags, errors."""
    ok = [r for r in rows if not r.get("error")]
    out = Counter(r.get("outcome") for r in ok if r.get("outcome"))
    cause = Counter(r.get("cause") for r in ok if r.get("cause"))
    return {"seeds": len(rows), "with_verdict": sum(out.values()),
            "outcomes": {o: out.get(o, 0) for o in OUTCOMES},
            "no_verdict": {c: cause.get(c, 0) for c in CAUSES},
            "flags": dict(sorted(Counter(f for r in ok for f in r.get("flags") or []).items())),
            "errors": len(rows) - len(ok)}


def report(parts: list[tuple[str, Path]]) -> dict:
    rows = []
    for kind, path in parts:
        data = json.loads(Path(path).read_text())
        if any(_made_before_the_chain_trace(r) for r in data.get("rows") or []):
            raise SystemExit(f"{path}: written by the audit before V_dyn's chain trace; built "
                             "before the chain trace: rerun `vexds audit fixed` with this version")
        rows += [{"kind": kind, **r} for r in data.get("rows") or []]
    kinds = list(dict.fromkeys(k for k, _ in parts))
    return {"rows": rows, "counts": counts(rows),
            "by_kind": {k: counts([r for r in rows if r["kind"] == k]) for k in kinds}}


def summary_lines(rep: dict) -> list[str]:
    def line(name, c):
        outs = ", ".join(f"{k} {v}" for k, v in c["outcomes"].items())
        none = ", ".join(f"{k} {v}" for k, v in c["no_verdict"].items() if v)
        return (f"{name}: {c['seeds']} seeds, {c['with_verdict']} with a verdict ({outs})"
                + (f"; no verdict: {none}" if none else "")
                + (f"; errors {c['errors']}" if c["errors"] else ""))
    return [line("all", rep["counts"])] + [line(k, c) for k, c in rep["by_kind"].items()]


def _part(text: str) -> tuple[str, Path]:
    kind, sep, path = text.partition("=")
    if not sep or not kind or not path:
        raise argparse.ArgumentTypeError(f"--part wants KIND=AUDIT_JSON, got {text!r}")
    return kind, Path(path)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--part", type=_part, action="append", required=True, metavar="KIND=AUDIT_JSON",
                    help="a `vexds audit fixed` output and the kind of its build part (repeatable)")
    ap.add_argument("--out", type=Path, required=True, help="the folder to write into")
    a = ap.parse_args(argv)
    rep = report(a.part)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "fixed-audit.json").write_text(json.dumps(rep, indent=1, default=str))
    with (a.out / "fixed-audit.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS)
        w.writeheader()
        for r in rep["rows"]:
            w.writerow(csv_row(r["kind"], r))
    for ln in summary_lines(rep):
        print(ln)
    print(f"-> {a.out / 'fixed-audit.csv'}, {a.out / 'fixed-audit.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
