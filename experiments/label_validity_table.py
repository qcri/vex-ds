#!/usr/bin/env python3
r"""Render the label-validity table (PR #7 review A3; reviewer memo item 3).

Makes the label-validity story VISUALLY EXPLICIT instead of leaving reviewers to
discover the caveat in prose: one compact table, one row per justification, with
  justification | construction witness | reference verifier (V_stat) |
  disjoint re-labeler | independence level | unresolved / n
The independence column comes from the authoritative per-verifier-stage map in
`relabel_independence.py`; the per-cell n / unresolved counts come from a
dataset's `pysa_relabel_metrics.json` (or any relabel metrics JSON with the same
`justification_confusion` + `n_*` fields).

Usage:
    python experiments/label_validity_table.py --dataset datasets/rq1_llm_synth_final
    python experiments/label_validity_table.py --dataset datasets/rq1_llm_synth_final --latex
    python experiments/label_validity_table.py --metrics path/to/pysa_relabel_metrics.json --md

Emits Markdown by default; --latex adds a LaTeX `tabular` (tab:label-validity);
--out writes to a file instead of stdout.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "experiments"))

import relabel_independence as ind  # noqa: E402


# Short, cited reference verifier per justification (the V_stat / disjoint tool
# pair the row's independence rests on). Kept terse for a compact table.
_REF_VERIFIER = {
    "affected": "CodeQL (transitive) / Bandit (direct)",
    "component_not_present": "—",
    "vulnerable_code_not_present": "libcst φ (construction)",
    "vulnerable_code_not_in_execute_path": "libcst φ (construction)",
    "vulnerable_code_cannot_be_controlled_by_adversary": "CodeQL / Bandit",
    "inline_mitigations_already_exist": "Ξ_cwe (unimplemented)",
}
_DISJOINT_RELABELER = {
    "affected": "Pysa / Semgrep|OpenGrep taint",
    "component_not_present": "—",
    "vulnerable_code_not_present": "tree-sitter presence scan",
    "vulnerable_code_not_in_execute_path": "tree-sitter dead-guard scan",
    "vulnerable_code_cannot_be_controlled_by_adversary": "Pysa / Semgrep|OpenGrep taint",
    "inline_mitigations_already_exist": "—",
}

# Compact display names for the justification column.
_SHORT = {
    "affected": "affected",
    "component_not_present": "component_not_present",
    "vulnerable_code_not_present": "vuln_code_not_present",
    "vulnerable_code_not_in_execute_path": "vuln_code_not_in_exec_path",
    "vulnerable_code_cannot_be_controlled_by_adversary": "cannot_be_controlled",
    "inline_mitigations_already_exist": "inline_mitigations_exist",
}


def _load_metrics(dataset: Path | None, metrics: Path | None) -> dict:
    if metrics:
        return json.loads(metrics.read_text())
    if dataset:
        for name in ("pysa_relabel_metrics.json", "relabel_metrics.json"):
            p = dataset / name
            if p.exists():
                return json.loads(p.read_text())
    raise SystemExit("no metrics: pass --metrics FILE or --dataset DIR with a "
                     "pysa_relabel_metrics.json / relabel_metrics.json")


def _cell_counts(metrics: dict) -> tuple[dict[str, int], dict[str, int], dict]:
    """(construction n per justification, unresolved per justification, header info).

    Reads the canonical scope's `justification_confusion` (construction ->
    relabel counts) + the affected/teeth counts. Works with both the pysa
    metrics shape (`canonical`) and the run_relabel shape (`tools.<t>.canonical`).
    """
    scope = None
    if "canonical" in metrics:                      # pysa_relabel_metrics.json
        scope = metrics["canonical"]
        header = {"tool": metrics.get("tool"), "tool_version": metrics.get("tool_version")}
    elif "tools" in metrics:                         # run_relabel relabel_metrics.json
        tool = next(iter(metrics["tools"]))
        scope = metrics["tools"][tool]["canonical"]
        header = {"tool": tool, "tool_version": scope.get("tool_version")}
    else:
        raise SystemExit("unrecognized metrics shape (no 'canonical' or 'tools')")

    confusion = scope.get("justification_confusion", {})
    n_per = {j: sum(cell.values()) for j, cell in confusion.items()}
    # affected rows aren't in the not_affected confusion; use teeth n as the
    # affected sample count (teeth-control = known-affected samples).
    teeth = scope.get("teeth_control", {})
    n_per["affected"] = teeth.get("n", 0)
    header.update({
        "scope": scope.get("scope"),
        "n_resolved": scope.get("n_resolved"),
        "n_unresolved_excluded": scope.get("n_unresolved_excluded"),
        "kappa_binary": (scope.get("kappa_binary_status") or {}).get("kappa"),
        "kappa_taint_scope": (scope.get("kappa_binary_taint_scope") or {}).get("kappa"),
        "n_taint_scope": scope.get("n_taint_scope"),
        "teeth": teeth.get("rate_raw"),
    })
    # unresolved is only tracked globally, not per-cell; attribute 0 per row and
    # report the global figure in the caption.
    return n_per, {}, header


def render_markdown(metrics: dict) -> str:
    n_per, _unres, h = _cell_counts(metrics)
    rows = []
    for j in ind.JUSTIFICATION_ORDER:
        meta = ind.JUSTIFICATION_INDEPENDENCE[j]
        n = n_per.get(j, 0)
        rows.append((
            _SHORT[j],
            meta["construction_witness"],
            _REF_VERIFIER[j],
            _DISJOINT_RELABELER[j],
            meta["independence"],
            str(n),
        ))
    head = ["justification", "construction witness", "reference verifier",
            "disjoint re-labeler", "independence", "n"]
    widths = [max(len(head[i]), *(len(r[i]) for r in rows)) for i in range(len(head))]
    def fmt(r):
        return "| " + " | ".join(c.ljust(widths[i]) for i, c in enumerate(r)) + " |"
    sep = "|" + "|".join("-" * (w + 2) for w in widths) + "|"
    lines = [
        f"### Label-validity by justification — {h.get('tool')} {h.get('tool_version') or ''}".rstrip(),
        "",
        fmt(head), sep, *[fmt(r) for r in rows], "",
        f"_Scope: {h.get('scope')}; binary κ={h.get('kappa_binary')} over "
        f"{h.get('n_resolved')} resolved ({h.get('n_unresolved_excluded')} unresolved, "
        f"excluded); teeth-control {h.get('teeth')}. Engine-derived (taint-scope) "
        f"κ={h.get('kappa_taint_scope')} over n={h.get('n_taint_scope')} — the rows "
        f"marked `engine-disjoint`. `structural-disjoint only` rows are "
        f"construction-fidelity re-scans (near-tautological); the `dynamic-only` "
        f"leg (a disjoint V_dyn re-run) is not yet built._",
    ]
    return "\n".join(lines) + "\n"


def render_latex(metrics: dict) -> str:
    n_per, _unres, h = _cell_counts(metrics)
    def esc(s: str) -> str:
        return (s.replace("\\", r"\textbackslash{}").replace("_", r"\_")
                 .replace("&", r"\&").replace("%", r"\%").replace("Ξ", r"$\Xi$")
                 .replace("φ", r"$\phi$").replace("κ", r"$\kappa$").replace("—", "--"))
    body = []
    for j in ind.JUSTIFICATION_ORDER:
        meta = ind.JUSTIFICATION_INDEPENDENCE[j]
        body.append(" & ".join([
            r"\texttt{" + esc(_SHORT[j]) + "}",
            esc(_REF_VERIFIER[j]),
            esc(_DISJOINT_RELABELER[j]),
            esc(meta["independence"]),
            str(n_per.get(j, 0)),
        ]) + r" \\")
    return "\n".join([
        r"% Auto-generated by experiments/label_validity_table.py -- edit the map",
        r"% in experiments/relabel_independence.py, not this table.",
        r"\begin{table}[t]",
        r"\centering\small",
        r"\caption{Label validity by justification: the disjoint re-labeler and "
        r"its independence class. Only \texttt{engine-disjoint} rows exercise a "
        r"different analysis engine ($\kappa_{\text{taint}}=" + str(h.get("kappa_taint_scope"))
        + r"$, $n=" + str(h.get("n_taint_scope")) + r"$); \texttt{structural-disjoint} "
        r"rows are construction-fidelity re-scans; the \texttt{dynamic-only} leg is "
        r"not yet built.}",
        r"\label{tab:label-validity}",
        r"\begin{tabular}{@{}llllr@{}}",
        r"\toprule",
        r"justification & ref.\ verifier & disjoint re-labeler & independence & $n$ \\",
        r"\midrule",
        *body,
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table}",
    ]) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, default=None)
    ap.add_argument("--metrics", type=Path, default=None)
    ap.add_argument("--md", action="store_true", help="Markdown (default)")
    ap.add_argument("--latex", action="store_true", help="also emit LaTeX")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()

    metrics = _load_metrics(args.dataset, args.metrics)
    parts = []
    if args.latex and not args.md:
        parts.append(render_latex(metrics))
    else:
        parts.append(render_markdown(metrics))
        if args.latex:
            parts.append(render_latex(metrics))
    text = "\n".join(parts)
    if args.out:
        args.out.write_text(text)
        print(f"wrote {args.out}")
    else:
        print(text)


if __name__ == "__main__":
    main()
