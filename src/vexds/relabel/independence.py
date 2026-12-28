#!/usr/bin/env python3
r"""Authoritative per-verifier-stage independence map for the re-labeler.

ONE source of truth for "which tool re-checks which label, and how independent
is that re-check". The construction oracle is V = V_spec /\ V_stat /\ V_dyn.
The tool-disjoint re-labeler (the label-validity check) re-derives each admitted
LABEL with a tool DISJOINT from the one that STAGE used at construction -- so the
re-verdict is not just the construction tool agreeing with itself.

This module states, per verifier stage, the construction tool vs. the disjoint
re-labeler tool; and per justification, which stage is decisive and how strong
the resulting independence is. `label_validity_table.py` renders it (Markdown +
LaTeX) against a dataset's real kappa numbers; `wiki/raw/v3-docs/RELABELER-TOOLS.md` is the
prose. Keep the three in sync by editing HERE only.

Independence classes (the memo's vocabulary):
  * engine-disjoint        -- a genuinely different analysis ENGINE reproduces
                              the label (Pysa vs CodeQL; Semgrep/OpenGrep vs
                              Bandit). The strong claim.
  * structural-disjoint    -- a different STRUCTURAL parser (stdlib `ast` vs the
                              construction's libcst) re-scans the mutated site.
                              Near-tautological with the mutation: it proves the
                              construction did what it said, NOT that an
                              independent engine agrees (PR #7 review A3).
  * dynamic-only           -- only an independent EXECUTION could re-confirm it;
                              no disjoint dynamic re-run exists yet, so this leg
                              is a scoped GAP, not a discharged check.
  * unpopulated            -- no samples occupy this cell in the shipped corpus.
"""

from __future__ import annotations

ENGINE_DISJOINT = "engine-disjoint"
STRUCTURAL_DISJOINT = "structural-disjoint only"
DYNAMIC_ONLY = "dynamic-only"
UNPOPULATED = "unpopulated"

# Order the table rows follow (paper Table order + FROZEN.json order).
JUSTIFICATION_ORDER = [
    "affected",
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
]


# Per verifier STAGE: the construction tool and its disjoint re-labeler tool.
# `implemented` = whether the disjoint leg actually runs today.
VERIFIER_STAGES = {
    "V_spec": {
        "property": "structural postcondition phi (call present / dead-guarded / constant-arg)",
        "construction_tool": "libcst (concrete syntax tree)",
        "disjoint_relabeler": "tree-sitter-python (independent grammar; structural_scan.py)",
        "fallback": "Python stdlib `ast` (corpus-verified identical; used if the wheel is absent)",
        "independence": STRUCTURAL_DISJOINT,
        "implemented": True,
    },
    "V_stat_direct": {
        "property": "static taint reachability (direct 1=2 cohort)",
        "construction_tool": "CodeQL (c.loc-boundary sink) + Pysa since #78; Bandit for the "
                             "pyyaml CLI fixtures; Semgrep sink presence before #78",
        "disjoint_relabeler": "Semgrep taint mode, or OpenGrep (--tool opengrep); refused on "
                              "samples Semgrep built (before #78)",
        "stronger_option": "OpenGrep -- maintained LGPL-2.1 Semgrep fork, restored "
                           "interprocedural taint; same engine family so refused on "
                           "semgrep-constructed samples",
        "independence": ENGINE_DISJOINT,
        "implemented": True,
    },
    "V_stat_transitive": {
        "property": "interprocedural static taint app -> M -> L.c.loc (transitive cohort)",
        "construction_tool": "CodeQL (c.loc-boundary query); + Pysa since #78",
        "disjoint_relabeler": "Pysa (Pyre taint engine), for samples built before #78 only: "
                              "run_tool refuses it on a codeql+pysa verdict, and Semgrep CE "
                              "cannot trace cross-file taint, so later samples have no "
                              "disjoint static re-labeler yet",
        "stronger_option": "OpenTaint (Apache-2.0 cross-file dataflow) as a second observer",
        "independence": ENGINE_DISJOINT,
        "implemented": True,
    },
    "V_dyn": {
        "property": "dynamic exploitability (the chain api_c -> F_c -> H_c -> effect, in time order)",
        "construction_tool": "stdlib chain tracer + effect channels outside P (Docker sandbox)",
        "disjoint_relabeler": "(none yet)",
        "stronger_option": "independent re-run: sys.settrace line tracer OR OS-level "
                           "side-effect observer (file/proc audit), disjoint from the chain tracer",
        "independence": DYNAMIC_ONLY,
        "implemented": False,
    },
}


# Per justification: which verifier stage the LABEL rests on, and therefore the
# independence class of its re-check. `stages` lists the decisive stage key(s)
# in VERIFIER_STAGES; the FIRST determines the row's independence class.
JUSTIFICATION_INDEPENDENCE = {
    "affected": {
        "construction_witness": "V_dyn side-effect + V_stat taint reach to L.c.loc",
        "stages": ["V_stat_transitive", "V_dyn"],
        "independence": ENGINE_DISJOINT,
        "note": "static-taint disjoint (Pysa/Semgrep); no disjoint DYNAMIC re-run "
                "-- the dynamic leg rides on construction V_dyn only.",
    },
    "component_not_present": {
        "construction_witness": "the manifest declares the component; the mutant's image "
                                "does not install it",
        "stages": ["V_spec"],
        "independence": UNPOPULATED,
        "note": "0 samples in the committed datasets (paper10*, built before CNP had "
                "its own image); built since #57 (`uninstall_from_image`, checked by "
                "`component_absent`).",
    },
    "vulnerable_code_not_present": {
        "construction_witness": "Mut makes the fix's functions dummies in the installed "
                                "library; V_spec confirms them there",
        "stages": ["V_spec"],
        "independence": STRUCTURAL_DISJOINT,
        "note": "ast re-scan of the rewritten library files agreeing with the libcst "
                "mutation -- construction-fidelity, near-tautological.",
    },
    "vulnerable_code_not_in_execute_path": {
        "construction_witness": "Mut dead-guards the call (`if False:`); V_spec confirms dead",
        "stages": ["V_spec"],
        "independence": STRUCTURAL_DISJOINT,
        "note": "ast dead-guard re-scan; tested BEFORE taint (taint is flow-insensitive "
                "to `if False:`).",
    },
    "vulnerable_code_cannot_be_controlled_by_adversary": {
        "construction_witness": "Mut constant-ifies the tainted arg; V_stat sees no taint + V_dyn no effect",
        "stages": ["V_stat_transitive", "V_stat_direct"],
        "independence": ENGINE_DISJOINT,
        "note": "disjoint taint engine confirms absence of a controllable flow "
                "(engine-derived, counted in kappa_binary_taint_scope).",
    },
    "inline_mitigations_already_exist": {
        "construction_witness": "a CWE-specific sanitizer (Xi_cwe / San_cwe) neutralizes the flow",
        "stages": ["V_stat_transitive"],
        "independence": UNPOPULATED,
        "note": "0 samples: the transformer (`insert_sanitizer`, xi_cwe.yaml) is built, "
                "but IMAE is open on #68 and no paper seed declares it.",
    },
}


def independence_of(justification: str) -> str:
    return JUSTIFICATION_INDEPENDENCE.get(justification, {}).get("independence", UNPOPULATED)


def engine_disjoint_justifications() -> list[str]:
    """The cells whose re-check exercises a disjoint ENGINE (the strong claim)."""
    return [j for j in JUSTIFICATION_ORDER if independence_of(j) == ENGINE_DISJOINT]


if __name__ == "__main__":
    # Human-readable dump of the map (sanity check / quick reference).
    import json
    print(json.dumps({
        "verifier_stages": VERIFIER_STAGES,
        "justification_independence": JUSTIFICATION_INDEPENDENCE,
    }, indent=2))
