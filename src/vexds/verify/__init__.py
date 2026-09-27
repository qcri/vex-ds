"""The verification oracle V = V_dyn /\\ V_stat /\\ V_spec.

This module provides ONE valid instantiation of each abstract
verifier role defined in paper §2.4. Each V_* implements an
evidential contract; the technique used here is a deliberate choice,
not a requirement of the formalism. Alternative instantiations
(symbolic execution, abstract interpretation, interactive proof for
V_dyn; CodeQL/Joern for V_stat; typed-AST analyses for V_spec) would
satisfy the same contracts and could be swapped in without changing
the rest of the pipeline.

Reference-implementation instantiations:

V_dyn (exploitability)  -- PoC execution: launch P in the sandbox,
                           fire pi at it, observe the seed-declared
                           canonical side-effect under coverage.py
                           instrumentation. The side-effect, not raw
                           location reach, is the verdict criterion
                           (reach via coverage instrumentation is
                           unsound when safer wrappers internally
                           invoke the same underlying function).
                           Emits witnesses with kind="execution_trace".
V_stat (reachability)   -- Bandit configured with the seed's declared
                           rule id. Bandit is a presence detector, not
                           a true reachability analyzer; we treat the
                           alert polarity per justification (some
                           justifications leave the call site in the
                           AST and an alert is expected).
V_spec (structural)     -- libcst-based AST walks that verify the
                           justification-specific structural property
                           from paper Table 1.
                           Emits witnesses with kind="static_analysis_evidence".

Layout: spec.py (V_spec), stat.py (V_stat), dyn.py (V_dyn), gate.py (verify()),
boundary.py (the CodeQL c.loc boundary query). Private helpers are imported
from their submodule directly.
"""

from __future__ import annotations

from vexds.verify.spec import (
    VSpecResult,
    dotted_expr,
    load_xi_cwe,
    manifest_mentions,
    resolve_wrapper_file,
    sanitizers_for,
    v_spec,
)
from vexds.verify.stat import (
    VStatResult,
    v_stat,
)
from vexds.verify.dyn import (
    VDynResult,
    load_poc_body,
    v_dyn,
)
from vexds.verify.gate import (
    VerdictBreakdown,
    verify,
)
from vexds.spec.models import VexJustification

__all__ = [
    "VSpecResult",
    "dotted_expr",
    "load_xi_cwe",
    "manifest_mentions",
    "resolve_wrapper_file",
    "sanitizers_for",
    "v_spec",
    "VStatResult",
    "v_stat",
    "VDynResult",
    "load_poc_body",
    "v_dyn",
    "VerdictBreakdown",
    "verify",
    "VexJustification",
]
