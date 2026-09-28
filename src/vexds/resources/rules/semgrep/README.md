# Semgrep re-labeler rules (tool-disjoint from the construction V_stat)

These rules implement **check (1)** of paper §6.2 — an independent re-labeler
that re-verifies every admitted sample's structural/reachability claim with an
analyzer **disjoint** from the reference `V_stat`. The construction `V_stat` is
**Bandit** (`src/vexds/verify/stat.py`); these rules are **Semgrep** — a
different engine (OCaml + tree-sitter pattern/dataflow) authored from scratch.

## Disjointness invariant (load-bearing — see §6.6)

- **No shared engine.** Semgrep ≠ Bandit's Python-AST visitor.
- **No shared rules / ids.** These rules are parameterized *only* from the
  seed's `cve.location.fq_call` symbol (e.g. `pickle.loads`). They **never**
  read the seed's `verification.v_stat.bandit_rule` id (B301/B307/B602/…), and
  no Bandit rule id or `bandit.plugins` reference appears anywhere here. A CI
  grep (`vexds relabel direct --check-disjoint`) enforces this.

## The three templates

The driver (`vexds relabel direct`, `src/vexds/relabel/direct.py`) substitutes `__SINK__` (a
`pattern-either` block covering the sink symbol in dotted and bare-name form)
into these templates at run time and pins the exact Semgrep version + hashes
the *substituted* ruleset per sample.

| template | mode | role |
|---|---|---|
| `taint.template.yaml`    | `taint`   | external source → sink flow. Fires ⇒ tainted flow exists. |
| `presence.template.yaml` | search    | is the sink symbol called at all? 0 hits ⇒ `vulnerable_code_not_present`. |
| `deadguard.template.yaml`| search    | sink call dominated by a statically-false `if False:` guard ⇒ `vulnerable_code_not_in_execute_path`. |

## Decision tree (per sample) — as actually implemented

Semgrep taint mode is **flow-insensitive to the `if False:` guard** (verified:
it reports the source→sink flow even when the sink sits in dead code), so the
dead-guard test is evaluated **before** the taint conclusion:

```
presence == 0 ................................. not_affected / vulnerable_code_not_present
else if every presence match is dead-guarded .. not_affected / vulnerable_code_not_in_execute_path
else if taint fires ........................... affected
else (present, live, taint-negative) .......... not_affected / vulnerable_code_cannot_be_controlled_by_adversary
```

This reaches the same postconditions as the reference `V_spec`
(`verify.py` `v_spec`) but by a **different mechanism** (taint dataflow +
presence/dead-guard patterns, not a libcst AST walk). Agreement across the two
mechanisms is what κ certifies.

Import-alias robustness: Semgrep resolves `import pickle as X; X.loads(...)`
back to `pickle.loads(...)` in both taint and search modes, so the
`alias_imports` obfuscator variants are handled by the same single sink pattern
(verified against the frozen v3 `datasets/rq1_run2/` dataset).
