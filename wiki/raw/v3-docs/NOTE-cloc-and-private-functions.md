# Note: `c.loc`, the "1 = 2" assumption, and the private-vulnerable-function gap

Branch: `jkhelif/faithful-verifiers`. Companion to `FAITHFUL_VERIFIERS.md`.
This note pins down one thing precisely: **what the paper defines for verification,
and where our branch goes beyond it.**

---

## 1. What `c.loc` is in the paper — a SINGLE symbol

Table 1 (Notation): `c.loc` = **"Vulnerability location (API symbol in L)."**

That is *one* symbol: the API symbol in the vulnerable library `L` where the
vulnerability lives. In a seed it is exactly `cve.location.fq_call`.

The paper **assumes** this one symbol is simultaneously:
- **what the consumer `P` calls**, and
- **the vulnerable function itself**.

i.e. "the API P invokes" **=** "the vulnerable function." We call this the
**1 = 2 assumption**. The paper never separates the two; there is only `c.loc`.

## 2. What the paper does for verification when 1 = 2

All three verifiers target the **same single `c.loc`** (paper §2.4; admission
rule `admit ⟺ V_dyn ∧ V_stat ∧ V_spec`, each on the same `c.loc`):

| verifier | role (paper) | what it checks against `c.loc` | reference instantiation |
|---|---|---|---|
| **V_spec** | structural | `P`'s syntactic **call** to `c.loc` carries the justification's postcondition (Table 2: dead-guard / const-arg / removed) | libcst AST traversal of `P` |
| **V_stat** | reachability | `c.loc` is **reachable** from `P`'s entry points along a feasible control- and data-flow path | *intended:* call-graph / taint reachability. *reference:* Bandit — which the paper openly calls "a presence detector, not a reachability analyzer" |
| **V_dyn** | exploitability | adversary input **drives control to `c.loc`** and triggers its effect (for `not_affected`: program runs but the effect does not fire) | PoC under `coverage.py`, observe a canonical side-effect |

So in the paper: **one symbol, three checks, all pointed at it.** When 1 = 2 there
is nothing extra to decide — static verifiers check the *call* to `c.loc`, V_dyn
checks `c.loc` *executed*.

## 3. THE GAP — the paper does NOT cover a *private* vulnerable function

The paper assumes `c.loc` is a **public API symbol** a consumer can call directly.

It is **silent** on the case where the CVE's vulnerable function is
**private / internal** — underscore-prefixed, nested, not exported, or reachable
only through a public entry point (e.g. `pandasai`'s `CodeManager._execute_code`).
There, a consumer **cannot** call the vulnerable function directly; it can only
call a **public entry point `E`** that internally reaches it. So:

- "what P calls" = public entry `E`
- "the vulnerable function" = private internal `V`
- **`E` ≠ `V`  → 1 ≠ 2**, a situation the paper does not define.

An "API that is not exported" is a contradiction — an *API* is the exported
surface. So when the vulnerable function is not exported, the paper's single
public `c.loc` no longer exists as one symbol. **This is a genuine gap.**

## 4. What WE added on this branch (beyond the reference implementation)

1. **Re-anchored `c.loc`** from the raw *primitive* (e.g. `yaml.load`, a stdlib/
   transitive-dep function the app re-implemented) to the **CVE'd library's own
   API** — which is what the paper *already* defines `c.loc` to be (§Labeled
   sample, p3: "the vulnerable code lives in the external dependency … NOT in P's
   own code"). The pre-branch seeds violated this by putting the primitive in P.

2. **`VDynSpec.library_reach_file` / `library_reach_function`** *(new fields)* —
   the runtime target for V_dyn's library-reach check (`library_function_reached`).
   - **When 1 = 2** (public vuln fn, e.g. docling `load_from_yaml`):
     `library_reach` **= `c.loc`** — the *same* symbol, just checked *dynamically*
     (did it run) instead of *statically* (is it called). Redundant-but-explicit.
   - **When 1 ≠ 2** (private vuln fn, e.g. pandasai `_execute_code`):
     `fq_call` = public entry `E`; `library_reach_function` = internal `V`.
     **This split is our extension — it is NOT in the paper.**

3. **`VDynSpec.require_library_reach`** *(new gate)* — when `true`, the `affected`
   verdict is `side_effect AND library_function_reached` (the exploit must have
   gone *through* the real CVE'd library code, not a re-implemented sink in P).
   Default `false` reproduces the paper's V_dyn (`ok = side_effect`) byte-for-byte.

4. **`VStatSpec.engine: codeql`** *(new)* — a taint/reachability V_stat via the
   re-labeler's `RelabelTaint.ql`. This is the paper's **intended** V_stat
   (call-graph/taint reachability); Bandit was the admitted proxy. Additive;
   `bandit` / `semgrep` engines unchanged.

## 5. Open policy choice

- **(a) Stay strictly paper-faithful:** only seed CVEs whose vulnerable function
  is a **public API** (1 = 2 always). No paper extension needed. *Docling
  qualifies* (`DoclingDocument.load_from_yaml` is public).
- **(b) Extend to private vulnerable functions** (1 ≠ 2: `fq_call` = public entry,
  `library_reach` = internal fn) and **state in the paper that this goes beyond
  the single-`c.loc` model.** Needed for `pandasai` / `bentoml`-style deep sinks.

For the docling pilot this is moot — it is 1 = 2, and `library_reach` should be
collapsed to `c.loc` (`load_from_yaml`) so the pilot stays strictly one-symbol.
