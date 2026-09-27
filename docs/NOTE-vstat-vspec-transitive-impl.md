# Note — V_stat / V_spec now see a sink 1+ hops down the dep graph (implementation)

Implements [HANDOFF-vstat-vspec-transitive.md](HANDOFF-vstat-vspec-transitive.md).
Companion recon: [FINDINGS-transitive-real-apps.md](FINDINGS-transitive-real-apps.md).

**TL;DR.** For a transitive app (`P → M → L`, where `app.py` calls `M`'s wrapper
and `M` is what actually calls the CVE'd `L.c.loc`), V_spec and V_stat used to
return zero because both key on `c.loc` appearing in `app.py`. They now follow the
sink across package boundaries — V_spec via a **libcst `reach_via` alias** (Option
A) and V_stat via a **CodeQL DB built over the whole install closure** (Option B) —
and the composite gate gains a **transitive admission profile** so a
provably-exploitable transitive app is no longer vetoed. The two oracles stay
**method-disjoint** (libcst-alias vs CodeQL-taint), so the `∧` admission keeps its
independence. All behaviour is gated on two defaulted seed fields, so every
direct-dep (1=2) seed is byte-identical.

---

## What changed (by file)

| File | Change |
|------|--------|
| `models.py` | `VulnLocation.reach_via: list[str] = []` and `VulnLocation.transitive: bool = False`. Both defaulted → existing seeds unchanged. |
| `verify.py` | Shared matcher split: `_call_matches_symbol` (one dotted symbol) + `_call_matches(..., reach_via=())` (target **or** any wrapper). `_all_location_calls(..., reach_via=())` and `v_spec(..., reach_via=())` thread it. `_v_stat_codeql(..., source_root=None)` + `_stage_transitive_source_root` build the DB over app.py **plus** the install closure when transitive. `VerdictBreakdown.transitive` + the transitive `admitted` profile. `verify()` reads the two seed fields and wires them (`_sandbox_site_packages`). |
| `mutate.py` | `_matches_location` forwards `location.reach_via` to the shared matcher, so Mut recognizes the wrapper call site exactly as V_spec does (no drift). |
| `progstore.py` | Container harness JSON now emits `library_function_reached`, so the docker path reconstructs the same transitive verdict as the host path. |
| `tests/test_transitive.py` | 13 tests: golden parity, V_spec alias, mutant polarity, admission profile, CodeQL source-root staging. |

### The independence rule is preserved
```
V_stat : "is there a taint PATH app-input → M → L.c.loc?"   → CodeQL, whole tree  (reachability)
V_spec : "does app.py's wrapper call have the claimed SHAPE  → libcst + reach_via  (structural)
          (dead? constant? present)?"                          alias, app.py only
```
V_spec never becomes a second CodeQL query; a single CodeQL miss cannot fail both
legs. The transitive admission profile's substitute for the V_stat leg is **V_dyn**
(a *dynamic* method), not a second static one.

---

## How to mark a seed transitive (template)

No shipped seed sets these (verified — see parity below); a transitive seed is
opt-in and additionally needs the **full-closure sandbox** (companion handoff) so
`M`/`L` are installed and analyzable. Template for the banks chain
(`app.py → llama_index → banks.Prompt.text`):

```yaml
cve:
  location:
    module: banks
    symbol: Prompt.text
    fq_call: "Prompt.text"                 # the real sink in L
    reach_via:                             # NEW: wrapper(s) app.py actually calls
      - "llama_index.core.prompts.RichPromptTemplate.format"
    transitive: true                       # NEW: full-tree V_stat + admission profile
verification:
  v_stat:
    engine: codeql                         # reachability over the whole closure
```

---

## Before / after (measured, this repo)

`codeql` is **not** on PATH in this environment (`semgrep`/`bandit` are), and the
full-closure sandbox does not exist yet, so the **V_stat/CodeQL leg and the
end-to-end banks admission are not runnable here**. The V_spec (libcst) leg, the
mutation polarity, and the admission composition are pure logic and **are** shown
below from live runs.

### V_spec — the FINDINGS bug and its fix (App 2 driver, verbatim run)

```
=== V_spec WITHOUT reach_via (today's behaviour) ===
ok=False calls_found=0  (expected presence of `Prompt.text`; found 0 call(s))

=== V_spec WITH reach_via alias (transitive) ===
ok=True calls_found=1  (expected presence of `Prompt.text`; found 1 call(s))

=== not_affected mutants keep correct polarity ===
[dead-guard] rewrites=1  'if False:' present=True
  V_spec(not_in_execute_path) ok=True  (expected every `Prompt.text` call to sit under `if False:`; 1/1 satisfy)
[const-arg] rewrites=1
  wrapper line after mutation: ['rendered = RichPromptTemplate(b"").format()']
  V_spec(cannot_be_controlled) ok=True  (expected every `Prompt.text` call to take only constant args; 1/1 satisfy)
```

The app calls `RichPromptTemplate(body).format()` and never names `banks`,
`Prompt`, or `jinja2`. The alias `RichPromptTemplate.format → Prompt.text` makes
V_spec (and, via the shared matcher, Mut) treat that wrapper call as the sink site;
the fluent-constructor logic already present in V_spec/Mut constant-ifies the
attacker arg at the constructor (`RichPromptTemplate(b"")`).

### Composite gate — the FINDINGS ⚠ row, fixed (verbatim run)

```
Scenario: banks app -- V_spec ok (alias), V_stat FAILS (no codeql/closure), V_dyn proves reach
  direct-dep conjunction (transitive=False): False   <- rejects exploitable app (the ⚠ bug)
  transitive profile   (transitive=True):  True   <- admits it

Guard: not_affected mutant (no side-effect) must NOT be loosened by the profile
  transitive, V_stat fails, side_effect=False: False  <- stays rejected

Guard: profile never overrides a failing V_spec or V_dyn
  V_spec fails: False
  V_dyn fails : False

When codeql IS available and finds the path, plain conjunction already holds:
  V_stat ok, transitive: True
```

The profile only loosens the **V_stat** leg, and only when V_dyn has a **fired
side-effect + proven `library_function_reached`** — evidence a not_affected mutant
never produces. V_spec and V_dyn must still pass on their own.

---

## Acceptance criteria — status

1. **V_spec/V_stat see the sink through the wrapper; `[ADMIT]=True` for banks.**
   V_spec: **done and shown** (`ok=True`, `calls_found=1`). V_stat/CodeQL taint
   path `app → llama_index → banks.Prompt.text`: **code path implemented**
   (`_v_stat_codeql` builds the DB over the full closure) but **not runnable here**
   (no `codeql`, no full-closure sandbox). Admission: the transitive profile makes
   `[ADMIT]=True` for the exploitable app given V_dyn's proof — **shown**.
2. **The two ply apps behave correctly.** Same machinery; honesty caveat from
   FINDINGS stands (`library_reach_function: "yacc"` names ply's *construction*
   entry, not the true `read_pickle` sink — FINDINGS nice-to-have #8, unchanged
   here).
3. **not_affected mutants (dead-guard / constant-arg / wrapper-removed) return the
   sink-absent / no-taint polarity.** **Done and shown** for dead-guard and
   constant-arg on the transitive app.
4. **Golden parity: 1=2 seeds byte-identical.** **Done.** `test_transitive.py`
   asserts every shipped seed has empty `reach_via` and `transitive=False`; with
   those defaults `_call_matches`, `v_spec`, `v_stat`, mutation, and `admitted` all
   reduce to their prior form. Full offline suite: **38 passed** (was 25).

## Honest gaps / follow-ups
- **CodeQL leg unverified in this env.** Needs the `codeql` CLI + the full-closure
  sandbox to show a real `app → M → L` taint path. The staging helper
  (`_stage_transitive_source_root`) is unit-tested (symlinks the closure, copies
  app.py, skips dist-info/pycache); the actual extraction/query is not.
- **Symlinked source-root** assumes CodeQL's Python extractor follows dir symlinks
  during `database create`; if it does not, switch the helper to `copytree`.
- **No live transitive seed shipped** — adding one to `seeds/` without the
  full-closure sandbox would fail the pipeline (single-purl install → `M` missing)
  and break the parity test. Use the template above once that sandbox lands.
