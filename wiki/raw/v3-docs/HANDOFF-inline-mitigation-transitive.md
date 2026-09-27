# Handoff — modelling `inline_mitigations_already_exist` for the TRANSITIVE case

## Why this task exists
`inline_mitigations_already_exist` is the VEX justification for "we still ship the
vulnerable component, and the vulnerable code still runs, but our own code
neutralizes the attack." For a **direct** dep that's a guard the app puts right
around `c.loc`. For a **transitive** dep (`P → M → L`, `P` calls `M`'s wrapper and
`M` calls `L.c.loc`) the app can't wrap `c.loc` — it never sees it. So the
mitigation has to live somewhere else, and the current verifier handling for this
justification does the wrong thing when the sink is one hop down. This task
designs where a transitive inline mitigation lives and how V_spec / V_stat / V_dyn
should confirm it.

**Contrast with the version-bump mutation (`docs/HANDOFF-patched-version-mutation.md`,
if written):** that one *removes* the vulnerable code by bumping `L` to a patched
release → VEX **`fixed`**. This task keeps `L` at the **vulnerable** version and
neutralizes the *reach* inside `P` → VEX **`not_affected` / inline_mitigations**.
Different status, different mutation axis (source, not environment). Don't conflate.

## Scope — which CWE classes this even applies to
An inline mitigation only makes sense for **taint-style** CWEs where a *sanitizer /
safe-mode* can sit on the data path: CWE-94 (SSTI), -78 (shell), -22 (path), -89
(SQLi), -918 (SSRF). It does **not** apply to **deserialization (CWE-502)**: there
is no "sanitize the pickle" — the only mitigation is to not call the sink (that's
`vulnerable_code_not_present`) or to bump the version (`fixed`). So:
- **Fixture chain:** `llama-index-core → banks → jinja2` (CWE-94), from
  [FINDINGS-transitive-real-apps.md](FINDINGS-transitive-real-apps.md). banks stays
  pinned at the **vulnerable** `2.4.1`.
- **Do NOT** try to author this for the `ply` (CWE-502) chains — flag it as N/A in
  the seed and skip.

## What a transitive inline mitigation actually looks like (two flavors)
Both keep `L` vulnerable and keep the sink *reached at runtime* — the mitigation
makes the still-executing sink safe.

1. **Boundary sanitization / safe transform** — `P` transforms the
   app-controlled data before handing it to `M`'s wrapper, so what reaches
   `L.c.loc` is inert. Example (SSTI): escape or strip `{{`/`{%` so banks renders
   the payload as literal text. *Care:* a hard **reject** (`raise` on `{{`) makes
   the sink *not run* for malicious input — that's closer to
   `not_in_execute_path`; for a true `inline_mitigations` sample the sink must
   still execute, just on neutralized data (escape, not reject).
2. **Safe reconfiguration of M/L** — `P` forces `M`/`L` onto its safe path. Example
   (SSTI): swap banks' non-sandboxed `Environment` for a
   `jinja2.sandbox.SandboxedEnvironment` (exactly the seed's
   `cve.location.safe_alternatives` entry, [banks seed line ~34](../seeds/banks_cve_2026_44209.yaml)).
   The sink (`Prompt.text`) still runs; the render is now sandboxed. *Impl caveat:*
   banks imports `env` into `banks.prompt`'s namespace
   (`banks/prompt.py:55 self._template = env.from_string(text)`), so a monkeypatch
   must target `banks.prompt.env`, not just `banks.env.env`.

Proven runtime shape (from the patched-version run, which is the same
presence-preserving behaviour): with the safe path active, the library still
executes (`library_function_reached=True`) but the exploit does not fire
(`side_effect=absent`).

## How the pipeline handles this justification today, and why it breaks transitively
- `inline_mitigations_already_exist` is already a **presence-preserving**
  justification: [verify.py:572-584](../pipeline/vexds/verify.py#L572) forces
  `expect_alert=True` for it, because the sink call site *remains* and a
  presence engine (bandit/semgrep) is *expected* to still fire.
- **Break #1 (V_stat):** for a transitive app the sink call is in `M`, **not** in
  `app.py`, so semgrep-over-`app.py` sees **0** call sites. The presence override
  then *expects* an alert, gets 0 → **V_stat fails**. So the presence path is
  doubly wrong here: it can't see the sink, and it demands to.
- **Break #2 (V_spec):** the affected/not_affected V_spec logic
  ([verify.py:271](../pipeline/vexds/verify.py#L271)) keys on `c.loc` in `app.py`'s
  AST; there is no `c.loc` in `app.py`, and there is no check that a *sanitizer*
  guards the wrapper call. It has nothing correct to assert.
- **V_dyn is fine as-is:** `side_effect=False` (exploit neutralized) +
  `runnable=True`, with `library_function_reached=True` (sink still ran). This is
  the presence-preserving not_affected verdict and it already works over
  whole-process coverage.

## The verifier design for transitive inline mitigation

### V_dyn — the runtime witness (works today, but read the caveat)
`ok = runnable and not side_effect`; `library_function_reached=True` confirms the
sink still executed (so it's a genuine mitigation, not a removed call).
**Caveat that must be stated in the report:** V_dyn only fires the *canonical*
PoC. Passing on one PoC does **not** prove the sanitizer is *sound* — an incomplete
escape that blocks the canonical payload but is bypassable would still show
`side_effect=False`. V_dyn alone cannot certify an inline mitigation; the
structural/reachability oracles below are what stop a bypassable guard from being
admitted.

### V_stat — reachability with the mitigation as a taint BARRIER (requires the transitive V_stat)
Semgrep presence is useless here (Break #1). Use the **CodeQL** reachability engine
over the **full resolved tree** (see
[HANDOFF-vstat-vspec-transitive.md](HANDOFF-vstat-vspec-transitive.md) Option B):
model the recognized sanitizer / safe-mode as a **taint barrier** so the query
returns **no path** `app-input → M → L.c.loc`. A correctly-modelled barrier makes
the reachability answer the real proof: the sink is *reachable in the call graph*
but *not with tainted data*. This is the oracle that a bypassable regex would fail
(a barrier that doesn't actually sanitize should not be in the barrier model, so
the taint path survives → V_stat rejects).

### V_spec — structural: is the data barrier'd before the wrapper call?
Instead of "is `c.loc` absent," V_spec must verify: **every app-controlled path to
the `reach_via` wrapper call passes through a recognized barrier.** Concretely,
using the `reach_via` alias from the transitive handoff to locate the wrapper call
in `app.py`, check that the argument flowing into it is produced by a
**whitelisted** sanitizer/safe-transform (flavor 1) or that a whitelisted
safe-reconfiguration is installed before it (flavor 2). This stays a cheap,
`app.py`-scoped structural check and stays **method-disjoint from CodeQL** (the
independence rule from the other handoff).

### Soundness rule — barriers come from a vetted whitelist, never arbitrary app code
The single biggest risk is admitting a **bypassable** mitigation as not_affected.
Guard it:
- Only accept barriers on an explicit per-CWE **allowlist** — seed the allowlist
  from `cve.location.safe_alternatives` / `safe_loaders`
  ([models.py `VulnLocation`](../pipeline/vexds/models.py#L42)) plus a small vetted
  set per class (SSTI → `SandboxedEnvironment`; shell → `shlex.quote` + `shell=False`;
  path → `os.path.realpath` under a root check; etc.).
- An arbitrary app-authored regex / `str.replace` must **NOT** count as a barrier
  in the V_stat taint model or the V_spec structural check, even if V_dyn's single
  PoC happens to pass. Document that inline-mitigation admission is only as strong
  as the allowlist.

## Mutation generation (Mut) — this one IS a source mutation
Unlike the version-bump (an environment change `mutate.py` can't express), a
transitive inline mitigation is a **change to `P`'s source**, so it fits
`mutate.py`'s CST model — with one twist:
- The guard/reconfig must be injected at the **`reach_via` wrapper call**, not at
  `c.loc` (which isn't in `app.py`). `mutate._matches_location` currently keys on
  `c.loc` via the shared `_call_matches`
  ([verify.py:109](../pipeline/vexds/verify.py#L109)); it must reuse the **same
  `reach_via` alias extension** V_spec gets, so Mut and V_spec agree on which call
  is the sink site (they share the matcher — change once).
- The injected barrier must be drawn from the **allowlist** above, so the produced
  mutant is a *sound* not_affected, not a bypassable one.

## Acceptance criteria
1. On the banks transitive app (`banks==2.4.1`, vulnerable), a mutant that installs
   a whitelisted mitigation (SandboxedEnvironment reconfig, or an escape transform)
   yields: `V_dyn` `side_effect=False`, `library_function_reached=True`,
   `runnable=True`; `V_stat` (codeql, barrier-modelled) **no taint path**; `V_spec`
   **barrier present on the path to the wrapper** → `[ADMIT] not_affected = True`.
2. A **bypassable** mitigation (e.g. `body.replace("{{","")` which misses `{%…%}`)
   must be **rejected**: even if V_dyn's canonical PoC passes, V_stat's taint path
   survives (the transform isn't a modelled barrier) → not admitted.
3. The affected (un-mitigated) banks transitive app is unchanged (`[ADMIT]
   affected` per the transitive-V_stat/V_spec handoff).
4. The ply (CWE-502) chains are marked N/A for this justification (no mutant
   produced) and the report says why.
5. Direct-dep (1=2) `inline_mitigations` behaviour, if any seed uses it, is
   byte-identical.

## Deliverables
1. A per-class **barrier allowlist** (data file), seeded from `safe_alternatives` /
   `safe_loaders`, with the vetted additions per CWE.
2. V_spec structural "barrier-on-path-to-wrapper" check (reuses `reach_via` alias;
   method-disjoint from CodeQL).
3. V_stat CodeQL barrier modelling (the sanitizer/safe-mode is a taint barrier).
4. Mut: inject an allowlisted barrier at the `reach_via` wrapper call (shared
   matcher with V_spec).
5. Two banks-transitive example mutants — one **sound** (admitted not_affected) and
   one **bypassable** (rejected) — with shown `verify.*` outputs for both.

## Rules
- Do not conflate with the version-bump mutation: this keeps `L` **vulnerable** and
  is `not_affected`/inline_mitigations; the version bump is `fixed`.
- Only for taint-style CWEs; deserialization is out of scope (N/A, not a synthetic
  mitigation).
- Barriers come from the vetted allowlist; arbitrary app code is never a barrier.
  A bypassable guard passing V_dyn's single PoC must still be rejected by V_stat.
- Depends on `reach_via` and the transitive CodeQL V_stat
  ([HANDOFF-vstat-vspec-transitive.md](HANDOFF-vstat-vspec-transitive.md)) and the
  full-closure sandbox — coordinate, don't duplicate.
- Every claim (mitigation neutralizes the PoC, barrier breaks the taint path,
  bypassable guard is rejected) needs a shown command/output.
