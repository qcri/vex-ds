# Handoff — make V_stat and V_spec see a sink that lives 1+ hops down the dep graph

## Why this task exists
For a transitive-dep app (`P → M → L`, where `P`/`app.py` calls `M`'s wrapper and
`M` is what actually calls the CVE'd `L.c.loc`), **V_stat and V_spec both return
zero**, because both key on `c.loc` appearing in `app.py`'s own AST/text. Measured,
not guessed — actual outputs from
[FINDINGS-transitive-real-apps.md](FINDINGS-transitive-real-apps.md) on 3 real apps:

```
[V_spec] target='Prompt.text' ok=False calls_found=0    (llama-index -> banks)
[V_stat] engine=semgrep fq_call='Prompt.text' ok=False findings=0
[V_dyn]  ok=True  side_effect=True lib_func_reached=True
[ADMIT]  affected admitted = False   <-- V_spec ∧ V_stat veto a PROVABLY exploitable app
```

Because admission is `V_spec ∧ V_stat ∧ V_dyn`
([verify.py:1089-1091](../pipeline/vexds/verify.py#L1089)), and only V_dyn can see a
transitive sink, the conjunction **guarantees rejection of every real transitive
`affected` sample** — even the one where the SSTI RCE actually fired. This task
makes V_stat and V_spec able to follow the sink across package boundaries (the
"2-hop" / recursive-over-deps case), so admission is possible again.

## What "see the sink across hops" must mean (acceptance shape)
Given an app whose `app.py` calls `M.wrapper(app_controlled_data)` and where
`M.wrapper` (or `M → N → …`) ultimately calls `L.c.loc` with that data:
1. **V_spec** must report the structural presence of the sink through the wrapper —
   i.e. treat the call to `M.wrapper` in `app.py` as a call to `c.loc`, either via
   an alias resolved from `M`'s source, or via an interprocedural walk over the
   resolved tree. On a genuine transitive affected app it must return
   `calls_found >= 1`, `ok=True`.
2. **V_stat** must report reachability from an app-controlled source to `L.c.loc`
   *across the `app.py → M → L` boundary*, not just within `app.py`.
3. Both must still return the **right polarity for the not_affected mutants**
   (a dead-guarded / constant-arg / removed wrapper call must NOT report the sink).
4. Existing **direct-dep (1=2) seeds are byte-identical** — the transitive path is
   opt-in, gated on a seed flag, and the default code path is untouched.

## How the two oracles work today (what you're changing)

### V_spec — libcst AST scan of app.py ONLY
- [verify.py:271 `v_spec`](../pipeline/vexds/verify.py#L271) parses `source`
  (`app.py`) and calls
  [`_all_location_calls`](../pipeline/vexds/verify.py#L143), which walks the
  **single module** with [`_call_matches`](../pipeline/vexds/verify.py#L109) +
  [`_receiver_maps`](../pipeline/vexds/verify.py#L66).
- `_receiver_maps` already resolves *intra-file* aliases: `import X as Y` → `Y.f`
  resolves to `X.f`, and `v = Head(...)` → `v.attr` resolves to `Head.attr`. **It
  does not cross files** — it has no knowledge of what `M.wrapper` calls inside
  `M`'s source.
- The affected branch is just "does a call to `c.loc` exist in this AST"
  ([verify.py:294-297](../pipeline/vexds/verify.py#L294)).

### V_stat — presence (semgrep) or reachability (codeql), over app.py ONLY
- [verify.py:553 `v_stat`](../pipeline/vexds/verify.py#L553) dispatches on
  `spec.engine` ([models.py:139](../pipeline/vexds/models.py#L139)).
- `semgrep` ([verify.py:400](../pipeline/vexds/verify.py#L400)) runs a sink-presence
  pattern (`_sink_pattern_block`) over `source_path` = `app.py`. Presence-only: it
  can only match text in the file it is given.
- `codeql` ([verify.py:470 `_v_stat_codeql`](../pipeline/vexds/verify.py#L470)) is a
  **real taint reachability** query (`RemoteFlowSource → seedSink`), which is the
  right tool — **but it builds its database from `app.py` alone**:
  [verify.py:502-506](../pipeline/vexds/verify.py#L502)
  `shutil.copy(source_path, src/"app.py"); --source-root=src`. So the call graph it
  builds stops at the boundary of `app.py`; `M`'s and `L`'s source are not in the
  DB, so no cross-package taint path can exist.

## Two ways to do it — pick per oracle, or offer both

### Option A — `reach_via` alias annotation (cheap, shallow, per-seed)
Add a seed field naming the intermediate wrapper(s), e.g.:

```yaml
cve:
  location:
    fq_call: "Prompt.text"          # the real sink in L
    reach_via:                       # NEW: wrapper(s) that call c.loc
      - "llama_index.core.prompts.RichPromptTemplate.format"
```

- **V_spec:** extend `_call_matches`/`_receiver_maps` so a call to any `reach_via`
  symbol in `app.py` is counted as a call to `c.loc`. This is a one-file change to
  the matcher and keeps V_spec's cheap-AST character. **Caveat:** it trusts the
  seed's assertion that the wrapper reaches the sink — it does not *prove* it. Pair
  with V_dyn (which does prove reach via coverage) so the trust is checked.
- Pros: minimal, fast, no analyzer infra. Cons: manual per app/M; doesn't
  generalize to `M → N → L` without listing every hop; not a real proof.

### Option B — recursive / whole-closure analysis (real, generalizes to N hops)
Analyze the **entire resolved source tree** (`app.py` + `M` + `L`, i.e. the
sandbox's `site-packages`), so the sink is found wherever it lives and the taint
path can cross every hop:

- **V_stat (codeql):** the high-value change. In `_v_stat_codeql`, build the DB over
  the source of the packages **on the `P → M → L` import path**, plus `app.py` — not
  a copy of `app.py`, and **not** the whole `site-packages`. Then `RelabelTaint.ql`
  (source = `RemoteFlowSource` in `app.py`, sink = `seedSink` = `c.loc` in `L`)
  yields a genuine interprocedural path `app → M → L`. CodeQL does the recursion once
  those sources are in the DB.
  - **Scope the DB, do not point it at the whole venv.** A naive
    `--source-root=<site-packages>` would ingest llama-index *and* aiohttp,
    sqlalchemy, tiktoken, nltk, … — a huge, slow DB build and noisy/timeout-prone
    taint. Instead compute the packages actually on the path (from the resolved
    import graph / the taint frames) and stage **only those** package dirs + `app.py`
    into the DB source-root. Start from `{app, M, L}` and widen only if the path
    crosses another package. This keeps the build tractable and the query focused.
  - **This requires the full-closure sandbox**
    ([HANDOFF-full-closure-sandbox.md](HANDOFF-full-closure-sandbox.md)); a
    single-purl install has no `M` to analyze.
- **V_spec:** does **not** move to CodeQL — see the independence rule below. If a
  deeper-than-alias structural check is ever wanted, it stays a *structural*
  analysis over the resolved tree using a **different** engine than V_stat (e.g. a
  libcst/AST call-graph built in-house), never a second CodeQL query. In practice
  Option A (below) is enough for V_spec, because the attacker data enters at the
  wrapper call **in `app.py`**, so all of V_spec's postconditions
  (dead-guard / constant-arg / presence) are checkable at that call site without
  going interprocedural at all.

> **Independence rule — do NOT use CodeQL for both oracles.**
> Admission is `V_dyn ∧ V_stat ∧ V_spec` precisely because the three are
> *independent* methods; a blind spot in one is caught by the others. If V_stat and
> V_spec were **both** CodeQL, a single CodeQL miss (or version/query bug) would fail
> **both** legs at once — correlated failure — and the conjunction would agree while
> being wrong. Keep them method-disjoint even in transitive mode:
>
> ```
>   V_stat : "is there a taint PATH app-input → M → L.c.loc?"        → CodeQL, whole tree  (reachability)
>   V_spec : "does app.py's wrapper call have the SHAPE the           → libcst + reach_via alias, app.py only
>             justification claims (dead? constant? present)?"          (structural)
> ```

**Recommendation:** V_stat → Option B (**CodeQL** over the full tree) — it's the real
reachability answer and generalizes to any number of hops. V_spec → Option A
(**`reach_via` alias**, libcst, app.py-scoped) — a different tool answering a
different question. These are **not** the same check with the tree swapped in; they
must stay method-disjoint (see the rule above). Keep both gated on a seed flag so
1=2 seeds are untouched.

Why the alias is enough for V_spec: in the transitive case the taint enters at
`app.py`'s call to the wrapper (`RichPromptTemplate(body).format()`). So "is that
call dead-guarded / constant-arg / present?" is answerable right there on `app.py` —
the alias just tells V_spec that *this wrapper call is the sink site*. No call graph,
no CodeQL, independence preserved.

## Also fix: the composite gate for transitive samples
Even with A/B, decide how admission composes
([verify.py:1089](../pipeline/vexds/verify.py#L1089)). Options:
- If A+B make all three oracles see through `M`, the existing conjunction is fine.
- Otherwise add a **transitive admission profile**: on seeds flagged transitive,
  let `V_dyn` substitute for the presence half of V_spec/V_stat, so a
  provably-exploitable transitive app can be admitted without weakening the
  direct-dep gate. Document the profile explicitly.
  - **Do NOT let `library_function_reached` substitute on its own — gate it on
    `side_effect`.** `library_function_reached` can be `True` on a *safe* path: the
    ply apps reach `yacc()` (parser construction) with `side_effect=False`, so a
    profile keyed on reach alone would admit a non-exploitable app as affected. The
    substitute for "presence" must be `side_effect=True AND library_function_reached`
    — i.e. the exploit actually fired *through* `L`.
  - **This is only sound once `library_reach_function` names the TRUE inner sink**
    (`read_pickle`), not the public façade (`yacc`) — see nice-to-have #8. Until
    then, `library_function_reached` over-approximates and must not carry the
    verdict. Fix the seed's reach target as part of enabling this profile.

## Acceptance criteria
1. On the 3 apps in FINDINGS (llama-index→banks, pyverilog→ply, veriloggen→
   pyverilog→ply), V_spec and V_stat report the sink through the wrapper: for the
   **exploitable** banks app, V_spec `ok=True` and V_stat (codeql) finds a taint
   path `app → llama_index → banks.Prompt.text`; `[ADMIT] = True`.
2. The two ply apps (reachable but no attacker control of the pickle primitive)
   behave correctly under whatever polarity you choose — and the report should be
   honest that V_stat-reachability of `yacc.yacc` is *construction*, not the
   `read_pickle` sink (see FINDINGS nice-to-have #8: `library_reach_function` /
   sink symbol should name the true inner sink).
3. not_affected mutants of a transitive seed (dead-guard / constant-arg / wrapper
   removed) return the sink-absent / no-taint-path polarity.
4. Golden parity: all 7 faithful 1=2 seeds produce identical V_spec/V_stat verdicts
   to today.

## Deliverables
1. `models.py`: `VulnLocation.reach_via` (Option A) and/or a `transitive: true` seed
   flag; defaulted so existing seeds are unchanged.
2. V_spec matcher extension (alias) and/or interprocedural mode; the shared matcher
   `_call_matches` is also used by `mutate._matches_location`
   ([verify.py:109 docstring](../pipeline/vexds/verify.py#L109)) — keep them from
   drifting or the mutation and verification will disagree.
3. `_v_stat_codeql` change to build the DB over the full resolved tree, with a shown
   taint path for the banks app.
4. Composite-gate decision (conjunction as-is, or transitive profile) with rationale.
5. A `docs/` note with before/after `verify.*` outputs on the 3 FINDINGS apps.

## Rules
- **V_stat and V_spec must stay method-disjoint — do NOT make both CodeQL.** V_stat
  is reachability (CodeQL taint); V_spec is a structural check (libcst + alias).
  Collapsing them into one engine breaks the independence the `∧` admission relies on
  (correlated failure). See the Independence rule above.
- Direct-dep (1=2) behaviour must be byte-identical; gate all new behaviour on a
  seed flag and prove parity with a golden diff.
- Option B depends on the **full-closure sandbox** (M and L must be installed to be
  analyzable) — coordinate with that handoff; do not fake it by copying `M`'s source
  in by hand for the golden apps without saying so.
- `_call_matches` is shared by V_spec and Mut — change once, not twice.
- Every claim (alias resolves, taint path found, polarity correct) needs a shown
  command/output.
