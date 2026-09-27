# Handoff — LLM-generated transitive vulnerable apps + a self-authoring CodeQL V_stat

## Why (grounded in what we just measured)
Two probes on branch `jkhelif/transitive-synth-probe` established:
1. **Synth CAN generate truly transitive, faithful, exploitable fixtures** (`P → M → L`,
   app never imports L) — reliably for **directly-drivable, simple-payload sinks**
   (PyJWT SSRF: 2/2 genuine). It **fakes** buried sinks (smolagents: 0/2 — disguised
   `pickle.loads` mirror). See [FINDINGS-transitive-synth-probe.md](FINDINGS-transitive-synth-probe.md).
2. **CodeQL reachability across `P→M→L` is sensitive to two things**
   ([datasets/transitive_synth/codeql/](../datasets/transitive_synth/) + `codeql_summary.json`):
   - **query-authoring precision** — over-broad taint steps produced false library-internal
     paths; a wrong sink predicate produced false negatives (apscheduler);
   - **library/framework models** — PyJWT's genuine exploit yields **0 static paths** because
     CodeQL can't track taint through the unmodeled `PyJWKClient.self.uri` field-flow + Flask
     source. The sink is correctly located in L, but no source→sink path is proven.

So: the generation side is close; the **reachability verifier needs to author its own query
and, when a real (dynamically-confirmed) exploit yields 0 static paths, author a Models-as-Data
summary for L and retry.** That is the change proposed here.

## Current pipeline (single-purl, direct 1=2)
```
 Seed(L@v, c.loc)
     │
     ▼
 ┌───────────┐   app.py (imports L, calls c.loc)  + PoC
 │  Synth    │──────────────────────────────────────────────┐
 │  (LLM)    │   SynthOutput{ app_py, poc_body }             │
 └───────────┘                                               ▼
                                              ┌────────────────────────────┐
                                              │   V = Vdyn ∧ Vstat ∧ Vspec │
   sandbox(1 purl: L@v pinned) ──────────────│  Vdyn : run app.py + PoC,  │
                                              │         side-effect (+lib  │
                                              │         reach)             │
                                              │  Vstat: semgrep/bandit     │
                                              │         PRESENCE over app.py│
                                              │  Vspec: libcst AST(app.py) │
                                              └────────────┬───────────────┘
                                                           ▼
                                                    Mut(TΔ) → Obf(T≡)
```

## Proposed pipeline (transitive synth + self-authoring CodeQL V_stat)
```
 Seed(L@v, c.loc, transitive=true, reach_via?)
     │
     ▼
 ┌───────────┐   NEW multi-file: P (imports only M) + wrapper M (imports L) + PoC
 │  Synth    │───────────────────────────────────────────────────────────────┐
 │  (LLM)    │   SynthOutput{ files{P,M,manifest}, poc, declared_sink,        │
 └───────────┘                 taint_path }                                    │
                                                                               ▼
   ┌──────────────────────────────────────────┐        ┌──────────────────────────────────┐
   │ CLOSURE sandbox  [EXISTS: full-closure]   │        │      V = Vdyn ∧ Vstat ∧ Vspec     │
   │  install M's pinned deps + L@v (vuln pin) │───────▶│                                   │
   └──────────────────────────────────────────┘        │  Vdyn  : run P→M→L + PoC;         │
                                                        │          require_library_reach    │  ◀── load-bearing
                                                        │          (L's fn executed)  [EXISTS]│      (already correct)
                                                        │                                   │
                                                        │  Vspec : reach_via matcher        │  [EXISTS]
                                                        │          (M.wrapper ≡ c.loc)      │
                                                        │                                   │
                                                        │  Vstat : ┌─────────────────────┐  │  ◀── NEW: self-authoring
                                                        │          │ LLM authors CodeQL  │  │
                                                        │          │ taint query (src→   │  │
                                                        │          │ c.loc over closure  │  │
                                                        │          │ DB)                 │  │
                                                        │          └──────────┬──────────┘  │
                                                        │              run query            │
                                                        │           path? ──yes──▶ Vstat ✓  │
                                                        │             │no                   │
                                                        │             ▼                     │
                                                        │   Vdyn exploited AND 0 path?      │
                                                        │             │yes                  │
                                                        │             ▼                     │
                                                        │          ┌─────────────────────┐  │
                                                        │          │ LLM authors a       │  │  ◀── NEW: models-as-data
                                                        │          │ Models-as-Data      │  │
                                                        │          │ summary for L (+    │  │
                                                        │          │ framework source),  │  │
                                                        │          │ re-run  (≤ N times) │  │
                                                        │          └─────────────────────┘  │
                                                        └────────────────┬──────────────────┘
                                                                         ▼
                                                                  Mut(TΔ) → Obf(T≡)
```

## Component-by-component: what exists vs what's new
| stage | change | status |
|-------|--------|--------|
| Synth output | single `app_py` → **multi-file `files{}` (P + wrapper M) + manifest** | **NEW** (schema + `run_synth` parser; probe has a working prototype in `experiments/transitive_probe.py`) |
| Sandbox | install the app's pinned closure (M's deps) + L@vuln, not one purl | **EXISTS** (`AppSpec`, `ensure_app_venv`/`ensure_app_image`) — extend to accept synth-generated files, not only `app.source` |
| V_dyn | `require_library_reach` (L's own fn executed) — the faithfulness gate | **EXISTS** — no change; it already rejected the smolagents fakes |
| V_spec | `reach_via` treats the M-wrapper call as `c.loc` | **EXISTS** |
| V_stat | LLM authors the CodeQL taint query over the **closure DB**; on a confirmed-exploit-but-0-path, LLM authors a MaD library/framework model and retries | **NEW** (the core of this handoff) |

## The self-authoring V_stat loop (the novel part)
```
def v_stat_codeql_llm(closure_db, seed, vdyn_exploited, budget=2):
    query = LLM.author_taint_query(seed.c_loc, seed.reach_via, examples=EXAMPLE_QLS)
    paths = run(query, closure_db)
    if paths and any(path.source in app and path.sink in L for path in paths):
        return OK(zeta=paths)                      # faithful reachability proven
    for _ in range(budget):
        if not vdyn_exploited:                     # only "repair" real exploits
            break
        model = LLM.author_mad_summary(seed.L, seed.c_loc, closure_db)  # e.g. PyJWKClient(uri)->urlopen
        paths = run(query, closure_db, extra_models=model)
        if paths and app_to_L(paths):
            return OK(zeta=paths, model=model)
    return INCONCLUSIVE(reason="no app→L path; models insufficient")
```
Key precision rules learned from the probe (bake into the query author prompt):
- source = the **app's** entry (constrain to fixture files), not any `RemoteFlowSource`
  (which includes library-internal `self` sources → false positives);
- require the path to be **app→L** (source in P/M, sink in L) — a source inside L is the
  library's own CVE flow, not proof the app drives it;
- keep `isAdditionalFlowStep` to **legit payload encodings only** (base64/hex, bytes
  decode/encode) — broad `get/json/read` steps manufacture spurious paths;
- sink predicate must match the **actual call shape** (instance-method calls, aliases).

## Risks / open questions (why this needs a careful owner)
1. **Soundness of LLM-authored models.** A generated MaD summary can over-connect (false
   "reachable"). Mitigation: only invoke the model-authoring branch when **V_dyn already
   witnessed the exploit** (so we are confirming, not inventing), and record the model as
   evidence (ζ) for audit.
2. **Independence / confound.** If the same LLM writes P, M, *and* the V_stat query, V_stat is
   no longer tool-disjoint from Synth. Mitigation: use a **different model** for the verifier
   than for Synth (as RQ2 already de-confounds), and/or keep V_stat advisory while V_dyn's
   library-reach remains the admission gate.
3. **Termination & cost.** Cap the model-repair loop (`budget`), cache
   `(seed, closure_hash, model_hash) → paths`.
4. **Is CodeQL even needed?** V_dyn's `require_library_reach` already gives a sound, per-library-model-free
   faithfulness verdict (it caught every fake). CodeQL's added value is a *static witness (ζ)* and
   catching *statically-present-but-not-exercised* sinks. Decide whether CodeQL is a required
   gate or an auxiliary witness before building the loop.

## Recommendation — yes, this is a handoff
This is a multi-component architectural change (Synth schema, closure sandbox integration,
a new self-authoring V_stat loop with an LLM-in-the-verifier), and item (4) is a genuine
design decision, not an implementation detail. Recommended sequencing for the owner:
1. **Land transitive Synth** (multi-file P+M) reusing the probe's prototype + the existing
   closure sandbox; keep V_dyn `require_library_reach` as the admission gate.
2. **Add CodeQL V_stat as an auxiliary witness** using the precision rules above (no LLM yet)
   — this already works for reachable sinks (fastmcp: app→L proven).
3. **Only then** add the LLM model-repair loop, gated behind "V_dyn exploited AND 0 static
   path", with a different verifier model and audited model artifacts.
Do NOT make CodeQL a hard admission gate until (2) shows acceptable precision on ≥5 seeds.
```
