# HANDOFF — RQ4 as a *genuine dependency-transitive* real-world consumer

> **STATUS: ✅ DONE (2026-07-12).** The `llama-index → banks` lead is verified and admitted.
> Dataset `datasets/rq4_deptransitive/` (N=8, d=0, Mut 3/3, Obf 4/4); admitted on
> **V_spec ∧ V_dyn** (real SSTI detonation inside `banks`). V_stat is codeql **advisory**:
> Option A (constructor sink) still gave CodeQL 0 paths because the taint crosses
> llama-index's `RichPromptTemplate` pydantic attribute, so Option B (advisory) was adopted.
> Deliverables: `results/rq4_dependency_transitive/{SUMMARY.md,evidence_banks_indirect.txt}`;
> honesty note in `results/rq1_llm_synth_final/RQ4_realworld_consumers/SUMMARY.md` updated.
> Seed `seeds/banks_transitive_llamaindex_cve_2026_44209.yaml` now has `symbol/fq_call: Prompt`
> and `v_stat.mode: advisory`.
> **Secondary candidate `docling→docling-core`: REJECTED** — docling has no public API that
> feeds untrusted input into docling-core's `load_from_yaml` sink (docling uses safe JSON only;
> 0 yaml refs). Evidence: `results/rq4_dependency_transitive/docling_NOT_FEASIBLE.md`.
> **CodeQL "dead end?" question: NO** — the pydantic v2 compiled-core field-store is the
> blocker; a general framework model recovers the path (proven). See
> `results/rq4_dependency_transitive/CODEQL_pydantic_finding.md`.

## Goal
Back the strongest form of the RQ4 claim: **a real repo that pulls the CVE'd library
*indirectly*, through another required package** — i.e. the vulnerable library `L` sits
2+ hops down the dependency graph, reached via a **real third-party package `M`** whose
*public API* the app calls. The app never imports `L` (nor even declares it directly).

## Why this is needed (what we have vs. what's missing)
The current RQ4 fixtures (`apps/rq4/{fastmcp-openapi,kubectl-mcp,docling-eval}`) are
**code-transitive but NOT dependency-transitive**:

```
app.py → <first-party wrapper WE wrote> → <CVE library, DIRECT pinned dependency>
```
- ✅ the app never imports `L` directly (P→M→L code shape), and
- ❌ but `L` is a **direct** requirement and `M` is **our** code — not a real package that
  transitively depends on `L`.

A dependency-transitive fixture must instead be:
```
app.py → <REAL 3rd-party package M's public API> → (M internally imports L) → sink in L
         L is an INDIRECT requirement (pulled by M), never declared by the app
```

---

## THE lead: `llama-index → banks` (already ~built, never verified)

This is the one to finish first — it is genuinely dependency-transitive and mostly done.

- **Fixture:** `apps/llamaindex/` (`app.py`, `requirements.in`, `requirements.lock`)
- **Seed:** `seeds/banks_transitive_llamaindex_cve_2026_44209.yaml`
- **CVE:** CVE-2026-44209 (CWE-94, jinja2 SSTI) in **`banks`**
- **Chain:** `app.py → llama_index.core.prompts.RichPromptTemplate.format() → banks.Prompt(...).text() → non-sandboxed jinja2 → RCE`
- **app.py imports ONLY `llama_index`** (verified: line 8 `from llama_index.core.prompts import RichPromptTemplate`; never `banks`, never `jinja2`).
- **`banks` is INDIRECT:** it appears in `requirements.lock` *because* `llama-index-core==0.14.23` depends on it — the app declares llama-index, not banks. `library_pin: banks==2.4.1` forces the vulnerable version (within llama-index's `>=2.3.0,<3` range).
- Seed knobs already set: `reach_via: [llama_index.core.prompts.RichPromptTemplate.format]`, `transitive: true`, `v_stat.engine: codeql`, `c.loc = banks.Prompt.text`.

### Verify it (first, just the affected sample)
```bash
cd vex-ds
VEXDS_SANDBOX=docker .venv-host/bin/python experiments/run_rq1.py \
  --out datasets/rq4_deptransitive \
  --seeds banks-transitive-llamaindex-cve-2026-44209
```
(Staged mode — NOT `--synthesize`; this is a hand-authored *real-package* fixture. It
reads `apps/llamaindex/app.py` and fires the seed's `canonical_payload`.)

### Acceptance criteria
1. **Dependency-transitive**: `app.py` does not import `banks`; `banks` is only in the
   lockfile via `llama-index-core` (confirm with `pipdeptree`/`pip show banks` → "Required-by: llama-index-core").
2. **V_spec** ✅ — `RichPromptTemplate.format` (reach_via) present in the closure.
3. **V_dyn** ✅ — the SSTI payload detonates *inside banks* (`library_function_reached`,
   side-effect file created) through llama-index's real call path.
4. **V_stat** — CodeQL app→llama_index→banks boundary path.

### Known risks / likely fixes (in priority order)
- **API drift (highest risk):** confirm `RichPromptTemplate(t).format()` in
  `llama-index-core 0.14.23` still routes into `banks.Prompt(...).text()`. llama-index
  changes fast; if `RichPromptTemplate` no longer delegates to banks, pick the
  llama-index-core version whose `RichPromptTemplate`/`RichPromptTemplate.format` uses
  banks, and re-pin the lockfile. Sanity-check offline with a 3-line script before the gate.
- **banks version:** lockfile shows `banks==2.4.5` (likely patched); `library_pin=banks==2.4.1`
  installs *after* the lockfile to force the vulnerable version. Confirm 2.4.1 is the
  CVE-affected version and installs under llama-index-core 0.14.23's constraint.
- **V_stat = 0 (constructor-SSTI, EXPECTED):** `banks` taint enters the **constructor**
  `Prompt(template)`, and `.text()` is argless — exactly the case that failed for the
  direct `banks` seed. Two options, both already precedented in this repo:
  (a) set `c.loc` to the constructor `Prompt` (`fq_call/symbol/v_spec = Prompt`) — the fix
      applied to ai-prompter/banks (see `git log`/seed history); or
  (b) mark `v_stat.mode: advisory` and admit on V_spec ∧ V_dyn (Option B; see
      `docs/LIMITATION-transitive-synth-recipe.md`).
  Prefer (a) if CodeQL can trace `template → Prompt(template)` across the llama-index hop;
  fall back to (b) if the deeper chain defeats reachability.
- If it admits, run the full seed (mutations + obfuscations already defined in the seed)
  and fold it into a `results/rq4_dependency_transitive/` summary.

---

## Finding MORE dependency-transitive cases (lib-db MCP)
Use the `lib-db` MCP server to enumerate real (parent-package → vulnerable-lib) pairs:
- `mcp__lib-db__search_pairs` — the primary tool: find (consumer/parent, CVE'd dependency)
  pairs where the parent is a real PyPI package that depends on the vulnerable library.
- `mcp__lib-db__discover_cves` / `top_critical_libraries` — seed the search from high-value
  CVE libraries; `build_cve` / `query` for details.

Selection filter for a usable fixture, the parent package `M` must:
1. **depend on `L`** (so `L` is indirect), and
2. **expose a public API** that flows external input into `L`'s vulnerable sink
   (a reachable taint path — otherwise there's no exploit to witness).

### Secondary candidates to probe
- **`docling` → `docling-core`** (CVE-2026-24009, deser): `docling` depends on
  `docling-core`; find a `docling` public entrypoint that deserializes a document via
  `docling-core`'s `load_from_yaml`. (File-mediated ⇒ expect `v_stat: advisory`.)
- Any framework that re-exports a templating/deser/subprocess helper library as an
  internal dependency (the llama-index→banks shape is the template).

---

## Deliverable when done
- `apps/<consumer>/` fixture + `seeds/<consumer>_cve_*.yaml` (app: block, `transitive: true`).
- Verified through the gate (V_spec ∧ V_dyn required; V_stat hard or advisory per the sink class).
- `pip show <L>` output proving "Required-by: <M>" (indirect), committed as evidence.
- A short `results/rq4_dependency_transitive/SUMMARY.md` distinguishing this from the
  code-transitive RQ4 set, updating the honesty note in
  `results/rq1_llm_synth_final/RQ4_realworld_consumers/SUMMARY.md`.

## Key files
- `apps/llamaindex/app.py` — the ready P (imports only llama_index)
- `seeds/banks_transitive_llamaindex_cve_2026_44209.yaml` — the ready seed
- `experiments/run_rq1.py` (staged mode) — the verifier/driver
- `pipeline/vexds/models.py::AppSpec` / `VStatSpec` — seed schema (`transitive`, `v_stat.mode`)
- `docs/LIMITATION-transitive-synth-recipe.md` — Option B / advisory context
- `results/run10/RQ4_realworld_consumers/` — the code-transitive RQ4 artifacts
