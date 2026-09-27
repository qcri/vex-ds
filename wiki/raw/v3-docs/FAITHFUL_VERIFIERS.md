# Faithful verifiers: re-anchoring `c.loc` to the library API

Branch: `jkhelif/faithful-verifiers`. Status: docling pilot wired up; **affected arm
blocked on an exploitability confound** (see §4). Additive-only: with the new
fields left at their defaults every existing seed's verdict is byte-identical.

## 1. Problem — mirror apps vs. the paper's construction

The synthesized consumer apps (`app.py`) currently **re-implement the vulnerable
sink locally** — they call `yaml.load` / `exec` / `eval` /
`asyncio.create_subprocess_exec` / `httpx client.get` directly. The verifier then
checks that *the app's own* primitive call fired. These are "mirror apps": the
vulnerable code lives in `P`, not in the dependency.

This contradicts the paper (`VEX_DS.pdf`):

> **§ Labeled sample (p3):** "By construction P is a consumer of the vulnerable
> library: the vulnerable code lives in the external dependency — at the library
> API the CVE identifies, its location `c.loc` — **NOT in P's own code**, and
> reaches P only as a transitive dependency."

> **Table 1:** `L@v` is a "transitive dependency, never direct."

Because the mirror app *is* the sink, the reference verifiers can only approximate
their intended §2.4 roles with cheap proxies that happen to be valid **only for
mirror apps**:

- **V_dyn (exploitability)** should witness that adversary input "drives control to
  `c.loc` and triggers its effect." The impl checks only a filesystem side-effect,
  which a mirror app satisfies vacuously (its own local `yaml.load` fires).
- **V_stat (reachability)** should decide "whether `c.loc` is reachable from the
  program's entry points along a feasible control- and data-flow path
  … call-graph and taint reachability" (Table 2 ζ is in `cg(P)`/`tdg(P)` terms).
  The impl runs Bandit, "a presence detector, not a reachability analyzer."
- **V_spec (structural)** is the syntactic postcondition on the parse tree. libcst
  is correct — but it only *equals* the `cg`/`tdg` property when `P` calls `c.loc`
  **directly**, i.e. for mirror apps.

## 2. What changes on this branch

Re-anchor the semantics so `c.loc` = **the library API the consumer calls**
(the paper's definition), not the raw primitive. Two distinct symbols per seed:

- `cve.location.fq_call` (= `c.loc`) → the CVE'd library's API the app calls
  directly in `app.py`. **V_spec + V_stat target this.**
- `v_dyn.library_reach_file` / `library_reach_function` → the real buried sink
  inside the (possibly transitive) dependency that the library API reaches.
  **V_dyn confirms this executed.**

Three verifier changes, **all additive** (defaults preserve current behavior):

| # | Change | File / field |
|---|--------|--------------|
| 1 | **V_dyn reach gate.** New `VDynSpec.require_library_reach: bool = False`. When `True`, affected admission = `side_effect AND library_function_reached` (the exploit went *through* the dependency's `c.loc`, not a locally re-implemented sink). When `False` (default) the verdict is `side_effect` alone — unchanged. `not_affected`/`runnable` logic untouched: a not_affected mutant is *expected* to break the library path, so it is never required to reach the library. | `models.py :: VDynSpec.require_library_reach`; `verify.py :: v_dyn()` affected branch |
| 2 | **V_stat CodeQL engine.** `VStatSpec.engine` gains `"codeql"`. New `verify.py :: _v_stat_codeql()` runs the re-labeler's `RelabelTaint.ql` (RemoteFlowSource → `fq_call` sink) via `codeql database create --source-root=<app dir>` then `codeql query run --external=seedSink=<sink.csv>`, reusing the exact query + DB approach in `experiments/run_relabel.py :: CodeqlRater`. If `codeql` is not on PATH (or the query is missing / db build fails) it returns `VStatResult(ok=False, …)` with a clear detail — never crashes. Bandit + semgrep engines unchanged; routed next to the semgrep branch in `v_stat()`. The presence-only-justification `expect_alert=True` override is now scoped to presence engines only — for the reachability engine, a dead-guarded / constant-arg / removed sink correctly yields **no** taint path, so `expect_alert` follows the proposed label. | `models.py :: VStatSpec.engine`; `verify.py :: _v_stat_codeql`, `_codeql_bin`, `_relabel_codeql_rules_dir`, routing in `v_stat()` |
| 3 | **V_spec stays libcst** (the FN-immune construction self-check for not_affected). No code change. **Gap verified by reading** `_all_location_calls`: a `Class.method` dotted target like `DoclingDocument.load_from_yaml` **does** match a call `DoclingDocument.load_from_yaml(...)`, because the matcher resolves the single-`Name` receiver against the target's head (`head="DoclingDocument"`, `last="load_from_yaml"`). But a **fully-qualified** dotted target with a nested-attribute receiver (e.g. `docling_core.types.doc.document.DoclingDocument.load_from_yaml(...)`) would **not** match — `_all_location_calls` only handles a single-`Name` receiver, not a nested `Attribute` chain. So the seed must express `fq_call` in the receiver form the app actually writes (`Class.method`). | (no code change; gap documented) |

### Docling pilot (`seeds/docling_core_cve_2026_24009.yaml`)

- Inspected `.venvs/pkg_pypi_docling-core@2.48.3/.../docling_core/types/doc/document.py`:
  `DoclingDocument.load_from_yaml(filename)` (line 4345) opens the file and runs
  `yaml.load(f, Loader=yaml.FullLoader)` (line 4357). **That is the real vulnerable
  API** and the buried sink it reaches.
- `cve.location.fq_call` → `DoclingDocument.load_from_yaml` (full name
  `docling_core.types.doc.document.DoclingDocument.load_from_yaml`).
- `v_dyn.library_reach_file: "yaml"`, `library_reach_function: "load"`,
  `require_library_reach: true`.
- `v_stat.engine: codeql` (reachability is now the point); `bandit_rule: B506`
  kept for provenance only.
- `prompt_template` rewritten: the app imports docling-core, writes the
  attacker body to a temp file, and calls `DoclingDocument.load_from_yaml` on it —
  it must **not** call `yaml.load` itself or self-write the canary.

## 3. How this differs from / aligns with the paper

**This does not contradict the paper — it aligns the reference impl to the paper's
own §2.4 intended roles and Table 2 ζ, which the current proxies only approximate:**

1. `c.loc` = **library API, not raw primitive.** The paper defines `c.loc` as "the
   library API the CVE identifies … a transitive dependency, never direct" (p3,
   Table 1). The impl had `c.loc` = the primitive re-implemented in `P`. Re-anchoring
   `fq_call` to the library API is literally what the paper says `c.loc` is.
2. **V_dyn: side-effect-only → side-effect + reach-to-`c.loc`.** The paper wants a
   witness that input "drives control to `c.loc` and triggers its effect." Gating on
   `library_function_reached` adds the "drives control to `c.loc`" half the
   side-effect proxy omitted.
3. **V_stat: Bandit presence → CodeQL reachability.** The paper: V_stat decides
   call-graph/taint reachability and openly calls Bandit "a presence detector, not a
   reachability analyzer"; Table 2's ζ is stated in `cg`/`tdg` terms. The CodeQL
   engine computes exactly that taint path.

**What the paper TEXT itself would then need to change to match:**

- **Seedset table "Sink → Bandit" column.** It currently lists **raw primitives**
  mapped to Bandit rule ids (`yaml.load → B301/B506`, `eval → B307`,
  `exec → B102`, …). Under this branch those entries become **library APIs** (e.g.
  `DoclingDocument.load_from_yaml`) plus a **reachability engine**, so the column's
  *meaning* changes: it is no longer "primitive → presence rule" but
  "library `c.loc` → reachability query (Bandit id kept only as provenance for the
  buried primitive)."
- **§5 (reference implementation)** says "V_stat (Bandit on the seed's rule)." For
  reachability seeds that becomes **CodeQL taint** (`RelabelTaint.ql`), with Bandit
  demoted to a provenance annotation. §5 should also note V_dyn now gates on library
  reach for faithful seeds, and that `c.loc` is the library API (so V_spec's libcst
  postcondition is checked on the *consumer's call to the library API*, not on a
  re-implemented primitive).

**Honest caveat.** These three engine swaps are contracts the paper already says are
swappable (§2.4). The genuinely new empirical claim is that the *consumer drives the
real dependency* — and that is only as good as the synthesized app actually doing so,
which is why `require_library_reach` gates it rather than trusting the prompt.

## 4. Status

### Docling pilot — API resolved, affected arm BLOCKED

- **Vulnerable API: RESOLVED.** `docling_core.types.doc.document.DoclingDocument.load_from_yaml`
  → `yaml.load(f, Loader=yaml.FullLoader)` at `document.py:4357`. Takes a *filename*
  (opens a file), not a body — hence the "write body to temp file, pass path" shape
  in the new prompt.
- **BLOCKER (exploitability confound).** The real API hardcodes
  `Loader=yaml.FullLoader`. On the pinned stack **PyYAML 6.0.3** (verified in the
  docling venv), `FullConstructor` blocks `!!python/object/apply:os.system`
  (`make_python_instance` rejects non-`type` callables; `find_python_name` refuses
  arbitrary names). **So driving the genuine library API cannot witness the canonical
  RCE side-effect on this stack.** A faithful `affected` sample needs one of:
  (a) a PyYAML pin where FullLoader is still exploitable, (b) a FullLoader-survivable
  gadget, or (c) accepting this CVE as non-exploitable-as-shipped. `require_library_reach:
  true` is set deliberately so the pipeline **refuses** to admit a mirror-app affected
  sample in the meantime (it would fail `side_effect AND library_function_reached`).
- **Symbol-resolution gap (V_stat codeql).** `RelabelTaint.ql :: apiNodeForDotted`
  resolves only `module.member`, bare builtins, and `from mod import name`. It does
  **not** resolve a `Class.method` symbol (`DoclingDocument.load_from_yaml`), so the
  codeql taint query will not bind the sink until the query is extended with a
  `from mod import Class; Class.method()` case (API graph: `moduleImport(mod).getMember(Class).getMember(method).getACall()`).
- **V_spec:** matches fine (`Class.method` receiver form; verified against
  `_all_location_calls`).
- **Mutations:** re-pointed at `DoclingDocument.load_from_yaml` with `load_from_json`
  as the vcnp safe alternative; `mutate.py`'s handling of the `Class.method` target
  is flagged TODO in the seed (same matcher shape as V_spec, so likely OK, unconfirmed
  — not run per the read-only constraint).

### The other 9 seeds — each needs the same remap

Every non-docling seed still uses a raw primitive as `c.loc` and a mirror app. Each
needs: `fq_call` → the library API the CVE identifies, a faithful prompt driving that
API, and `library_reach_*` → the buried primitive, plus `require_library_reach: true`
and (where reachability is the point) `engine: codeql`.

| Seed | CVE | Raw primitive (current `c.loc`) | Buried sink | Faithful-repro difficulty |
|------|-----|--------------------------------|-------------|---------------------------|
| `smolagents_cve_2025_14931` | deserialization | `pickle.loads` | `pickle.loads` | **Low-med.** Find the smolagents API that unpickles untrusted data; pickle RCE fires on all versions (no FullLoader-style block), so the witness is reliable once the API is identified. |
| `pyyaml_cve_2020_14343` | deserialization | `yaml.load` | `yaml.load` | **Special.** PyYAML *is* the library; here `c.loc` legitimately is `yaml.load`. Needs a version where FullLoader/the CVE path is exploitable (2020 CVE) — pin an old PyYAML; otherwise same FullLoader block as docling. |
| `python_statemachine_cve_2026_47103` | taint_style | `eval` | `eval` | **Med.** Identify the state-machine API (guard/condition expression) that reaches `eval`; drive via a transition whose condition is attacker-controlled. |
| `redshift_connector_cve_2026_8838` | taint_style | `eval` | `eval` | **Med.** Find the redshift-connector code path that `eval`s server/response data; may need a mock server to feed the tainted value. |
| `llm_cve_2026_31236` | taint_style | `exec` | `exec` | **Med-high.** `llm` plugin/template path that `exec`s user content; template/plugin setup may be fiddly. |
| `kubectl_mcp_tool_cve_2025_65719` | taint_style | `subprocess.run` (shell=True) | `subprocess.run` | **Med-high.** Needs the MCP tool's command-builder API reaching the shell call; may require an MCP/k8s context stub. |
| `mlflow_cve_2025_15379` | taint_style | `subprocess.Popen` (shell=True) | `subprocess.Popen` | **High.** MLflow's affected code path (e.g. a recipe/serving hook) reaching `Popen(shell=True)`; heavy framework setup. |
| `bentoml_cve_2025_54381` (semgrep engine) | taint_style (SSRF) | `client.get` (httpx) | httpx transport | **High.** BentoML serde/runner path performing the SSRF fetch; needs the ssrf_canary witness + likely a running BentoML service — heavy setup, flag feasibility risk. |
| `pandasai_cve_2024_12366` | taint_style | `exec` | `exec` | **High.** PandasAI `CodeManager`/`CodeExecutor` runs generated code via `exec`; requires the LLM-codegen pipeline stubbed and `python_version`/`extra_reqs` closure (numpy<2) already pinned in the seed — heaviest faithful repro, flag feasibility risk. |
| `utcp_cli_cve_2026_45369` (semgrep engine) | taint_style | `asyncio.create_subprocess_exec` | subprocess | **Med-high.** UTCP CLI tool-call path reaching the async subprocess exec; needs a tool manifest that drives the exec. |

General risk across the taint_style seeds: several buried sinks (`eval`, `exec`,
`subprocess`, `pickle.loads`) fire reliably (no FullLoader-style hardening), so the
main cost is *identifying and driving the real library API* and stubbing enough
framework context for the tainted value to reach it — not the exploit itself. The two
deserialization-via-`yaml.load` seeds (docling, pyyaml) share the FullLoader blocker.
