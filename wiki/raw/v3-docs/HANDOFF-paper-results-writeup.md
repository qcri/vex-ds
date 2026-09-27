# HANDOFF — writing the RESULTS section (LLM-synth transitive benchmark)

> **ONE ENTRY POINT: `results/PAPER/` (`results/PAPER/INDEX.md`).** It bundles the recheck
> (`recheck/`), the failure investigations (`investigations/`), and pointers to every per-RQ
> result dir + dataset + handoff. Everything referenced below lives under it.

All numbers below were **independently rechecked** (2026-07-13) by recomputing from raw
DB rows / per-seed files and diffing against the stored metrics JSONs
(`results/PAPER/recheck/recheck.py` + `recheck_output.txt`; definitions lifted verbatim from
`experiments/table6.py`). Status: **all reconcile**, with one N convention note (see §0).

Datasets:
- `datasets/rq1_llm_synth_final/` — RQ1/RQ2/RQ3 (LLM-synthesized 10-seed cohort) + `vexds.db`
- `datasets/rq4_deptransitive/` — RQ4 dependency-transitive (llama-index→banks)
Consolidated: `results/PAPER/` (bundle) → `results/rq1_llm_synth_final/`,
`results/rq4_dependency_transitive/`, `results/run10/RQ4_realworld_consumers/`.

---

## §0 — N convention (DECIDE THIS FIRST, apply consistently)
- **117** = actual samples in the dataset/DB = what RQ2/RQ3 scored. **Use this as N.**
- **118** = `rq1_metrics.json:N_total_samples`; over-counts by 1 because ply's
  `vcnp_drop_picklefile` mutation was **inapplicable** to the LLM-generated wrapper
  (`applied=False`, no sample written). It is a mutation *attempt*, not a sample.
- Recommendation: report **N=117 samples** and add one sentence: *"one of 30 planned
  status-changing mutations (ply/vcnp) was structurally inapplicable to the synthesized
  wrapper and was skipped, yielding 29 not_affected mutants."* Do the same audit on run10
  (N=110) before cross-comparing.

---

## §1 — RQ1: the dataset can be **LLM-synthesized**, not hand-authored
**Claim:** the construction pipeline synthesizes faithful, verifiable transitive `P→M→L`
samples by LLM (`claude-opus-4-6`), admitting only what passes `V=V_spec∧V_stat∧V_dyn`.

| Metric | Value (verified) |
|---|---|
| Seeds admitted | **10 / 10** |
| Samples N | **117** (aggregate reports 118; see §0) |
| Verifier disagreement d | **0.0** (0/117) |
| Y_synth / Y_mut / Y_obf | **1.0 / 1.0 / 1.0** (Y_mut=29/29, Y_obf=78/78) |
| Distinct not_affected justifications | 3 (vcnp, vcniep, vccnbca) |
| Admission split | **8 full hard-gate** + **2 V_stat-advisory** (monai, snorkel; file-mediated) |

**Compare to hand-curated run10** (N=110, 10/10, d=0): same quality, but **LLM-built**.
Yield story to tell: metadata-only prompt **3/10** → +per-seed `sink_recipe` **6/10** →
+constructor-c.loc (ai-prompter, banks) + base64-PoC fix + Option-B advisory (monai,
snorkel) → **10/10**. (This is the RQ1 narrative: *what knowledge the LLM needs, made
explicit.*) Provenance: every program archived in `vexds.db` WITH its wrapper.

**Limitation to state:** `sink_recipe` (the real library-call form) is **human-authored** —
one manual input to an otherwise automated pipeline. Future work = grounded recon agent
reading `L`. (`docs/LIMITATION-transitive-synth-recipe.md`.)

---

## §2 — RQ2: NAT scoring (canonical, 39 samples) — reproduces run10
**Generator:** NVIDIA NAT (nvidia-nat 1.3.1), model **qwen3.6-nothink** (de-confounded
from the claude-opus-4-6 synth model).

| Metric | LLM-synth (verified) | run10 |
|---|:--:|:--:|
| Status accuracy | **0.46** (18/39) | 0.46 |
| FNR (miss affected) | **0.10** (1/10) | 0.18 |
| FPR (false alarm) | **0.59** (17/29) | 0.57 |
| RAWR (right status, wrong reason) | **0.67** (6/9) | 0.80 |
| Off (out-of-vocab) | 4/39 | — |
| per-just acc | vcnp .11 (1/9) · vcniep .20 (2/10) · vccnbca .00 (0/10) | .00/.20/.00 |

**Definitions (state them explicitly; FNR & FPR reported SEPARATELY, never as one F1):**
- FNR = P(pred ≠ affected | truth affected); FPR = P(pred affected | truth not_affected).
- RAWR = among status-correct & truth-not_affected, fraction with wrong justification.
- Off = predictions whose justification is outside the CISA vocab.

**Claim:** NAT reproduces on the LLM-built set exactly as on the curated one → validates
the synthesized dataset as a benchmark. Story: NAT detects the API is *present* (low FNR)
but cannot reason about *exploitability* (FPR 0.59, per-just ≈0) — it answers "is the sink
present?" not "is it reachable/controllable here?", which is the whole VEX question.
Confusion matrix: `results/rq1_llm_synth_final/RQ3_obfuscation_robustness/table6_both.txt`
(scope=canonical block).

**Forensic evidence to cite** (`results/PAPER/investigations/RQ2_nat_failure_forensics.md`):
- The 17 FPs span all 3 mutation classes; NAT **explicitly acknowledges the mitigation then
  dismisses it** — e.g. giskard `vcniep_dead_guard`: *"Although the specific `ChatWorkflow.chat`
  method is **not invoked**, the application … passes it directly … → exploitable"*; monai
  `vcnp_remove`: *"contains a pickle deserialization vulnerability via `algo_from_pickle`"* for
  code that was **deleted**. This is the concrete proof of sink-presence-not-reachability.
- **Two distinct failure modes, don't merge them:** (1) FPR over-trigger (above); (2) an
  **intel-gap abstention** — the lone FN **and** all 3 Off are the *same seed* `ai-prompter`
  (obscure CVE): NAT returns `insufficient_intel` on all 4 ai-prompter samples ("CVE not
  existing or not enough gathered intel"). So the FN is *abstention*, not a wrong "safe" call.
- RAWR 6/9: even when status is right the CISA bucket is often wrong (some defensibly — banks
  sandbox rewrite → NAT says `inline_mitigations_already_exist` vs our `vcnp`).

---

## §3 — RQ3: obfuscation robustness (held-out 78, combined 117)
| Scope | acc | FNR | FPR | RAWR | Off |
|---|:--:|:--:|:--:|:--:|:--:|
| canonical (39) | 0.462 | 0.10 | 0.586 | 0.667 | 4/39 |
| held-out/Obf (78) | 0.436 | 0.35 | 0.534 | 0.857 | 8/78 |
| combined (117) | 0.444 | 0.267 | 0.552 | 0.80 | 12/117 |

**Δacc = 0.436 − 0.462 = −0.026** (verified). **Do NOT call this "robust."** The flat Δacc
is a **cancellation artifact** — the forensic flip analysis
(`results/PAPER/investigations/RQ3_obfuscation_forensics.md`) shows obfuscation flips NAT's
status on **20/78 (26%)** of samples vs their un-obfuscated parent, **14 in the masking
direction** (affected→not_affected) vs 6 new alarms. That masking bias is why held-out **FNR
jumps 0.10 → 0.35** (e.g. snorkel's real vuln goes affected→not_affected under both
obfuscators). Correct framing:
> *NAT's aggregate accuracy is stable under obfuscation (Δacc = −0.026), but this hides
> substantial per-sample instability: 26% of verdicts flip, ~70% of them masking signal,
> pushing held-out FNR to 0.35.*
Consistent with RQ2: NAT keys on surface sink-presence, so renaming/aliasing perturbs those
shallow features. All held-out samples are label-preserving (RQ1 Y_obf=1.0), so any Δ is the
generator's, not the dataset's.

---

## §4 — RQ4: real-world consumers (two sub-claims — keep them separate)

### §4a Code-transitive real-CVE consumers (`results/run10/RQ4…`)
| Consumer | Vulnerable lib | CVE | CWE | Gate |
|---|---|---|---|---|
| fastmcp-openapi (25k★) | fastmcp 3.1.0 | CVE-2026-32871 | 918 SSRF | ✅ full gate + Mut 3/3 + Obf 8/8 |
| kubectl-mcp | kubectl-mcp-tool 1.1.0 | CVE-2025-65719 | 78 cmd-inj | ✅ full gate + Mut 3/3 + Obf 8/8 |
| docling-eval (76★) | docling-core 2.48.3 | CVE-2026-24009 | 502 deser | ⚠️ V_dyn-affected, V_stat=0 advisory |
**Honest scope:** these are **code-transitive** — app→first-party wrapper→CVE lib, where the
CVE lib is a **direct pin**. Do NOT call them dependency-transitive.

### §4b Dependency-transitive (the strong claim) — `datasets/rq4_deptransitive/`
**app → `llama-index-core` (real pkg M) → `banks` (indirect L) → jinja SSTI**, CVE-2026-44209 (CWE-94).
| Metric | Value (verified) |
|---|---|
| Admitted | 1/1, N=8, d=0, Mut 3/3, Obf 4/4 |
| Affected verdict | V_spec=1, **V_stat=0 (advisory)**, V_dyn=1 → **admitted** |
| V_dyn | side_effect `/tmp/vexds_pwned` + `library_function_reached=True` (real SSTI in banks) |
| Indirectness | `pip show banks` → **Required-by: llama-index-core**; app declares only llama-index-core |

**Claim:** `banks` sits ≥2 hops below the app via a **genuine third-party package** — this is
dependency-transitive, not code-transitive. V_stat is advisory because the taint crosses
llama-index's `RichPromptTemplate` **pydantic v2 attribute** (compiled-core field-store),
a real-package hop CodeQL doesn't follow — a *general framework model recovers it*, proving
it's not a fundamental dead end (`results/rq4_dependency_transitive/CODEQL_pydantic_finding.md`).
Evidence: `results/rq4_dependency_transitive/{SUMMARY.md,evidence_banks_indirect.txt}`.
Secondary candidate docling→docling-core was **rejected** (no public API feeds untrusted
input to the yaml sink; `docling_NOT_FEASIBLE.md`).

---

## §5 — Cross-cutting method points to include
- **V_stat advisory (Option B):** for file-mediated deserialization (monai, snorkel in RQ1;
  docling in RQ4a; the pydantic hop in RQ4b) the exploit crosses `bytes→file→read` or a
  compiled field-store — a boundary **no static in-process taint (CodeQL *or* Pysa) can
  follow**. So V_stat=0 is honest, admission = V_spec∧V_dyn, V_stat recorded but non-gating
  (`v_stat.mode: advisory`). This is a *sink-class property*, not a tool defect.
- **Tool-disjoint re-labeler = Pysa (§6.2 check 1) — RUN on THIS cohort.** The abstract's
  κ blank for `rq1_llm_synth_final` is now filled: **binary κ 0.912** (almost perfect, 30/31,
  Wilson [0.84,0.99]), **justification 23/23**, teeth 7/8. **Scope the justification claim
  per §RQ1 point (i)** (review A3): Pysa's taint re-derives the binary status and the
  cannot_be_controlled cell; not_present / not_in_execute_path are assigned by a structural
  AST scan of the mutated wrapper M — a construction-fidelity check, not a second engine —
  so the independence claim rests on binary κ + the taint-scoped κ
  (`kappa_binary_taint_scope` / `justification_confusion` in `pysa_relabel_metrics.json`),
  never on the blended justification 1.000 alone. Pysa (Pyre taint) is the correct
  re-labeler for the transitive cohort — Semgrep CE / Joern cannot trace `app→M→L` taint
  (`rq4/SECOND-OBSERVER-pysa-joern.md`), so `run_relabel.py` (Semgrep) does NOT apply here;
  CodeQL is excluded as a rater outright (review A4: it is the construction V_stat engine).
  8/10 seeds resolve and agree on every sample; giskard (pydantic `BaseModel` sink) + snorkel
  (torch dep tree) are **unresolved** (excluded + counted) — the same 8/2 split as run10.
  Evidence: `results/rq1_llm_synth_final/RQ1_relabel_pysa/`; harness `experiments/pysa_relabel.py`;
  117 rows in the `relabels` table. **Reproduce:**
  `.venv-host/bin/python experiments/pysa_relabel.py --dataset datasets/rq1_llm_synth_final`.
  - **The κ corroborates Option B:** *every* disagreement (3/93) is monai `affected→not_affected`
    — Pysa (static) cannot follow the file-mediated `bytes→file→read` taint, independently
    reproducing the exact V_stat blind spot that makes monai advisory. A static second observer
    disagreeing on monai is the predicted, honest outcome; V_dyn is what catches it.
  - Report κ as § 6.2's number for the transitive cohort; cite the run5 Semgrep κ (0.807/0.927)
    only as the *direct-import* comparison, NOT as this cohort's number (that was the reviewer trap).
- **Bandit is inert** for all transitive seeds (`v_stat.engine: codeql`); the `bandit_rule`
  (B701/B301/…) is a display label only — don't describe V_stat as Bandit-based.

---

## §6 — Provenance / reproducibility (put in an artifact/appendix)
- RQ1: `experiments/run_rq1.py --synthesize` → `pipeline/vexds/synth_transitive.py`;
  re-aggregate merged builds with `experiments/reaggregate_rq1.py`.
- RQ2/RQ3: `experiments/run_rq2.py [--include-held-out]` + `experiments/rq2_metrics.py` / `experiments/rq3_metrics.py` (rates + paired flips + McNemar).
- RQ4b staged verify: `experiments/run_rq1.py --out datasets/rq4_deptransitive --seeds banks-transitive-llamaindex-cve-2026-44209`.
- Recheck harness: `scratchpad/recheck.py` (recomputes N/d/FNR/FPR/RAWR/Δacc from raw rows).
- Seeds: `seeds/*_transitive.yaml` (+ `synth.sink_recipe`, `v_stat.mode`); fixtures under
  `apps/transitive/` (curated) — note the LLM-generated closures live under each dataset's
  `<seed>/_app/` and are archived in the DB.

## §7 — Figures/tables to produce
1. RQ1 table (per-seed: class, N, V_stat mode, admitted) — from `RQ1…/SUMMARY.md`.
2. RQ2 confusion matrix (canonical) — from `table6_both.txt`.
3. RQ2 vs run10 side-by-side (acc/FNR/FPR/RAWR) — shows reproduction.
4. RQ3 canonical-vs-held-out with Δacc.
5. RQ4 two-tier table (code-transitive §4a + dependency-transitive §4b).
6. Yield-progression bar (3/10 → 6/10 → 10/10) — the RQ1 "what the LLM needs" story.

## §8 — Numbers NOT to overstate (reviewer traps)
- Don't say "fully automated dataset" — `sink_recipe` is human-authored (limitation).
- Don't say "10/10 pass the hard gate" — 8 do; 2 are V_stat-advisory (be explicit).
- Don't conflate §4a (code-transitive) with §4b (dependency-transitive).
- Don't report a single F1 — FNR and FPR separately.
- Don't say "robust to obfuscation" — 26% flip, masking bias (§3).
- N=117 (samples), not 118 (see §0).
- **κ for this cohort is the Pysa 0.912 / 1.000 (§5), NOT run5's Semgrep 0.807 / 0.927.**
  run5 is direct-import; citing it as the transitive cohort's κ is wrong (the relabels table
  for `rq1_llm_synth_final` was empty until the Pysa sweep). Report κ over the **93 resolved**
  samples and state the **24 unresolved** (giskard+snorkel) explicitly — never silently drop them.

---

## §9 — Pipeline flow + code map (the NEW LLM-synth path)

### 9.1 The new flow, end to end (RQ1 `--synthesize`)
```
run_rq1.py --synthesize --seeds <...>            # experiments/run_rq1.py
  └─ per seed:  run_seed(..., synthesize=True)
     ├─ _generate_transitive_closure(seed)        # NEW, in run_rq1.py
     │    loop ≤ retry-budget:
     │      run_synth_transitive(seed)            # pipeline/vexds/synth_transitive.py
     │        → LLM (claude-opus-4-6) emits JSON {app_py, wrapper_files, poc_body|poc_builder}
     │          from seed METADATA + seed.synth.sink_recipe   (prompt built in _build_task)
     │      _materialize_gen()                     # write closure → <out>/<seed>/_app/ + copy lockfile
     │      retarget temp seed: app.source→_app/, canonical_payload→LLM poc
     │      open_sandbox(app_spec=_app) + verify(expect_affected=True)   # admitted?
     │    → returns synth(LLM provenance) + affected VerdictBreakdown on first admit
     ├─ open FINAL sandbox over the admitted _app/ closure  (image cached by content hash)
     ├─ affected sample  → write_sample + record_program (archives WRAPPER via progstore)
     │                   → _emit_obfs()  (obfuscations of affected, each re-verified)
     └─ for each mutation spec (vcnp/vcniep/vccnbca):
          apply_mutation(synth.app_py, spec, seed)  # AST transform of app.py's reach_via call
          verify(expect_affected=False, justification=...) → not_affected?
          record + _emit_obfs()
  └─ aggregate() → <out>/rq1_metrics.json     (merged builds: reaggregate_rq1.py)
```
Gate inside every `verify()` call (`pipeline/vexds/verify.py`):
`admitted = V_spec ∧ (V_stat ∨ ¬v_stat_required) ∧ V_dyn`
- **V_spec** — libcst: app/closure contains a call to `c.loc` / `reach_via` alias.
- **V_stat** — CodeQL c.loc-boundary taint over app+M+L (`vstat_boundary.boundary_query`,
  built fresh from the seed). `v_stat.mode: advisory` ⇒ `v_stat_required=False` (file-mediated).
- **V_dyn** — Docker: run app, fire PoC, check side-effect file + `library_function_reached`.

The two OTHER RQ1 branches share all downstream code: `stage_affected()` (staged real-package
fixtures, e.g. RQ4b — reads a committed `app.py`, no LLM) and `synth_with_retry()`
(single-purl direct-import LLM synth, `pipeline/vexds/synth.py`).

### 9.2 RQ2 / RQ3 flow
```
run_rq2.py --dataset <D> [--include-held-out]     # experiments/run_rq2.py
  ├─ build_inputs_vexds.py  → NAT input JSON per sample (CVE + app+M git repo + SBOM)
  ├─ run NAT (ollama qwen3.6-nothink @ :11435) per sample → record generator_verdicts
rq2_metrics.py --dataset <D>  /  rq3_metrics.py   # renamed from table6.py
  → confusion matrix + FNR/FPR/RAWR/per-just; writes rq2_metrics.json / rq3_metrics.json
```
RQ4b verify (staged, real package): `run_rq1.py --out datasets/rq4_deptransitive --seeds
banks-transitive-llamaindex-cve-2026-44209` (NO `--synthesize`).

### 9.3 Where the RQ scripts live — `experiments/`
| Script | Role |
|---|---|
| `run_rq1.py` | RQ1 construction; `--synthesize` = LLM-synth transitive (has `_generate_transitive_closure`, `_materialize_gen`) |
| `reaggregate_rq1.py` | re-aggregate a dataset from per-seed metrics.json (merged/incremental builds) |
| `_retired/synth_transitive_run.py` | RETIRED: single-seed tester, superseded by run_rq1.py --synthesize |
| `run_rq2.py` | RQ2 NAT scoring (`--include-held-out` = RQ3) |
| `build_inputs_vexds.py` | builds the NAT input JSON (CVE + source repo + SBOM) |
| `rq2_metrics.py` / `rq3_metrics.py` | RQ2 metrics / RQ3 rates + paired flips + McNemar (renamed from `table6.py`) |

### 9.4 Where the implementation lives — `pipeline/vexds/`
| Module | Role |
|---|---|
| `models.py` | seed schema: `Seed`, `AppSpec`, `SynthSpec` (**+ `sink_recipe`**), `VStatSpec` (**+ `mode: hard/advisory`**), `VDynSpec`, `VerificationSpec` |
| `synth_transitive.py` | **NEW** — `run_synth_transitive()` + `_build_task()` (seed-driven prompt with sink_recipe) |
| `synth.py` | single-purl LLM synth (`run_synth`, backends, `_run_poc_builder`) |
| `mutate.py` | AST mutations (`apply_mutation`; keys on `fq_call`/`reach_via`) |
| `obfuscate.py` | AST obfuscators (alias-imports, rename-locals) |
| `verify.py` | the V gate; `VerdictBreakdown.admitted` (**+ `v_stat_required`**); host + `_verify_docker` |
| `vstat_boundary.py` | CodeQL c.loc-boundary query builder (`boundary_query`, arg-agnostic sink) |
| `sandbox.py` / `dockersandbox.py` | `open_sandbox` (host/docker); per-CVE / per-app image build; `_stage_app_source` |
| `progstore.py` | program archiver — `materialize()` + `_copy_wrapper_packages()` (persists wrapper M) |
| `db.py` | SQLite: `runs/programs/verdicts/samples/generator_verdicts` (`Recorder`) |
| `writer.py` | per-sample JSON writer |

### 9.5 Seeds & fixtures
- Seeds: `seeds/*_transitive.yaml` — carry `synth.sink_recipe`, `cve.location.{fq_call,reach_via,transitive}`, `verification.v_stat.mode`, `app:` block. RQ4b: `seeds/banks_transitive_llamaindex_cve_2026_44209.yaml`.
- Curated fixtures: `apps/transitive/<seed>/`; RQ4a: `apps/rq4/<consumer>/`; RQ4b real-package app: `apps/llamaindex/`.
- LLM-generated closures (per run) are archived in each dataset's `vexds.db` and under `<seed>/_app/`.
