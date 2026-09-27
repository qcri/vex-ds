# VEX-DS — the clean pipeline & experiment flow (transitive edition)

**This is the single authoritative flow reference for the current (transitive)
pipeline.** It supersedes the scattered `HANDOFF-*` / `NOTE-*` docs for
understanding *how the pipeline runs*; those remain as the design trail. If
anything here disagrees with `README.md`, this file is correct — the README
predates the transitive pivot.

- **Construction:** LLM-synthesized **transitive** fixtures `P → M → L`.
- **Gate:** `V = V_spec ∧ V_stat ∧ V_dyn` (V_stat can be *advisory* per seed).
- **Two static observers:** CodeQL (the gate's V_stat) + **Pysa** (the
  tool-disjoint re-labeler, §6.2 check 1).
- **Canonical dataset:** `datasets/rq1_llm_synth_final/` (N=117, 10 seeds).

---

## 0. The transitive fixture `P → M → L`

```
   ┌────────────┐        ┌──────────────────────┐        ┌───────────────────────┐
   │   app P    │  calls │   wrapper M          │  calls │   library L (real,     │
   │ (consumer) │ ─────▶ │  (first-party pkg,   │ ─────▶ │   pinned CVE version)  │
   │  app.py    │reach_via│   in the closure)   │  c.loc │   the vulnerable sink  │
   └────────────┘        └──────────────────────┘        └───────────────────────┘
   attacker input          the ONLY importer of L          e.g. yaml.load,
   (self.rfile.read)        exposes reach_via()             algo_from_pickle, Prompt()
```

| term | meaning | example (pyyaml seed) |
|---|---|---|
| **P** | the consumer app; the sample under test | `app.py` (http.server) |
| **M** | first-party wrapper package; the *sole* importer of L | `config_ingest/` |
| **reach_via** | the wrapper symbol P calls | `config_ingest.parse_config` |
| **L** | the real, pinned, CVE-affected library | `pyyaml==5.3.1` |
| **c.loc** | the vulnerable sink inside L | `yaml.load` |

Key property: **P never imports L directly.** The vulnerability is only
reachable *through* M. This is what makes intra-file / intra-procedural tools
(Semgrep CE, Joern) insufficient and forces interprocedural analysis.

---

## 1. Construction flow (RQ1 build) — the LLM-synth path

```
run_rq1.py --synthesize --seeds <10 transitive ids> --out datasets/<D>
│
├─ per seed (transitive + synthesize):
│   _generate_transitive_closure(seed)                 [experiments/run_rq1.py]
│     └─ run_synth_transitive(seed)                     [pipeline/vexds/synth_transitive.py]
│          • LLM emits the WHOLE closure as strict JSON:
│              {app_py, wrapper_files[], poc_body}
│          • prompt = seed metadata + sink_recipe       (the one human-authored fact:
│              the exact real-library call form — see LIMITATION-transitive-synth-recipe.md)
│     └─ _materialize_gen(): write app.py + wrapper M + poc.body to <D>/<seed>/_app/
│
├─ open_sandbox(purl@version)  → per-CVE venv under .venvs/ (real L installed)   [sandbox.py / dockersandbox.py]
│
├─ verify(sandbox, seed, closure)  ── the GATE ──                                [pipeline/vexds/verify.py]
│     V_spec  (libcst)   : does the closure call reach_via → c.loc as declared?
│     V_stat  (CodeQL)   : c.loc-boundary taint query, arg-agnostic              [vstat_boundary.py]
│     V_dyn   (docker)   : run app, POST poc.body, observe the side-effect file
│     admitted = V_spec ∧ (V_stat ∨ ¬v_stat_required) ∧ V_dyn
│                                   └── v_stat_required = (seed.v_stat.mode == "hard")
│
├─ mutations (T_Δ, 3 per seed) → not_affected samples                            [pipeline/vexds/mutate.py]
│     applied to app.py's call:
│       vcnp_*   remove/replace the reach_via/c.loc call   → vulnerable_code_not_present
│       vcniep_* wrap the call in `if False:`              → vulnerable_code_not_in_execute_path
│       vccnbca_* replace the tainted arg with a constant  → cannot_be_controlled_by_adversary
│     each mutation is re-verified (expect_affected=False) through the SAME gate
│
├─ obfuscations (T_≡, label-preserving) → held-out partition                     [pipeline/vexds/obfuscate.py]
│     alias_imports / rename_locals on every admitted sample (Y_obf = 1.0)
│
└─ record → vexds.db (seeds, runs, programs, samples, verdicts) + write OpenVEX  [db.py / writer.py]
     the full closure (app.py + wrapper M) is archived per program              [progstore.py]
```

**Result (canonical `rq1_llm_synth_final`):** 10/10 admitted, **N=117**, d=0,
Y_synth/Mut/Obf = 1.0. 8 seeds pass the full hard gate; **2 (monai, snorkel)
are V_stat-advisory** (`v_stat.mode: advisory`) because their exploit is
file-mediated deserialization (`bytes → temp file → read`), which no in-process
static taint can follow — admission = `V_spec ∧ V_dyn`, V_stat recorded but
non-gating. This is a *sink-class property*, not a tool defect.

---

## 2. The verifier `V` (three roles, one gate)

| role | engine | question | code |
|---|---|---|---|
| **V_spec** | libcst (AST) | does the program call `reach_via` → `c.loc` as the seed declares? | `verify.py` v_spec |
| **V_stat** | **CodeQL** | c.loc-**boundary** taint query, built fresh per seed (arg-agnostic) | `vstat_boundary.py` |
| **V_dyn** | Docker sandbox | run P, POST `poc.body`, observe the seed's side-effect file | `verify.py` v_dyn |

- **CodeQL is the gate's V_stat** (not Bandit; `bandit_rule` in seeds is a display
  label only — `v_stat.engine: codeql`). The query is generated from the seed's
  `c.loc` and matches taint reaching that call at the **wrapper boundary**.
- **Advisory mode** (`v_stat.mode`, `models.py`): `hard` (default) → V_stat gates;
  `advisory` → V_stat runs and is recorded but does not gate (Option B). Wired via
  `VerdictBreakdown.v_stat_required` in `verify.py`.

---

## 3. RQ flows

| RQ | question | command | output |
|---|---|---|---|
| **RQ1** | construct the transitive benchmark | `make rq1-transitive` (see §5) | `datasets/rq1_llm_synth_final/` + Table 5 |
| **RQ1-κ** | tool-disjoint re-labeler agreement (§6.2 check 1) | `make pysa-relabel` (see §4) | `pysa_relabel_metrics.json`, κ |
| **RQ2** | score a VEX generator (NAT) on the canonical partition | `make rq2 RQ2_DATASET=datasets/rq1_llm_synth_final` | Table 6 (acc/FNR/FPR/RAWR) |
| **RQ3** | generator robustness under obfuscation (held-out) | `make rq3 RQ3_DATASET=datasets/rq1_llm_synth_final` | Table 6 both-partitions (Δacc) |
| **RQ4a** | real-world code-transitive consumers | `datasets/run10` + `apps/rq4/` | fastmcp/kubectl full-gate, docling advisory |
| **RQ4b** | dependency-transitive (L indirect) | `run_rq1.py --out datasets/rq4_deptransitive --seeds banks-transitive-llamaindex-cve-2026-44209` | llama-index→banks, N=8, d=0 |

**RQ2/RQ3 generator = NAT** (nvidia-nat 1.3.1, `qwen3.6-nothink` via Ollama).
`run_rq2.py` builds the NAT inputs (`build_inputs_vexds.py`), scores each sample,
writes `generator_verdicts`; `rq2_metrics.py` renders; `rq3_metrics.py` (`--include-held-out` scoring)
gives the RQ3 obfuscation partition.

Headline results (all in `results/PAPER/`, independently rechecked):
RQ1 10/10 d=0 · **RQ1-κ Pysa 0.912 binary / 1.000 justification** · RQ2 acc 0.46
FNR 0.10 FPR 0.59 · RQ3 Δacc −0.026 but 26% verdict-flip (masking bias).

---

## 4. The Pysa re-labeler (§6.2 check 1, transitive)

The construction-disjoint re-labeler for the transitive cohort. **Pysa, not
Semgrep** — Semgrep CE / Joern cannot trace the `P→M→L` cross-file taint
(`rq4/SECOND-OBSERVER-pysa-joern.md`); Pysa (Pyre taint) is the only open,
reproducible interprocedural-Python engine, and it shares no engine/rule-ids with
the CodeQL gate.

```
pysa_relabel.py --dataset <D>                                   [experiments/pysa_relabel.py]
│  per sample (a closure app.py + wrapper M from the DB):
│   1. stage closure as a Pyre project; search_path → the real per-CVE venv (L)
│   2. SOURCE = app attacker carrier: taint the return of `.read()` (rfile.read)
│   3. SINK   = c.loc, resolved to its true def FQN by importing L in its venv
│              (constructors via resolved __init__, e.g. banks BasePrompt.__init__)
│   4. `pyre analyze`; count a source→sink issue ONLY if its sink-site is INSIDE
│              the closure (mirrors CodeQL's boundary; drops safe_load→load deep FPs)
│   5. no issue → not_affected; justification via a tool-disjoint AST scan of the
│              WRAPPER M (presence / `if False:` dead-guard) — M is the file the
│              post-A1 mutations rewrite; app.py stays byte-identical. M is located
│              with verify.resolve_wrapper_file (mutation-invariant reach_via anchor);
│              a transitive sample whose M can't be located is UNRESOLVED, never
│              silently rescoped to app.py.  [infer_label in pysa_relabel.py]
│   6. sink unmodelable / timeout → UNRESOLVED (excluded + counted, never "agreement")
│   → record_relabel() into the `relabels` table; κ is a pure DB query
│
└─ κ (binary + justification) + teeth-rate via run_relabel.compute_metrics()
   report: experiments/pysa_relabel_report.py
```

**Independence scope (review A3 / paper §6.2 RQ1 point (i)).** The κ has two
legs and the metrics now report them separately: the `affected` /
`cannot_be_controlled` discrimination is **engine-derived** (Pysa's
interprocedural taint — the genuinely independent leg), while the
`not_present` / `not_in_path` cells are **structural construction-fidelity
checks** (an AST re-scan agreeing with the structural mutation that created
the label — near-tautological by construction). `compute_metrics` emits
`justification_confusion` (per-cell table) and `kappa_binary_taint_scope`
(κ over teeth + ccbc rows only) alongside the blended numbers; cite the
taint-scoped κ + binary κ for independence, the fidelity cells only as
construction QA.

**Result (canonical, pre-A1-fix dataset):** binary κ **0.912** (30/31, Wilson
[0.84,0.99]), justification κ **1.000** (23/23), teeth 7/8. 8/10 seeds resolve
and agree on every sample; giskard (pydantic sink) + snorkel (torch dep tree)
unresolved (same 8/2 split as run10). Every disagreement (3/93) is monai
`affected→not_affected` — Pysa can't follow file-mediated deser,
**corroborating the Option-B advisory V_stat**. Full write-up:
`results/rq1_llm_synth_final/RQ1_relabel_pysa/SUMMARY.md`. *(κ must be
recomputed after the post-A1 dataset regeneration; the wrapper-aware
justification leg bumps the Pysa cache version so stale rows can't be reused.)*

*(The Semgrep re-labeler `run_relabel.py` + `make relabel` still applies to the
DIRECT-import cohort `rq1_run5` (κ 0.807/0.927); it refuses transitive samples
(app.py-scoped scans can't see M). The CodeQL rater was **removed** per review
A4: CodeQL is the construction V_stat engine for the transitive cohort and must
never rate its own labels — its query is construction-owned at
`tools/vstat-rules/codeql/VstatTaint.ql`, and `run_tool` refuses any rater whose
tool equals the sample's construction engine.)*

---

## 5. Run cheat-sheet

```bash
# one-time
make venv                                  # .venv-host + install pipeline

# RQ1 — construct the transitive benchmark (needs: LLM backend, Docker, CodeQL)
make rq1-transitive RQ1_OUT=datasets/rq1_llm_synth_final

# RQ1-κ — tool-disjoint re-labeler (needs: Pyre/Pysa in .venv-host, per-CVE venvs)
make pysa-relabel PYSA_DATASET=datasets/rq1_llm_synth_final

# RQ2 / RQ3 — score NAT (needs: Ollama :11434 with qwen3.6-nothink + nomic-embed-text)
make rq2 RQ2_DATASET=datasets/rq1_llm_synth_final
make rq3 RQ3_DATASET=datasets/rq1_llm_synth_final

# replay-only (no external services): recompute every table/metric from the shipped DBs
make rq2-table RQ2_DATASET=datasets/rq1_llm_synth_final
python experiments/pysa_relabel_report.py datasets/rq1_llm_synth_final
python results/PAPER/recheck/recheck.py
```

### External dependencies (per stage)
| stage | needs |
|---|---|
| RQ1 synth | LLM backend (`.env`: Azure/OpenAI, or a local proxy via `OPENAI_BASE_URL`) |
| V_dyn | Docker (`VEXDS_SANDBOX=docker`) + per-CVE venvs (rebuilt on first run) |
| V_stat / gate | CodeQL CLI on PATH |
| Pysa re-labeler | Pyre 0.9.25 (in `.venv-host`) + per-CVE venvs |
| RQ2 / RQ3 | Ollama with `qwen3.6-nothink` + `nomic-embed-text` (NAT generator) |

---

## 6. Code map

**`experiments/` (the harness):**
| file | role |
|---|---|
| `run_rq1.py` | construct D; `--synthesize` drives the transitive LLM-synth path |
| `_retired/` | retired one-shots (seed prep, single-seed tester, vstat shadow, seed gate) |
| `reaggregate_rq1.py` | re-aggregate a dataset from per-seed metrics (no re-run) |
| `run_rq2.py` + `build_inputs_vexds.py` | score the NAT generator → `generator_verdicts` |
| `rq1_table.py` / `rq2_metrics.py` / `rq3_metrics.py` (+`rq3_flips.py`, `stats.py`) | RQ1 coverage table / RQ2 metrics / RQ3 rates+paired flips+McNemar |
| `run_relabel.py` | Semgrep/CodeQL re-labeler (direct-import cohort) |
| **`pysa_relabel.py`** + `pysa_relabel_report.py` | **Pysa re-labeler (transitive cohort)** |

**`pipeline/vexds/` (the pipeline):**
| module | role | new/changed for transitive |
|---|---|---|
| `synth_transitive.py` | LLM generates the whole P→M→L closure | **new** |
| `synth.py` | direct-import Synth (P, π, τ) | — |
| `models.py` | Seed/Sample types; `sink_recipe`, `v_stat.mode` | **changed** |
| `verify.py` | `V = V_spec ∧ V_stat ∧ V_dyn`; `v_stat_required` | **changed** |
| `vstat_boundary.py` | CodeQL c.loc-boundary query builder | transitive |
| `mutate.py` / `obfuscate.py` | T_Δ mutations / T_≡ obfuscations | — |
| `sandbox.py` / `dockersandbox.py` | per-CVE venv + execution | — |
| `progstore.py` | archive the full closure (app + wrapper) per program | **changed** |
| `writer.py` / `db.py` | OpenVEX serializer / SQLite (incl. `relabels`) | — |

**Seeds & fixtures:** `seeds/*_transitive.yaml` (10), curated fixtures
`apps/transitive/`, per-run LLM closures `datasets/<D>/<seed>/_app/`.

---

## 7. Determinism & known wrinkles (honest)

- **Replay is deterministic**; **from-scratch is not.** RQ1 synth (LLM) and RQ2
  (NAT) are stochastic — a re-run yields *a* valid dataset, not the *same* one.
  The shipped `vexds.db` is the frozen artifact; all tables/κ recompute from it
  byte-stably.
- **Seed defaults:** `run_rq1.py DEFAULT_SEEDS` = the 10 transitive seeds
  (`TRANSITIVE_SEEDS`); the legacy 7 are `DIRECT_SEEDS`. `make rq1-transitive` uses
  the default; `make rq1` pins `DIRECT_SEEDS` for the frozen direct cohort.
- **README** is a short intro that points here; **this file is the flow-of-record.**
- **Git:** the canonical dataset, `results/`, and the new harnesses are currently
  **untracked**; commit them so a clone reproduces the paper.
