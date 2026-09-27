# Decision — CodeQL V_stat runs in SHADOW MODE (Option C)

Branch: `jkhelif/transitive-vstat-shadow`. Supersedes the "hard gate now" reading of
[HANDOFF-transitive-synth-codeql-verifier.md](HANDOFF-transitive-synth-codeql-verifier.md).

## The decision
CodeQL V_stat is **advisory (shadow)**, not a hard admission gate — for now.
- **Admission gate = V_dyn `require_library_reach`** (+ V_spec `reach_via`). Unchanged.
- **V_stat = CodeQL app→L witness, logged as evidence (ζ), never rejects a fixture.**
- The hard gate is a **deferred target**, flipped ON only when the go/no-go metric
  below is satisfied on ≥5 seeds.

## Why (measured, not assumed)
Best-attempt-per-seed over the 4 probe seeds
([datasets/transitive_synth/](../datasets/transitive_synth/)):

| bar | rule | count | admits |
|-----|------|:---:|--------|
| exploit fired (naive) | sentinel wrote witness | 3/4 | pyjwt, smolagents*, apscheduler* |
| **no gate** | V_dyn faithful (L code reached) | **1/4** | pyjwt |
| **the gate** | CodeQL app→L path | **1/4** | fastmcp |
| **hard gate** | V_dyn ∧ CodeQL | **0/4** | — nothing |

`*` = fake (sink ran in the wrapper, not L; V_dyn correctly rejects).

**A hard `V_dyn ∧ CodeQL` gate admits ZERO fixtures on the current seeds** — not because
both are strict, but because they succeed on *disjoint* seeds:
- **pyjwt** — real SSRF, `urlopen<-jwks_client.py:108`, V_dyn ✅ — but CodeQL finds **0
  static paths** (unmodeled `PyJWKClient.self.uri` field-flow + Flask source).
- **fastmcp** — CodeQL proves **1 app→L path** — but the exploit **never fired
  dynamically** ("witness not found"), so V_dyn ✗.

Overlap = ∅. Caveat: 4-seed probe; fastmcp/apscheduler had one usable attempt each.
Directional, not a benchmark.

## What must land before the gate can be hardened
1. **MaD repair loop** — LLM authors a Models-as-Data summary for L so pyjwt's real
   exploit gets a static path. Gated on "V_dyn exploited AND 0 path". Different session.
2. **Fix fastmcp dynamic firing** — a CodeQL-proven seed must also fire dynamically, or
   the static witness stays unconfirmed.
3. **Go/no-go: `V_dyn ∧ CodeQL` overlap must be non-empty on ≥5 seeds** before flip.

## Build requirements (from the owner)
- **Docker sandbox only** — `VEXDS_SANDBOX=docker` (`make rq1-docker` path) for closure
  install, dynamic run, and CodeQL DB build. No venv path.
- **VEX DB link on every passed result** — each admitted fixture writes a linked row:
  seed → closure hash → exploit/witness evidence (ζ). A pass is never in-memory-only.
- **Retry + stage attribution logged before admission** — record how many tries and
  where: Synth attempt count, which V-gate failed/passed (V_dyn / V_spec / V_stat),
  MaD repair iterations spent, and whether a model was authored.

## Verifier model (independence)
CodeQL query + MaD summaries authored by **Opus 4.6 (proxy :8201), in a separate
session** from Synth. This is *session-level* independence, not model-level — same
weights write P/M and the V_stat query. Recorded as a **known confound** in run metadata
(same class as the existing Synth+NAT same-model confound).

## Next step
Build the **shadow-mode metric harness**: Docker-backed, one row per seed to the VEX DB,
retry/stage attribution logged, emits the table above automatically on every seed batch.
It is both the V_stat witness recorder and the go/no-go instrument for hardening the gate.

## UPDATE — widened to 11 seeds (7 transitive faithful7 + 4 original)
The 7 faithful7 CVE seeds were regenerated as TRANSITIVE fixtures (see
[datasets/transitive_synth_f7/FINDINGS-faithful7-transitive.md](../datasets/transitive_synth_f7/FINDINGS-faithful7-transitive.md)).
Transitive synth is **7/7 faithful**. Shadow gate over all 11 seeds:

| cohort | V_dyn faithful | CodeQL app→L | hard gate (∧) |
|--------|:---:|:---:|:---:|
| faithful7-transitive | 7/7 | 3/7 | 3/7 |
| original | 1/4 | 1/4 | 0/4 |
| **all** | **8/11** | **4/11** | **3/11** |

Key result: **CodeQL proves app→L only for the CWE-94 SSTI class**; it is a false-
negative sieve for deserialization (502), command-injection (78), and SSRF (918)
even when V_dyn confirms the exploit. A hard gate would drop 5 genuinely-faithful
seeds. **Decision stands: V_stat advisory, V_dyn is the admission gate.** Metric:
`datasets/transitive_synth_f7/SHADOW-METRIC-11seed.md`.

## UPDATE 2 — the MaD repair loop does NOT work (0/5); use a sink reframing instead
Built and ran the deferred MaD repair loop (verifier = Opus 4.6, separate session)
on the 5 faithful-but-0-path seeds. **0/5 repaired.** See
[datasets/transitive_synth_mad/FINDINGS-mad-loop.md](../datasets/transitive_synth_mad/FINDINGS-mad-loop.md).
Structural reason: **a MaD summary black-boxes a library function, which is
incompatible with our "sink fires inside L" check** — you can't summarize the body
you need to see into. The handoff's "author a MaD summary → prove app→L" plan is
therefore unsound; **drop it.**

What IS provable (boundary test): if the sink is redefined as the library's vulnerable
entry API (`c.loc`) instead of the raw primitive inside L, CodeQL proves reachability
for **SSRF + command-injection** (pyjwt 1 path, terminal-controller 2). It still can
**not** reach the **deserialization-via-upload** class (monai/ply/snorkel = 0), because
the payload crosses the **filesystem** (upload → temp file → reread), which CodeQL taint
does not track. Three sink classes result:
- direct in-library chain (SSTI) → gate-able natively;
- indirect in-library flow (SSRF/cmd-inj) → gate-able only via the `c.loc`-boundary
  sink (= the hand-written query-template idea), NOT via MaD;
- flow-through-filesystem (deser-upload) → out of CodeQL's reach entirely.

Net: go/no-go **unchanged** (MaD lifted nothing; overlap stays 3/11). Next real lever
is the `c.loc`-boundary sink reframing, not model authoring.

## UPDATE 3 — c.loc-boundary sink templates WORK (the viable lever)
Built the boundary template system (`experiments/vstat_templates.py`): sink = the
library's known-vulnerable **entry API** (`c.loc`), not the raw primitive in L;
hand-written per-category templates; sink filled from a **validated** neutral schema
(no LLM authors the query). V_stat reach = native app→L OR c.loc-boundary. See
[../datasets/transitive_synth_boundary/FINDINGS-cloc-boundary.md](../datasets/transitive_synth_boundary/FINDINGS-cloc-boundary.md).

| metric (11 seeds) | app→L only | + c.loc-boundary |
|-------------------|:---:|:---:|
| V_stat reach | 4/11 | **6/11** |
| hard-gate overlap (V_dyn ∧ V_stat) | 3/11 | **5/11** |
| remaining false negatives | 5 | **3 (deser-via-file only)** |

Lifts SSRF (pyjwt) + command-injection (terminal-controller) into gate agreement; SSTI
already native. The only V_dyn-faithful seeds CodeQL still can't witness are the 3
**deserialization-via-file** uploads (payload crosses the filesystem — a CodeQL taint
limit, not a template bug). **Final posture:** CodeQL stays advisory and V_dyn stays the
admission gate; a per-class hard gate is now defensible for SSRF/cmd-inj/SSTI but not for
deserialization-via-file. This is the recommended V_stat query layer going forward.
