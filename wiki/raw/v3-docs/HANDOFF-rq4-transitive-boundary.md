# Handoff — RQ4: transitive fixtures + c.loc-boundary V_stat witness

## What RQ4 is
RQ1–RQ3 evaluate the **direct-import** faithful-1=2 benchmark (app imports the CVE'd
library L and calls `c.loc` directly). **RQ4 extends the benchmark to TRANSITIVE
fixtures** — `P → M → L`, where the app P imports only a wrapper M and never touches L
— and asks whether the pipeline still produces faithful, verifiable samples, and
whether a *static* witness (CodeQL) can confirm reachability into the real library.

This is the research question the transitive + boundary work already answered
empirically; RQ4 is writing it up as a fourth benchmark axis on the run10 seed set.

## What is already built and measured (reuse it)
- **Transitive Synth** (`experiments/transitive_synth_faithful7.py`): generates P+M+PoC
  for a seed; screens with the V_dyn library-reach oracle (the sink must fire inside
  L's own frames — a disguised mirror is rejected). **11/11 admitted seeds faithful.**
- **c.loc-boundary V_stat** (`experiments/vstat_templates.py`): hand-written per-category
  CodeQL templates; the sink slot is filled from a **validated** neutral schema
  (`{module,symbol,arg,call_form}`) — no LLM authors the query. Reachability =
  native app→L OR the c.loc-boundary API.
- **Shadow metric** (`experiments/transitive_vstat_shadow.py`): joins V_dyn + V_stat per
  seed, writes `shadow_verdicts` to the VEX DB, emits the table + go/no-go.
- **Prior results** (branch `jkhelif/vstat-cloc-boundary-templates`):
  - MaD repair loop = **0/5** (summaries can't prove app→L — structural, documented).
  - c.loc-boundary lifts SSRF/cmd-inj/SSTI/deser → **hard-gate overlap 10/15, 0 false
    negatives**; only fakes (smolagents/apscheduler) + a V_dyn non-fire (fastmcp) miss.
  - Sink taxonomy: direct-in-lib (SSTI, native) | indirect-in-lib (SSRF/cmd, boundary) |
    through-filesystem deser (attacker-path reframing) | in-memory deser (pyyaml, clean).

## The RQ4 story (three claims, all evidenced)
1. **Transitive faithful synthesis is achievable** across CWE classes (918/78/94/502/22),
   but requires (a) the fixed entry+PoC+port contract, (b) correct library-API usage
   (async-await, unsafe-loader, instance-vs-class, precise framework entry), and (c) the
   **dynamic** library-reach gate to reject disguised mirrors (utcp-cli is the worked
   example: mirror attempts rejected, real-API attempt admitted).
2. **A static witness is possible without per-library models** via the c.loc-boundary
   sink — the LLM-authored MaD approach is unsound for "sink-in-L", the hand-written
   template + validated sink is not.
3. **Coverage is class-shaped and honestly bounded**: taint-style in-process flows are
   witnessed; genuinely side-channel-mediated flows (content through the filesystem)
   are V_dyn-only, documented.

## TODO for the RQ4 owner
1. **Run the transitive pipeline over the run10 seed set** (currently only the
   faithful7+3 subset has transitive fixtures). Reuse `transitive_synth_faithful7.py`
   (add any missing run10 seeds to `SEEDS_F7` + the CQ/boundary registries), Docker
   backend. Target ≥3 faithful attempts/seed.
2. **Produce the RQ4 table**: per seed × {V_dyn faithful, V_spec reach_via, V_stat
   native app→L, V_stat c.loc-boundary, reach_kind}. The shadow harness already emits
   this; wrap it as `rq4-table` in the Makefile alongside `rq1-table`.
3. **Per-class hard-gate analysis**: report where V_stat is admissible as a gate
   (SSRF/cmd-inj/SSTI/in-memory-deser) vs advisory-only (file-mediated deser). Use the
   `shadow_verdicts.would_admit_hard_gate` column.
4. **Independence / confound note**: V_stat query is hand-written and the sink is
   filled from a validated declarative schema → tool-disjoint from Synth. Record it the
   same way RQ2 records the Synth/NAT model confound.
5. **Docker parity**: the transitive Synth prototype still uses per-CVE py3.11 venvs;
   port the *producing* run to the Docker sandbox (`VEXDS_SANDBOX=docker`) so RQ4 matches
   RQ1–RQ3. The shadow harness already records the backend per row.

## Open decisions (owner's call)
- **Is V_stat a required RQ4 gate or an auxiliary witness (ζ)?** Recommendation:
  auxiliary, per-class — hard only for the classes with 0 false negatives on ≥5 seeds.
- **Report transitive as a separate cohort or fold into the main tables?** Recommend
  a separate RQ4 section (it's a distinct fixture shape), cross-referencing the run10
  RQ1/2/3 numbers on the same seeds.

## Key artifacts
- Decision: `docs/DECISION-vstat-shadow-mode.md`
- Boundary design + findings: `docs/HANDOFF-vstat-cloc-boundary-templates.md`,
  `datasets/transitive_synth_boundary/FINDINGS-cloc-boundary.md`
- MaD null result: `datasets/transitive_synth_mad/FINDINGS-mad-loop.md`
- Metric + DB: `datasets/transitive_synth_boundary/SHADOW-METRIC-boundary.md`,
  `datasets/transitive_synth_f7/shadow.db` (`shadow_verdicts`)
- run10 (RQ1/2/3 on the same 10 seeds): `datasets/run10/`
