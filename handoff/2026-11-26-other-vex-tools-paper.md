---
topic: other VEX tools next to NAT (runs + paper)
status: in-progress
owner: Claude session vex-ds-v4-6d (dfe6e5ea, ace375d9 after /clear), OWASP SBOM-VEX runs only (scope cut 11-26)
created: 2026-11-26
branch: vex-ds-v4-6d/owasp-run (worktree ../.wt-6d-owasp-run, based on origin/claude/owasp-fallback-score)
---

## Goal
Run a minimum set of other VEX tools on the final dataset and add them to the paper (related-work capability table, an RQ3 part 'Other generators', threats). Paper scaffolding (table, tool-selection fix, placeholders) is done by session 3f on the local paper branch local/paper-merged; runs wait for the final dataset and Jawed's protocol answers below.

Jawed's research notes: section 'Research notes' at the end of this file.

## Plan (read-only survey by a 3f subagent, 2026-11-26)


## 1. What exists
- **`vex-ds-v4-c7/other-vex-tools`** (pushed 11-22, no PR, stacked on #153; issue #155 = Cathrine's check). `vexds tools run` + `configs/generators.yml` entries: `trivy` (0.75.0), `osv-scanner` (pinned 2.4.0), `depscan` (v6.3.2), `vexbench-`, `hvecore-`, `scarva-`, `owasp-sbomvex-claude-opus-4-6`. Every tool gets the sample's **repository view** (source + manifest + `deps/<M>`, leak-scanned), not the image NAT gets. Mapping `src/vexds/resources/other_tools_cisa_mapping.json` (`"frozen": false`), raw labels kept. Kubescape not built. The 10 "Needs Jawed" decisions (handoff on the branch) are unanswered (WORKBOARD TO DO 18/19; Jawed 11-23: "not now").
- **Smoke test, 11-22** (freeze copy, Claude Opus 4.6 Foundry, ~$17-20): 10 synthetic direct samples (pyyaml, owlmixin) + 4 transitive. Trivy/OSV: affected on all. dep-scan: not_affected/Off on all (reached nothing, owlmixin CVE missing from its DB). VEX-Bench, hve-core, SCARVA: right on affected and VCNIEP; hve-core and SCARVA also on VCCA; **all three say affected on CNP and VCNP** (source cannot show them). OWASP: rule-based fallback 7/10. The round-1 agent runs saw a staging commit message naming the benchmark (fixed since, not rerun).
- **OWASP branches** (Cathrine): `claude/owasp-gemma` (Gemma 4 26B-A4B direct endpoint, native dotnet mode, GHSA/PYSEC alias fix 823cc76e, patched entry `owasp-sbomvex-gemma4-26b-a4b-patched` = 5 fixes P1-P5 + library-only SBOM) and `claude/owasp-fallback-score` (on top: the rule fallback is scored as the tool's answer, `VEXDS_OWASP_REUSE=1` re-reads stored runs; handoff `2026-11-25-owasp-nat-comparison.md`). No PR. Results are **on Panther, not in git**:
  - freeze copy, synthetic only, as shipped (#155, 11-25): status 38/64 direct, 13/25 transitive (10/25 with the alias fix); status + justification 11/64, 3/25 (12, 4); FNR 10/15, 5/6. Answer decided by the package name: import = PyPI name -> affected on every variant; `yaml`, hyphenated names -> not_affected/VCNIEP on every variant; copier, dulwich: target CVE never reaches the prompt (`Take(5)`). Justification is always VCNIEP (rule 3).
  - same, patched: fallbacks 11 -> 0; FNR 9/14 -> 4/15 direct, 3/6 -> 0/7 transitive; FPR 16/49 -> 39/53, 10/21 -> 22/26 (says affected wherever the library is imported: a scanner with extra steps). Not re-scored with the fallback change.
  - Jawed's final dataset (`rebuild-2026-11-22/all` + featurebyte): jobs 478725 (shipped) / 478726 (patched) were running 11-25; the comparison table (`owasp-final-compare.sh`) is **not posted** on #155 yet.
- **OSV** (#159, open): lock-file fix; freeze numbers 15/69 and 7/34, FPR 1, already in the paper's "version-only floor" (\tbd). Mohannad's open asks: record the OSV DB date; state the input (manifest vs image).
- **Missing:** any run on the final dataset except OWASP's (pending) and NAT; a model for the three Claude Code agents (no key now; Opus 4.6 is also the synthesis model, so confounded anyway); a harness that drives Gemma (Claude Code + vLLM `/v1/messages` untried; Codex/OpenCode take OpenAI endpoints); frozen mapping; PRs. `claude/sbom-vex-taint-analysis-review.md` is **not in the repo, any branch or on disk** (likely Jawed's claude.ai project); Cathrine's two #155 code-read tables (20 defects, file:line) cover the same ground.
- **Paper is now wrong:** RQ3 "Tool selection" and related work say OWASP has "no released implementation" (checked Sept 2026); it has (983933e6) and has been run.

## 2. Run or not (n = 161 scored admitted samples; +264 variants = 431 all)
| Tool | Decision | Why | Cost / time | Samples |
|---|---|---|---|---|
| Trivy | **Run** (min) | VEX-Bench's baseline; real lockfile miss (pdfminer-six) | free, < 1 h | 161 (variants: same manifest, 0 flips by construction) |
| OSV-Scanner | **Run** (min) | already the paper's floor; rerun on the final set | free, minutes | 161 |
| dep-scan | **Run** (min) | only open rule-based reachability for Python; never says not_affected | free, ~min/sample (unmeasured at scale), 5 GB vdb | 161 |
| OWASP SBOM-VEX | **Run** (min), shipped + patched | the other agentic VEX tool; mirrors NAT released/fixes | Gemma on Panther H200, ~3-5 h/version; done, re-score only | 431 (already run) |
| VEX-Bench setup | **Run** (min) on Gemma via Codex/OpenCode | the published agent protocol; ties us to VEX-Bench | local GPU, est. 4-8 h; key: ~$53 (161) | 161 |
| hve-core CVE Analyzer | Extended | LLM + CISA tree, but only a subagent of a Copilot workflow | local, est. 5-8 h; key ~$58 | 161 |
| SCARVA analyst | **Cite**; run only in extended | status only, C/C++ benchmark, analyst-only adapter, 26-44 turns | local, est. 14-20 h; key ~$147 | 161 |
| Kubescape | **Exclude** (threats) | needs a cluster + driven traffic; PoC traffic would leak the label | 2-3 days build | - |
| govulncheck, gomod-vex, Reachble, BitVex, SecPod | Exclude, landscape table only | not Python / not automated | - | - |
- **Minimum:** NAT (3 versions) + OWASP (shipped, patched) + VEX-Bench setup (Gemma) + dep-scan + Trivy + OSV. **Extended:** + hve-core, SCARVA analyst, OSV image scan, LLM tools on the 264 variants.
- Model: every LLM tool on the **same Gemma 4 26B-A4B as NAT**: no key needed, no synthesis-model confound, and differences are the scaffolds'. Gate each harness on a 10-sample smoke test (Gemma's tool calling in Codex/OpenCode is untested).

## 3. Where in the paper
- **Related work:** VEX-Bench (exists) + **SCARVA** (new: status only, control group, analyst/judge) as benchmarks; replace the "LLM-driven VEX generation" paragraph's OWASP sentence with the landscape table (Fig 1 below); keep the Reachability-aware SCA paragraph, pointing to dep-scan's row.
- **RQ3:** keep NAT as the deep dive (3 versions, causes, robustness). Add **§5.3.4 "Other generators"** after "Why the generator fails" (before Robustness): setting (tiers, inputs, mapping), Fig 2, Fig 3, a paragraph on OWASP's causes. Move Cathrine's "A version-only floor" paragraph there. Retitle RQ3 "evaluating VEX-generation tools"; extend the RQ3 answer box by one sentence. Robustness stays NAT-only; OWASP's flip rate is one sentence there.
- **Tool selection** paragraph: drop the "OWASP excluded, no implementation" claim and footnote; new criteria (open source, runs on Python, emits a VEX status, no deployment needed) -> table ref; say why NAT is the deep dive (CISA vocabulary upstream, analyses the image).
- **Threats/limitations:** one model for all tools (tools tuned for frontier models may underperform); adapters and patches are ours (OWASP P1-P5, hve-core subagent only, SCARVA analyst only); input form (CNP/VCNP need the installed environment); label mapping of non-CISA vocabularies; one run per tool; OSV/dep-scan DB dates; Kubescape not run; CVE contamination.

## 4. Storyline
Version scanners mark every sample affected: right on the affected samples, a false alarm on every not_affected one, never a reason. dep-scan, the only open reachability tool for Python, never states not_affected; read as VEX it calls everything unreached, which on a benchmark that is mostly not_affected scores a higher status accuracy than NAT while missing every affected sample and giving no justification: a status-only benchmark would rank it first. The LLM agents emit every label, but the justification labels show what their verdicts rest on: OWASP's justification is a rule (no grep hit -> VCNIEP), so its correct not_affected answers are right for the wrong reason by construction, as NAT's VCNP verdicts rest on the version. Both agentic tools first fail at naming the Python package (NAT: hyphen vs dist-info underscore; OWASP: PyPI name vs import name), before any reasoning about code, and each defect surfaces as one justification error (false CNP; uniform VCNIEP). Tools that read the source cannot tell CNP and VCNP from their parent; only a tool that inspects the installed environment can, which the per-justification split makes visible. VEX-Bench reports agents at 80-89% status but below 70% justification macro-F1 and SCARVA reports status only; matched mutants with witness-backed justifications show *which* justification each tool misses and *why*. (Numbers above for dep-scan/agents are expectations from the smoke test; confirm on the run.)

## 5. Figures / tables
1. **tab:vex-tools, capability matrix** (related work; cited from Tool selection and §5.3.4). Rows: tools by tier. Columns: affected, CNP, VCNP, VCNIEP, VCCA, abstain (●=emits by design, ○=via our mapping, -=cannot), evidence (version lookup / atom slices / substring grep + LLM / LLM agent + FS tools / eBPF), input (manifest, source view, SBOM, image), run here (yes / cited / excluded + reason). Reader sees: only LLM agents can emit most justifications; none was built for VCNP. Replaces the prose tool list.
2. **fig:rq3-tools, dot-and-whisker** (§5.3.4), same visual grammar as fig:rq3-versions. Rows: tools (NAT released and fixes as reference rows only; versions stay in fig:rq3-versions). Panels: status accuracy, strict FNR, FPR, status + justification correct; Wilson95; synthetic direct + transitive pooled (n = 139); real-world in text. Reader sees the gap between status and status + justification per tool (dep-scan: high, then 0).
3. **fig:rq3-tool-labels, heatmap** (§5.3.4). Rows: tools; columns: affected, CNP, VCNP, VCNIEP, VCCA; cell = recall k/n, hatched "cannot emit". Reader sees CNP/VCNP fail for every source-reading tool, VCNIEP is the only justification most get. NAT's row = the "correct" segment of fig:rq3-labels (no other repeat). fig:rq3-causes and fig:rq3-robustness stay NAT-only.

## 6. Protocol decisions for Jawed (recommendation in bold)
- **Mapping:** (a) **freeze `other_tools_cisa_mapping.json` before any final run, publish it in the appendix**; scanners/dep-scan "not found/unreached" -> not_affected/Off (existing default); SCARVA "potentially affected" -> Off. (b) dep-scan unreached -> affected (then = Trivy, nothing learned).
- **Abstentions:** **as NAT: under_investigation and SCARVA's inconclusive -> Off, counted wrong, strict + lenient FNR**, plus coverage; justification metrics shown as "cannot emit", not 0, for tools with no justification vocabulary.
- **Runs:** **one run per tool/configuration** (paper framing; deterministic tools need no more), same "few-sample differences are noise" caveat as NAT. Notes' >=3 runs only if the framing changes.
- **Input:** (a) **native input (repository view; OWASP also the SBOM), CNP/VCNP called out as needing the installed environment**; (b) also give agents `site-packages` (changes the tools); (c) extended: OSV image scan (answers Mohannad; would get CNP right).
- **Model:** **Gemma 4 26B-A4B for every LLM tool**; a key only for a frontier check on a subset, if ever.
- **Control group (SCARVA):** **no new samples**: the not_affected mutants are matched controls of their affected parent, a stronger control than unrelated apps; one sentence. Option: score the L@v_fix consumers the full-runs rebuild produces (status `fixed`), extended only.
- Also pending from the c7 handoff: snorkel VCCA file name leak (3 samples), dep-scan's missing CVE-2017-16618 (record not_found), OWASP upstream issue/PR (Cathrine's series ready).

## 7. Steps and order
1. Jawed: answer §6 + the c7 handoff's 10 items; confirm the minimum set and Gemma. (blocks all)
2. Fix the dataset all tools and NAT are scored on: if 2c's full-runs/V_stat rebuild replaces `rebuild-2026-11-22/all`, every run below waits for it (and NAT reruns too).
3. Cathrine: post the OWASP final-dataset table on #155; re-score shipped + patched with `claude/owasp-fallback-score` via `vexds report rq2`; rerun on Panther only if step 2 changes the data.
4. c7/7f agent: freeze the mapping; open the c7 PR after #153 (then owasp-gemma, fallback-score, #159, Cathrine's merge order); add the OSV DB date to the generator record.
5. Same agent: Trivy, OSV, dep-scan on the 161 (under the shared lock, one dataset copy per scorer).
6. Same agent: wire VEX-Bench setup to Gemma (Codex or OpenCode on vLLM), 10-sample smoke, then the 161; schedule after NAT's GPU runs (shared vLLM). Extended: hve-core, SCARVA the same way.
7. e9-style agent: one `vexds report` output that the figures read (rq2 per generator + per-label recall) so every number comes from `vexds`.
8. b8 / figures agent: tab:vex-tools, fig:rq3-tools, fig:rq3-tool-labels; rewrite Tool selection, related work (SCARVA bib), §5.3.4, threats; fix the OWASP claim in the intro too.


## Research notes (Jawed, pasted 2026-11-26)


Goal: comparison tools that turn analysis into a VEX status + justification; for each: open source? cited by a paper? how is the justification derived (from code)?

System under test: NVIDIA blueprint (github NVIDIA-AI-Blueprints/vulnerability-analysis; paper Bersa & Zemicheal, CEUR Vol-3920 / CAMLIS 2024). Multi-agent LLM (CVE researcher -> container analyzer -> exploitability analyzer) with filesystem tools, no call graph; separate LLM "VEX categorizer" applies a flowchart; NVIDIA label names differ from CISA -> mapping table needed. 2026 code is a rewrite of the 2024 paper version: state the version.

Related papers:
- VEX-Bench (arXiv 2609.08040, EMNLP 2026): 75 cases, 35 projects, Python/Java/Go; 22 affected, 53 not affected (38 code_not_reachable, 6 code_not_present, 7 requires_configuration, 2 requires_environment); status + 4 justification labels (NVIDIA names). Agents (Claude Code, Codex, OpenCode) ~80-89% status, only one model >70% macro-F1 on justification. Baselines Trivy, OSV-Scanner, govulncheck. Does not cite NVIDIA.
- SCARVA (arXiv 2611.26131): 54 C/C++ cases (exploitable / vulnerable-not-exploitable / control group with no known vuln); status only; ANALYST + JUDGE agents; 55.6-66.7% balanced acc alone, best 75.4%. Code anonymous.4open.science/r/scarva.
- Frontiers in AI 2026 AIBOM CSAF-VEX for agentic AI: background only.
Lessons: report status and justification separately; consider a control group (apps with no known vuln) as SCARVA.

Tools reviewed (justification logic from code): govulncheck (Go call graph, rule-based), Kubescape/kubevuln (runtime eBPF; default not_affected/code_not_present, weak), OWASP dep-scan (atom slicing incl. Python; reached -> known_affected, else under_investigation; never not_affected), gomod-vex (Go), Reachble (npm), Microsoft hve-core VEX skill (LLM agent, CISA tree, unknown -> under_investigation), OWASP SBOM-VEX-Taint-Analysis (C# multi-agent LLM + substring grep; fallback grep hit -> affected, else not_in_execute_path; non-standard label vulnerable_code_in_execute_path), BitVex (Yocto), SecPod VEX Studio (human), Trivy (none), OSV-Scanner (none for Python). Commercial tools excluded.
Excluded for Python: govulncheck, gomod-vex, Reachble, BitVex, SecPod.
Tiers: (1) LLM agents: NVIDIA (SUT), VEX-Bench setup (Claude Code/Codex + one prompt), SCARVA (status only, adapter), hve-core, OWASP SBOM-VEX; (2) rule-based reachability: dep-scan, Kubescape (needs k8s); (3) scanners: Trivy, OSV-Scanner.
Minimum set: NVIDIA, VEX-Bench setup, SCARVA, dep-scan, Trivy. Next: hve-core, OWASP SBOM-VEX. Optional: Kubescape, OSV.
OWASP SBOM-VEX caveats on Python: greps package name (PyYAML vs yaml) -> wrongly clears real CVEs; Maven scopes; non-standard label; benchmark answers embedded in its rules/RAG/fixtures; "taint" = substring grep; C#/.NET, needs LLM endpoint (local vLLM works). Present it as a name-matching LLM agent. Detailed review: claude/sbom-vex-taint-analysis-review.md (in the project).
Protocol: label mapping table before scoring; status for all, justification only where producible (accuracy, macro-F1, weighted-F1); abstentions (under_investigation) as abstention + coverage, or wrong: state it; input form (image vs source); repeat LLM tools >=3 runs, mean +- SD, cost/time; contamination of older CVEs.
Links: VEX-Bench https://arxiv.org/abs/2609.08040 ; SCARVA https://arxiv.org/abs/2611.26131 ; dep-scan https://github.com/owasp-dep-scan/dep-scan ; OWASP SBOM-VEX https://github.com/OWASP/SBOM-VEX-Taint-Analysis ; hve-core https://microsoft.github.io/hve-core/docs/agents/security/vex-capability ; CISA justifications https://www.cisa.gov/sites/default/files/2023-01/VEX_Status_Justification_Jun22.pdf

## Decisions so far (Jawed, 2026-11-26, session 1b3f7fbe)
- Model: Gemma 4 26B-A4B for every LLM tool (confirmed).
- Scoring: prepare BOTH strict and lenient FNR (+ coverage) for every tool; choose which goes in the paper afterwards.
- Mapping: NOT frozen yet. Jawed confirms it after checking each tool's real input and output in the new tools session. Idea to check: reuse NAT's rule where the tool already speaks CISA (OWASP, hve-core = `map_cisa` cisa-direct, wiki/decisions/2026-11-19-nat3-cisa-pr218-and-run-command.md "The mapping"; VEX-Bench = frozen nat3_cisa_mapping.json except code_not_present). New rows only for Trivy/OSV (findings, no VEX), dep-scan (its own VEX says known_affected / under_investigation, c7 reads unreached as not_affected: choose), SCARVA.
- Input: open. Each tool's native input (repo view) vs NAT's image for all; Jawed checks per tool in the new session. Note: with a manifest SBOM, OWASP cannot get CNP or VCNP; with an image SBOM CNP becomes possible, VCNP still not (it does not read site-packages).
- Also open (#163, Mohannad): NAT replicate run on the canonical samples for the run-to-run flip rate, coverage in rq2/rq3, count of "affected + justification" Off answers. Before NAT numbers go into the paper.

## Scope cut + OWASP decisions (Jawed, 2026-11-26, session 1b3f7fbe)
- **Scope now: OWASP SBOM-VEX only** (next to NAT). Other tools not now.
- Versions: released (upstream as is) + patched (Cathrine's P1-P5 + library-only SBOM), like NAT released vs fixes.
- Input: native = manifest SBOM + source. CNP and VCNP impossible by construction; the paper states the input.
- `not_found` (no VEX entry for the target CVE, e.g. dropped by Take(5)) = **Off** (no answer), not not_affected. Change the c7 mapping row.
- Model Gemma 4 26B-A4B; strict + lenient FNR + coverage.
- Dataset: Cathrine's Panther results are not available -> **we run both versions ourselves** on the same dataset as the paper's latest NAT numbers (asked session 3f which one).
- Dataset (from 3f, 11-26) = exactly the paper's NAT set: `/home/user/Documents/Vex-DS/rebuild-2026-11-25/all` (418; score the 413 labeled, 5 under_investigation excluded) + featurebyte direct store `rebuild-2026-11-25/fb-direct-2026-11-24-v2/stores/realworld-direct` (2) = 415 (158 canonical + 257 OBF). Report in 3 groups like NAT: synthetic-direct 68+109, transitive 67+122, real-world 23+26 (realworld-merged, not pooled). NAT scoring script to mirror: `rebuild-2026-11-25/tables/nat-3f-fbd/run-nat-3f-fbd.sh` (rq3 per part on a scratch mirror of stores/<part>), `COMPARE-2way.txt`.
- Code: `origin/claude/owasp-fallback-score` (contains claude/owasp-gemma): entries `owasp-sbomvex-gemma4-26b-a4b` (shipped) and `-patched` (P1-P5 patch + `sbom: library`), Cathrine's handoff `handoff/2026-11-25-owasp-nat-comparison.md` on that branch. OPEN: shipped entry's note says "a rule-based fallback run is a failure", 2c87b3c7 scores the fallback as the tool's answer -> Jawed decides (raw label is stored either way).

## OWASP run state (vex-ds-v4-6d, 2026-11-26)
- Everything under `/home/user/Documents/Vex-DS/owasp-run-2026-11-26/` (run record `RUN.txt`). Code: branch `vex-ds-v4-6d/owasp-run`
  (worktree `../.wt-6d-owasp-run`, local) = claude/owasp-fallback-score + not_found=Off (9721a6e2) + store-layout fix
  (128de525 cherry-pick + seed_dir_of in tool_view/seed_library, c4cef664). Unit 2587 passed; `make test-slow` fresh images
  2654 passed, 0 failed. Images rebuilt 11-26: shipped 92da54d7156d, patched ad349c2f184a.
- Scoring: worktree `../.wt-6d-owasp-report` = 3f's rq3 code 1fa648b0 + the two OWASP registry entries (2bdfb092), same
  3 groups as run-nat-3f-fbd.sh. Data: full copies of the 7 stores per version (`shipped/`, `patched/`); paper folders untouched.
- Step 1 done: `STEP1-walkthrough.md` (real SBOM, the 3 agents' prompts + replies, VEX, mapping; logging proxy).
  Findings: the LLM sees only grep hits of the package name (import line), never the call site; the VEX writer prompt offers
  no VCCA (4 CISA justifications + its own vulnerable_code_in_execute_path); shipped prompt truncation -> fallback on real apps.
- Smoke (10 samples x 2, 0 failed): shipped not_found 4/10, fallbacks 2/10; patched not_found 2/10 (the CVE_Analyst's
  "<200 words" briefing drops the target GHSA, pyjwt), fallbacks 0/10.
- Waiting on Jawed: (A) freeze the mapping as is; (B) fallback = tool's verdict (current code) or Off. Raw labels stored:
  either answer re-maps / re-reads (VEXDS_OWASP_REUSE=1) without a rerun.
- Full runs started 18:51 (run tag full1, both versions in parallel under the Docker lock), log `full-<v>.log`.
- Full1 stopped 19:47 (subset decision); **full2 DONE** (run tag full2, `--skip-form 'cnp_*' --skip-form 'vcnp_*'`, code
  28398e12): patched 20:33, shipped 22:16; 261/261 per version, 0 failed. Mapping (Jawed): not_found, fixed, not_affected with
  no or the tool's own justification = Off (30f6aa21, `vexds tools remap`; unit 2588, `make test-slow` fresh images 2655 passed,
  0 failed). Rows remapped on the scoring mirrors only: 1 shipped smoke row changed, mapping owasp_sbomvex@d6b87ed70a06.
- **Tables** (`owasp-run-2026-11-26/tables/`, sent to 3f 22:20): `run-tables.sh check|nat|owasp`; `owasp-subset/` and
  `nat-subset/` = `vexds report rq3 --skip-form` per group; `COMPARE.md` (compare.py), `NOTES.md` (not_found per seed:
  shipped 41/261, patched 32/261 = all of their Off). Report code: branch `vex-ds-v4-6d/rq3-skip-form` (1fa648b0 +
  --skip-form c3f70259 + rule_fallback 09960afa + status_justification_accuracy f59bd2cd; unit 2551 passed).
- Next: Jawed's OK to push the two branches (nothing pushed); then archive this handoff's OWASP part.
