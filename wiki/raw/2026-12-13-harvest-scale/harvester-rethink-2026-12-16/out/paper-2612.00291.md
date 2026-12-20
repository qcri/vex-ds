# Paper review: arXiv 2612.00291

Source: PDF fetched from https://arxiv.org/pdf/2612.00291 (v1). Local copy and per-page text are in
`scratch/paper2/` (`p.pdf`, `pg1.txt` to `pg12.txt`; Figure 4 and Figure 6 were read from page renders).
Page numbers below are PDF pages (1 to 12).

## 1. Identity and summary

- **Title:** An Empirical Study of Vulnerability Localization with Third-Party Reports
- **Authors:** Mingsheng Cai, Adriana Sejfia (University of Edinburgh); Joanna Cecilia da Silva Santos (University of Notre Dame)
- **Date:** arXiv v1, 30 Nov 2026 (cs.SE). 12 pages, 13 figures, 6 tables.
- **Venue:** not stated. Code and data: https://github.com/mingscai/PrismVul (p.10, §IX).

**Summary.** The authors build PrismVul, a benchmark of 6,851 vulnerabilities from 831 OSS projects in 11
languages. Each entry links a third-party report (bug tracker, HackerOne, Huntr, crbug) to the function-level
**root cause**, which they get from an AST diff of the fix commits plus an LLM agent that labels each changed
function as root cause, supporting fix, or incidental. They then compare statistical, ML, code-retrieval and
LLM-agent methods at localizing those root-cause functions from the report text alone. LLM agents that can
grep and read the vulnerable revision do best (up to 86.09% Recall@5 within projects, 81.76% across projects).
They also show that NVD descriptions with code names masked out can replace third-party reports as
few-shot examples.

## 2. Problem and setting

- **Task:** "given a third-party vulnerability report, can we identify where the vulnerability is located?"
  (p.2). The output is a ranked list of functions in the vulnerable revision, scored against the root-cause
  set. The task is explicitly not patch localization (finding the fix commit) and not vulnerability detection
  (p.3, §II-B).
- **Ecosystems:** 11 languages. In the cross-project split, Python is the largest group with 130 projects
  (Fig. 6, p.8). No package-registry (PyPI) view. Projects are mapped from CPE vendor/product plus CNA
  metadata (p.3).
- **Inputs:**
  - the sanitized third-party report: the description plus the "Technical" comments posted before the
    earliest fix commit;
  - optionally, up to 5 historical examples retrieved by BM25. Each example has its report or post-fix
    summary, its CWE, and the paths and signatures of its root-cause functions (p.6).
- **Repository access:** the vulnerable revision only. History is blocked: git/hg log, show, blame and diff
  are forbidden, and a rule-based monitor enforces this (p.6, p.7; Fig. 4).
- **Outputs:** `{"vuln_funcs": [{"file", "f_name", "reason"}]}` ordered by confidence (Fig. 4, p.4).

## 3. Method, mapped to our four roles

The paper covers one of our four roles in depth: **root cause**, which they call "root cause function" and
we call `vulnerable_functions`. It has no explicit sink, entry-point or effect role. Below are their techniques
and the pieces that touch our other roles.

### (a) Root cause / vulnerable function: built as ground truth and as the localization target

**Building the ground truth (§III-C, pp.4-5).** Three steps:

1. **Fix chains.** Collect fix commits from NVD references, the reports, or a search of repository history.
   Keep a commit only if it "belongs to the project's repository and that its commit metadata or linked review
   associates it with the vulnerability" (p.4).
   - Remove cherry-pick duplicates: follow the cherry-pick markers, then normalize commit messages and treat
     identical messages as duplicates.
   - Link the remaining commits parent to child into chains. "For each chain (c1, ..., ck), the parent of c1,
     denoted by ρ, represents the vulnerable revision, while ck represents the fixed revision" (p.5).
2. **AST diff.** "We therefore use GumTree ... an Abstract Syntax Tree (AST) differencing tool ... the
   comparison ignores formatting and comment changes." Each edit is traced up to its enclosing function, and
   the function is classed as modified, removed or added. "we treat modified and removed functions as the
   candidates" (p.5). They drop fixes that touch only config or docs.
3. **LLM agent justification.** A GPT-5.6 Sol ReAct agent receives:
   - the CVE description, the report, the commit chain;
   - each candidate function (file, signature, code before and after);
   - four read-only tools at revision ρ: `git_show`, `git_log`, `list_files`, `read_file`.

   Its labels are:
   - **Root cause:** "when its logic in revision ρ directly implements the vulnerability mechanism";
   - **Supporting fix:** "when its changes support the fix without implementing the mechanism";
   - **Incidental or unrelated** (p.5).

   Entries with no root-cause function are dropped, which takes the set from 7,488 to 6,851 entries (p.5).

**Localizing from the report (the evaluated techniques, §IV-B, p.6):**
- *Statistical:* rank functions by how often they were root cause for the same CWE ancestor. Near zero
  (Recall@5 1.21%, Table II).
- *ML:* TF-IDF kNN and other classifiers over a project's past root-cause functions. About 10% Recall@5.
  "For 88.67% of test entries, none of the root cause functions had appeared in the corresponding training
  set" (p.7). Vulnerabilities rarely recur in the same function.
- *Code IR:* BM25 and dense retrievers (Qwen3-Embedding, SweRankEmbed), optionally reranked and fine-tuned.
  The report is the query and each function (body plus file path) is a document. Best Recall@5 is 63.08%.
- *LLM agents:* mini-swe-agent with `ls, grep, find, cat, head, sed` over the vulnerable revision, 100 steps,
  run zero-shot or with RAG-ICL (5 BM25-retrieved past examples). GPT-5.6 Sol, Qwen3.7-Plus and
  DeepSeek-V4-Pro reach 80.6 to 86.1% Recall@5 (Table II, p.7).

### (b) Sink / dangerous call

Not addressed as a role. The closest relevant result is a case study (p.8, RQ1c), where general bug
localizers (Agentless, CoSIL) pick the downstream request handler instead of the validation function:

> "Agentless and CoSIL rank code in GeckoSession.java that handles the resulting request, but miss
> IntentUtils.getSafeIntent, which performs the relevant scheme validation."

So in their terms, the code where the effect happens (close to our sink) is not the root cause, and tools mix
the two up. They do not label it as a separate role.

### (c) Entry point / vulnerable API

Not addressed. Their only use of call structure is after the fact (RQ3c, p.10): tree-sitter call relations
(callee, caller, shared caller) between missed and retrieved functions. "direct caller and callee relations
cover up to 27% of missed root cause functions, rising to 38% when shared callers are included" (p.10,
Table VI). Nothing walks up to a public API, and nothing checks reachability from a client.

### (d) Effect / observable outcome

Not localized. They do extract it as a report field (RQ3a, p.9). GPT-5.6 Sol tags six Vulntology-inspired
fields: vulnerability type, root cause, exploitation method, impact, attack example, module hint. The rule is
"requiring each assigned field to be supported by a verbatim span from the report" (κ 0.898, 91.02% accuracy
on 334 reports).

Findings on these fields:
- "The presence of an exploitation method is associated with the largest difference across techniques."
- "module hints show little difference" (p.9).
- Post-fix (NVD) summaries keep the same fields but less concrete evidence: mean length drops from 646 to
  209 characters, and only 51.2% keep the attack example (p.9).

## 4. Validation

**Ground truth.** A manual sample sized by Cochran's formula (95% confidence, ±5%) was labeled by two
annotators with more than 5 years of development experience. "independently label the samples with the same
evidence provided to the agent, but not its outputs" (p.5). Agreement and LLM accuracy against the consensus:

| LLM step | Sample | Cohen's κ | LLM accuracy |
|---|---|---|---|
| Comment classification | 522 comments | 0.904 | 93.30% |
| Anchor masking | 424 NVD descriptions | 0.952 | 96.92% |
| Root-cause / supporting / incidental labels | 364 entries (stratified by language and candidate-set size) | 0.903 | 92.31% (entry level) |

Two further checks:
- **Rescoring:** rescoring the 55 hand-validated test entries with the human labels changes agent Recall@5 by
  at most 0.11 pp (p.10).
- **Memorization probe:** "we give the three backbones only the project identity and CVE ID; Recall@5 reaches
  0.46%-3.56% within projects and 2.43%-6.71% across projects" (p.10).

**Localization metrics.** Hit@1/5, Recall@5, MRR@5 and nDCG@5 against the root-cause set. Results are
macro-averaged per fix chain, then per entry, then per project. There is no execution, no PoC and no dynamic
check anywhere. Correct means it matches the fix-diff-plus-LLM ground truth.

**Headline numbers**

| Setting | Best agent | Hit@1 | Hit@5 | Recall@5 | Best non-agent Recall@5 |
|---|---|---|---|---|---|
| Within project, 73 projects (Table II) | DeepSeek-V4-Pro | 71.62 | 88.84 | **86.09** | 63.08 (Qwen3 retrieve+rerank) |
| Within project | GPT-5.6 Sol | 76.24 | 89.32 | 85.53 | |
| Cross project, 1,431 vulns / 758 projects (Table III) | DeepSeek-V4-Pro | 71.69 | 84.95 | **81.76** | 60.97 |

Other results:
- **Python, cross project:** Recall@5 is 86.7 (GPT-5.6), 84.5 (Qwen3.7) and 89.4 (DeepSeek), against 70.0 to
  70.8 for code IR (Fig. 6, p.8). Java, PHP and C# are below 72%.
- **General bug localizers:** Agentless 59.41 / 56.86 and CoSIL 49.54 / 61.94 Recall@5 (within / cross),
  against 85.53 / 80.06 for the GPT agent (Table IV).
- **History helps a little:** RAG-ICL adds 1.11 to 7.17 pp over zero-shot agents (Fig. 8). Masked NVD
  summaries in place of reports cost agents only 2.09 to 3.05 pp (Fig. 11).
- **File vs function gap:** file Recall@5 is about 95% and function Recall@5 about 86% for agents (Table V).
- **Supporting fix:** the best Complete@10 (all root-cause plus supporting-fix functions found) is only
  55.69% (Table V).

## 5. Failure modes they report

1. **Multi-location root causes are only partly found.** With 3 or more functions or files, agents keep
   Hit@5 above 73% but Recall@5 falls below 55% (p.9, Fig. 12). "The challenge is therefore finding
   distributed root cause functions, not merely one relevant location."
2. **Right file, wrong function.** There is a file-to-function gap of about 9 pp for agents and about 20 pp
   for code IR (Table V): "identifying a relevant file does not ensure locating its root cause functions."
   This is close to our "named function exists but is not the real one".
3. **Downstream handler picked instead of the check** (Firefox CVE-2025-10530, p.8). This is the
   wrapper/handler confusion closest to our wrong-sink cases.
4. **Missed functions sit next to found ones in the call graph.** Up to 27% are direct callers or callees,
   and up to 38% when shared callers are counted (Table VI). Helper and callee confusion, in other words.
5. **Fix diffs are noisy.** "patches often modify vulnerable code alongside other changes needed to complete
   the fix and unrelated refactoring. Not every modified code location should therefore be treated as
   vulnerable" (p.2). This is why they add the LLM justification step.
6. **Leakage of names.**
   - They treat function names and file paths in NVD text ("anchors") and post-fix comments ("Fix leak") as
     contamination, and mask them.
   - Module hints in reports were not associated with better localization (p.9).
   - They do not study "picking a mentioned name". Their design removes mentioned names entirely and still
     localizes at more than 80%.
7. **Versions and duplicates.** Cherry-picks to release branches over-represent one vulnerability. They solve
   this with fix chains and use the parent of the first commit as the vulnerable revision (pp.4-5). There is
   no discussion of re-exports, package versions or affected-version ranges.
8. **Ground-truth bias.** The same model (GPT-5.6 Sol) builds ground truth and is evaluated. The ground truth
   "may ... omit unchanged affected locations" (p.10). A fix that adds a guard in a caller makes the guard
   function the root cause, not the function that does the harm.

## 6. Ideas for the VEX-DS harvester

Fault labels are from the brief: wrong sink, wrong witness, root cause not filled, no entry-point check,
version.

| # | Idea | Addresses | Effort |
|---|---|---|---|
| 1 | **Classify the AST-diff candidates with an LLM agent, using their three labels.** Feed `vulnfuncs.py`'s per-function candidates (it already does a Python AST diff, `f5244de0:src/vexds/harvest/vulnfuncs.py:12-17`) to a read-only agent at the vulnerable revision. Give it the advisory, the commit messages, and code before and after. Ask for Root cause / Supporting fix / Incidental with reasons (prompt layout in Fig. 4, p.4). Write Root cause into `sink.vulnerable_functions` with provenance and `needs_human` when no root cause is found. The paper reports 92.31% entry-level accuracy against humans. Most of the time this would fill the field that is empty in every harvested seed. | root cause not filled (unblocks VCNP and VCCA reach) | Medium: candidates exist, the LLM plumbing exists for the judge; mainly a prompt, a schema and a seed writer. |
| 2 | **Build fix chains from commits instead of release diffs.** Dedupe cherry-picks (markers, then normalized commit messages), link parent to child, diff parent(c1) against ck. Use release-wheel diffs only as a fallback, since they span unrelated changes (`vulnfuncs.py:22-23` cites dulwich 1.2.5 with 25 changed functions). Also gives an exact vulnerable revision to run the agent on. | version; root cause noise | Small to medium: commit fetching exists in `vulnfuncs.commit_files`; add chain linking and dedupe. |
| 3 | **Stop rewarding "named in the advisory" over "changed by the fix".** The paper masks every function name and path from descriptions and still reaches more than 80% Recall@5. Module hints carry little signal (p.9), and names in post-fix text are leakage, not evidence. For us, invert `capi.py`'s weights: +6 for named-in-text against +1 for changed-by-fix (brief). The root-cause set from idea 1 becomes the anchor; advisory names are tie-breakers only. (Inference: the paper measures localization, not our ranker.) | wrong sink / wrong entry point (20 of 32 never-admitted CVEs) | Small: weight change plus re-run on the 16 ground-truth seeds in `gA.md`/`gB.md`. |
| 4 | **Walk the call graph from the root cause to get the other roles.** Their Table VI shows that the needed functions often sit one call away. For Python: callers of the root-cause function, up to a public symbol, give the entry-point candidates (`sink.fq_call`). Callees with a dangerous primitive (open, subprocess, requests, eval) give `harmful_calls`. This would turn the LLM judge's "pick one of the mentioned names" into "pick a public caller of the root cause", and check that a path exists. Not in the paper; our extension. | no entry-point check; wrong sink; harmful_calls never proposed | Medium: Python AST or tree-sitter call resolution within one package; re-exports via `__init__` need handling (the paper offers nothing here). |
| 5 | **Pull effect evidence from the advisory with verbatim-span fields.** Extract vulnerability type, exploitation method, impact and attack example. Require a quoted span for each field (91% accuracy, p.9). Choose `v_dyn.witness` from the impact and attack-example spans, for example "reads arbitrary file" leads to `file_read`, instead of the CWE-only rule at `harvest/facts.py:125`. Record "no impact span" as `needs_human`. | wrong witness (7 of 32) | Small to medium: one extraction prompt plus a mapping table. |
| 6 | **Let the judge return a set or "none".** Their ground truth is a set: Hit@5 is far above Recall@5 for multi-location bugs, and entries with no root cause are dropped rather than forced. Our judge must pick one, and in 11 of 43 seeds its own note says no candidate fits. Allow `none` (seed goes to review) and multiple root causes. | wrong entry point; silent wrong picks | Small. |
| 7 | **Validation protocol to copy.** Cochran-sized stratified samples, two annotators who see the agent's evidence but not its output, Cohen's κ. Plus a *memorization probe*: give the LLM only the package and CVE ID and see how often it reproduces its pick. That tells us whether the judge reads the code or recalls the CVE. | trust in every LLM-filled field | Small. |
| 8 | **Separate "Supporting fix" from root cause for MUT.** Their supporting-fix label (for example, a new helper the fix calls) should not go into `vulnerable_functions`. Otherwise VCNP removes the wrong code. This fits the "check-only fix" rule already in `vulnfuncs.py:18-20`. | root cause wrong when filled | Small (comes with idea 1). |

## 7. Limitations and what does not transfer

- **Their target is the root cause only.** There is no sink, entry point or effect, and no client or app
  reachability. Our hardest faults (wrong sink, can't-host apps, witness) are outside their scope. Ideas 4 and
  5 are our extrapolations, not their results.
- **There is no execution.** Correctness means matching a fix-diff-plus-LLM ground truth. Their ground truth
  "may ... omit unchanged affected locations", so a guard added in a caller marks the guard as the root cause.
  That clashes with our rule 4, where `vulnerable_functions` is where the harmful operation runs.
- **They assume a source repository with fix commits.** Our seeds act on installed wheels: repository paths
  have to be mapped to installed paths, and `upstream_fix: none` happens. They drop entries without a usable
  fix or root cause; we cannot just drop them.
- **Packaging is ignored.** Nothing on versions or affected ranges, package-registry layout, re-exports
  (`pkg/__init__.py`), or monorepos with several packages.
- **Agents see the whole repository at the vulnerable revision**, history blocked. Our setting allows, and
  benefits from, seeing the fix. Their numbers are a lower bound for "locate with the fix" and not directly our
  task: with the fix, the open question is classification (idea 1), not search.
- **Model and cost.** The best models are GPT-5.6 Sol (xhigh) and DeepSeek-V4-Pro with 100 steps per entry.
  No variance was reported because of cost (p.10). Our local models may be weaker; unverified.
- **Python evidence is aggregate only.** It is the largest cross-project language group (130 projects) with
  agent Recall@5 of 84.5 to 89.4 (Fig. 6). There is no per-CWE or PyPI-library breakdown, and RQ3c's call
  analysis includes only CPython for Python.
- **Same-model bias.** GPT-5.6 Sol both builds the labels and is evaluated (p.10).
