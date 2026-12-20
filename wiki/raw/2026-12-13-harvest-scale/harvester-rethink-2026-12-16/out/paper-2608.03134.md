# arXiv 2608.03134: CLEAR (read for the harvester rethink)

Source: PDF fetched from https://arxiv.org/pdf/2608.03134 (v2, 13 pages), local copy and text in
`scratch/paper1/` (`dl/paper.pdf`, `paper-paged.txt` = text prefixed with the PDF page number).
Page numbers below are PDF pages. The ID resolves to the paper named on the abstract page; it is a real
and related paper, but it addresses a **different task** from ours (see section 2).

## 1. Bibliographic data and summary

- **Title:** CLEAR: Causal Context-Based Agentic Reasoning for Vulnerability Detection
- **Authors:** Sungju Yun, Sijune Hwang (equal contribution), Yeonjoon Lee (corresponding), Kyungtae Kang,
  Sungbin Park; Hanyang University, Ansan, Korea.
- **Date:** arXiv v1 2026-08-04, v2 2026-10-06 (`arXiv:2608.03134v2 [cs.CR] 6 Oct 2026`, p.1).
- **Venue:** not stated. ACM template with CCS concepts (p.1); no conference named.
- **Code/data:** "available in the figshare repository, https://doi.org/10.6084/m9.figshare." (p.11). The DOI
  in the PDF stops there, with no record ID. The prompts and the failure-case traces are in a
  "Supplementary Material" that is not in the arXiv PDF (pp.4, 11).

**Summary.** CLEAR is a function-level vulnerability *detector* for C/C++ and Java. From training-split CVE fix
data it builds a "Vulnerability Causal Knowledge Graph" (VCKG). Each CVE function becomes an LLM-extracted chain
Entrypoint -> Precondition -> Root Cause -> Fix Intent (+ CWE), and the chains are linked across CVEs by embedding
similarity and LLM judgement. At test time four LLM agents (Collector, Claim, Critic, Judge) retrieve similar
chains for an unseen function, then argue and decide whether it is vulnerable and which CWE it is. It beats
VulTrial on PrimeVul's paired metric (P-C 19.17 vs 8.31) and on a curated 66-pair Java set (21.36 vs 12.45).

## 2. Problem and setting

- **Task:** binary vulnerable/benign classification of a single function, plus CWE classification. It is
  evaluated *pairwise*: a vulnerable function and its patched twin must get opposite labels (P-C) (p.6, §3.3).
- **Languages:** C/C++ (PrimeVul) and Java (their "Java-Pair" set, built from CVEFixes + MegaVul + CleanVul,
  with CVE/CWE filled in from the NVD and OSV APIs, and pairs kept only at string similarity >= 0.8) (p.5, §3.2).
- **Inputs (graph build, offline):** "raw vulnerability data—consisting of source code, CVE descriptions, and
  patch information" (p.3, §2.1). Unit = "a function-level code snippet aligned with its associated CVE
  metadata and patch information" (p.3–4).
- **Inputs (detection):** one target function, no CVE text and no patch.
- **Outputs:** vulnerable yes/no, a CWE, and a textual claim with EP/PC/RC (Fig. 7, p.6).
- **No package, API boundary, version, client app, PoC or execution anywhere.** The roles are text labels on a
  function snippet, not locations in a library that a client reaches.

## 3. Method mapped to our four roles

How CLEAR extracts its causal nodes (all four by the same mechanism):
> "Using this vulnerability data as input, a Large Language Model (LLM) analyzes the logical dependencies
> within the source code and descriptive metadata to identify the five core causal entities (EP, PC, RC, FI,
> and CWE) and determine their roles within the vulnerability lifecycle." (p.4, §2.1)

There is no patch-diff AST, call graph, taint, static or dynamic analysis. Extraction is one LLM prompt per
function (gpt-4o-mini, temperature 0; p.5 §3.1). AST and data flow are named only as future work (p.11).

| Our role | CLEAR's counterpart | How located | Verified? |
|---|---|---|---|
| **Entry point** (`sink.fq_call`) | **Entrypoint (EP)**: "The initial execution context or interface where untrusted input enters the system." (p.2) | LLM reads the snippet plus the CVE text. In practice EP is the snippet's own function: Fig. 3 (p.3) gives `get_next_file function` for the function `get_next_file`, and Fig. 7 (p.6) gives `callback_glewlwyd_user_auth function`. No caller or reachability analysis. | No. Ablation: dropping EP barely matters (P-C 19.17 -> 18.24) because "the reasoning agents can largely infer execution entry points from the source code itself" (p.8, RQ3). |
| **Root cause** (`sink.vulnerable_functions`) | **Root Cause (RC)**: "The core logical error or architectural weakness that inherently constitutes the security flaw" (p.2). It is a *description* (e.g. "buffer overflow risk … accesses the last character … without ensuring it is safe", Fig. 3), not a function name. | LLM over the vulnerable function, the CVE text and the patch. The function is given (dataset rows are already function-level), so CLEAR never has to *find* the root-cause function. | No. Only a human Likert audit (section 4). |
| *(fix side, no field in our seed)* | **Fix Intent (FI)**: "The developer's underlying logic and the targeted patch logic applied to neutralize the flaw, serving as the primary differentiator between vulnerable and safe code." (p.2). Linked RC -> FI by a `mitigated_by` edge (Fig. 3). | LLM reads the patch ("as shown in the patch diff", Fig. 7). | No. |
| **Sink** (`sink.harmful_calls`) | **None.** No node for the dangerous call. Sink-like facts appear only inside RC prose ("directly accesses the last character"). | — | — |
| **Effect** (`v_dyn.witness`) | **None.** The nearest is the CWE node (`classified_as`) and the Precondition, an environmental or program state "required for a flaw to be reachable or triggered" (p.2), e.g. "When configured with ReuseSession=true" (Fig. 7). | LLM. | No execution. |

How the roles are *used* at detection time (p.5, §2.2):
- The Collector extracts the target function's EP with the same LLM prompt and retrieves the "Top-5 most similar
  historical EP nodes" by embedding, then walks their Local, Neighbor and Global edges. An LLM "Edge Filtering"
  step drops next-hop nodes without "a genuine logical relevance to the specific context of the current source
  code". If everything is dropped it falls back to PC and RC similarity (p.5).
- Claim "is constrained to map the target code's execution flow onto the retrieved causal paths (e.g., EP → PC → RC)"
  (p.5).
- Critic "attempts to refute the proposed hypothesis … specifically searching for missing fix intents (FI) or
  unmet preconditions that would invalidate the exploit" (p.5).
- Judge gives a **per-element verdict**. Fig. 7 (p.6) shows `"precondition_status": "POTENTIALLY_SUPPORTED"`
  and `"root_cause_status": "POTENTIALLY_PRESENT"`, each with a reasoning string, then an overall decision and a CWE.

Cross-case linking (pp.3–4): Neighborhood edges join same-type nodes only ("Restricting alignment to same-type
nodes prevents structurally incompatible cross-role associations", p.4), within the same CWE cluster, top-k = 5
by MiniLM embedding. Global edges are proposed by an LLM over 2-hop subgraph windows of about 260 nodes.

## 4. Validation

- **Ground truth for detection:** dataset labels (PrimeVul's paired test split; their Java-Pair split). Training-split
  CVEs only go into the graph: "test code slices are treated strictly as unseen queries" (p.3).
- **Sizes:** PrimeVul 7,578 train / 960 val / 870 test, 433 pairs scored. Java-Pair 214 / 27 / 132, 66 pairs,
  10 repeated runs with CIs (p.5).
- **Headline numbers (Table 1, p.8):** PrimeVul P-C 19.17 (VulTrial 8.31, Vul-RAG 8.78), VPS 10.62. Java-Pair P-C
  21.36 ± 1.48 (VulTrial 12.45 ± 2.08). **No precision or recall is reported.** The pairwise rates show a strong
  benign bias: P-B (both members called benign) is 67.67 on PrimeVul and 57.72 on Java-Pair. That means
  CLEAR calls *both* versions safe in about two-thirds of PrimeVul pairs (Table 1).
- **CWE classification (Table 5, p.10):** PrimeVul Macro-F1 8.43 / Weighted-F1 23.57 / MCC 19.84. Java-Pair 24.51 /
  38.60 / 40.52.
- **Backbones (Table 4, p.10):** gpt-5-mini reaches P-C 27.48 on PrimeVul. They keep gpt-4o-mini for cost and
  lower variance (p.9).
- **Role extraction itself has no ground truth.** RQ6 (pp.10–11) is the only check on the extracted
  EP/PC/RC/FI. Two experts rated "30 representative VCKG instances" on a 5-point Likert scale, triplet by
  triplet. Scores: Local VCKG validity 4.83 ± 0.56 (quadratic-weighted κ = 0.76), Neighbor edges 3.58 ± 1.07
  (κ = 0.45), Global edges 4.14 ± 1.10 (κ = 0.51).
  Note an inconsistency in the paper: the body calls it "a blind review" by "two domain experts" (p.10), while
  the answer box calls it "an internal expert audit conducted by the author team" (p.11).
- No PoC, no execution, no reachability check, and no per-role precision against a fix-commit oracle.

## 5. Failure modes reported

From "Discussion: Edge Case and Failure Mode Analysis" and "Limitations" (p.11):
1. **Cross-domain context pollution.** "out-of-domain security knowledge fetched during retrieval prompts the
   Critic Agent to construct conservative counterclaims, leading to false-positive-preventing rejections". Wrong
   retrieved context makes the critic too skeptical.
2. **"Cognitive Illusion of Defensive Constructs".** "the LLM backbone misinterprets superficial error handling
   (e.g., NULL checks) as proactive input validation, prematurely discarding valid vulnerability hypotheses."
3. **Multi-precondition flaws** (e.g. use-after-free). The local graph abstracts away the micro-level variables
   (`tlen == tcap`) that decide the bug. They claim neighbor aggregation partly restores this, but give no number.
4. **Semantic similarity bias.** "Nodes with similar textual descriptions may be connected even when they are
   causally unrelated, while nodes describing the same vulnerability mechanism may remain disconnected if their
   textual representations differ" (Limitations).
5. **Intra-procedural only.** Inter-procedural taint "across library interfaces" and caller/callee summaries are
   future work (p.11).

**Nothing in the paper resembles our specific faults.** It does not cover picking a name mentioned in the
advisory instead of the real function, wrapper or helper confusion, re-exports, or affected/fixed version
ranges. The task never needs them, because the function is handed to the system. Failure mode 2 is the one
that does map onto us: our `vulnfuncs.py` check-only rule and any LLM step that reads an added `if …: raise`
can mistake a superficial guard for the fix, or the reverse (my inference).

## 6. Ideas for the VEX-DS harvester

The paper gives no evidence on role *localisation*. What we can borrow is structure (a typed causal record,
a refute step, per-role verdicts, same-CWE exemplars), not a validated technique. Ordered by value to us.

1. **Per-role verdicts with an explicit "not supported" outcome, instead of a forced single pick.**
   CLEAR's Judge returns a status for each causal element (`precondition_status`, `root_cause_status`; Fig. 7, p.6).
   Our LLM judge must choose one candidate, and in 11 of 43 seeds its own note says none is the real entry point
   (BRIEF). Adopt a judge output of `{entry_point: {name, status: SUPPORTED|POTENTIAL|NOT_FOUND, reason},
   root_cause: {...}, sink: {...}, effect: {...}}`. Treat `NOT_FOUND` on the entry point as "do not build the
   seed unreviewed". **Addresses:** wrong sink (`fq_call`) and no entry-point check. It turns silent wrong picks
   into refusals. **Effort:** small (prompt and schema change in the judge, plus a gate in seed write-out).

2. **A Critic step that tries to refute "candidate X is the entry point" against the fix.** CLEAR's Critic
   looks for "missing fix intents (FI) or unmet preconditions that would invalidate the exploit" (p.5). For us,
   ground the refutation in code facts, not LLM recall: does the chosen `fq_call` reach a function the fix
   changed (the `vulnfuncs.py` AST-diff candidates) in the installed wheel? Their failure modes 1–2 (p.11) show a
   critic fed only text becomes over-conservative (P-B 67.67). So the critic should get a call-path fact
   (reaches / does not reach / unknown) and the fix hunk, never retrieved prose from other CVEs. **Addresses:**
   wrong sink, no entry-point check, root cause not filled (it forces `vulnfuncs` to run before the
   judge). **Effort:** medium (a static call-reach check from public API to changed functions on the wheel, for
   example a name-level call graph or the existing `--resolve` extended; plus one critic prompt).

3. **Record Fix Intent and tie it to the root cause, then derive the sink from it.** CLEAR's RC -`mitigated_by`-> FI
   edge (Fig. 3) is what lets it tell fixed from vulnerable code. In our seed, store a short `fix_intent` (what the
   fix adds: a path check, an allow-list, a size cap) next to `vulnerable_functions`. Then propose
   `harmful_calls` as the call(s) the added check guards in the fixed code. That extends `vulnfuncs.py`'s
   existing check-only rule ("maps it to the functions it calls that it protects"), which today only prints
   function names. **Addresses:** root cause not filled, sink (`harmful_calls`) never filled, wrong sink.
   **Effort:** small–medium (the AST diff already exists; add "calls dominated by the new guard" and write them as
   `needs_human` proposals).

4. **Same-CWE exemplar retrieval for the harvester LLM.** CLEAR retrieves top-5 solved chains, restricted to the
   same CWE cluster and same role type (p.4), and reports that unrestricted retrieval pollutes the reasoning
   (p.11). We have 16 hand-checked seeds (`gA.md`, `gB.md`) and the admitted seeds. Give the judge 1–3
   same-CWE solved seeds as few-shot examples (entry point, root cause, sink, witness). **Addresses:** wrong
   witness (it replaces or overrides the CWE-918-or-filesystem rule at `f5244de0:src/vexds/harvest/facts.py:125-129`
   with per-CWE precedent, e.g. `file_read` for path-traversal reads) and wrong sink. **Effort:** small (a lookup
   keyed by CWE, no embeddings needed at our scale). Risk: with only 16–20 exemplars, coverage of CWEs is thin.

5. **A small, measured role audit, done better than theirs.** Their only role check is a 30-item Likert audit
   with κ. For us: sample about 30 harvested seeds, have two reviewers mark each role correct/incorrect against the
   fix commit (not Likert), and report per-role accuracy and κ. This gives the paper a number for "unreviewed
   seed quality" and a baseline for ideas 1–4. **Addresses:** measurement for all faults. **Effort:** small
   (reviewer time). Numbers must then come out of a `vexds` command per AGENTS.md.

Not worth adopting: the knowledge graph itself (global edges, 2-hop LLM linking) or embedding similarity. Their own
limitation section says similarity links causally unrelated nodes. Their RQ2/RQ3 ablations show the gain comes
from the PC/RC/FI content plus the agent loop, not from the entry-point node.

## 7. Limitations, and what does not transfer

- **Different task.** CLEAR classifies a given function. Our harvester must *locate* four things in a package
  from an advisory and a fix. CLEAR never solves the localisation problem we fail on: the function is the
  dataset row.
- **Entry point means something else.** Their EP is the function itself, with no API boundary. Ours is the
  public, importable callable a client app uses. Their ablation finding that "EP doesn't matter" (p.8) does not
  carry over: for us the entry point is the main source of failure (20 of 32 checkable failures were wrong sink).
- **No sink and no effect roles**, so nothing in the paper informs `harmful_calls` or `v_dyn.witness`.
- **No verification of roles** beyond a 30-sample Likert audit whose blindness the paper itself states
  inconsistently. No per-role precision or recall. Headline metrics are pairwise detection scores with a large
  benign bias (P-B 57–68).
- **Language and ecosystem.** C/C++ and Java functions only. Nothing on Python dynamic dispatch, `__init__`
  re-exports, wheels versus repo layout, or version ranges. Python-specific issues (re-exported names,
  `Class.method` vs module function, private `_helpers`) are untouched.
- **Reproducibility.** Prompts are in an absent supplement and the figshare DOI is truncated (p.11). The
  extraction prompt cannot be reused directly.
- **Model.** gpt-4o-mini at temperature 0. Our harvester's LLM differs; transfer of prompt behaviour is unverified.
