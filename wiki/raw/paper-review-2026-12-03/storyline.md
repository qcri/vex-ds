# Storyline review (red thread), paper @ a7925eb, PDF 72 pp.

Reviewer role: **storyline**. The paper was read from start to end as a careful reader of an arXiv methods paper in software security would read it. Page numbers are PDF pages. File:line points into the Overleaf snapshot `ov-review/`. Many paragraphs are a single source line, so the line given is where the paragraph starts.

## 1. Summary

The core argument is sound and unusual: impose the label instead of inferring it, then check it. §3 states it carefully, and the evaluation is unusually honest about what the verifier does not prove. The thread breaks in three places.

1. The front matter and the evaluation tell different stories. The abstract, the contribution list and the conclusion evaluate "an open-source agentic generator" (the blueprint) and give its per-part numbers. §5 evaluates two tools, and its headline is on an 81-sample subset.
2. The front matter's robustness claim ("changes about one verdict in three under an identifier rename") contradicts RQ3.4's own finding: obfuscation flips about as many verdicts as a second run of the same version.
3. Some claims that frame the contributions are weaker in the body than the abstract makes them:
   - "postcondition entails a justification" fails under the second-route counterexample of §5.1.5.
   - "admits only after all three roles confirm" does not hold on real-world consumers, where V_stat is advisory.
   - The not_affected "witness" is only the imposed postcondition. The independent run is not in it.
   - The "external-validation protocol" named as part of the primary contribution is never delivered.

The weighting is off as well. The seed harvester takes 6.5 pp of §4 and an accuracy study, yet no contribution claims it and §6 declares it "outside the scope of this framework". RQ3 (13 pp) is organised around tool repair (RQ3.3), not around the paper's claim that justification labels reveal what status labels hide. That claim's best evidence is §5.3.6, which no RQ asks for.

**Top 5 findings**
1. Make the robustness claim match RQ3.4 in the abstract, contribution 3, the conclusion, §6 "Operational use" and §7 (#2, #9, #34, #41, #44, #46).
2. Make the front matter name both tools and use one headline denominator, together with the constant-answer baseline. On all 135 samples, "two thirds correct" is below what an always-not_affected tool scores (#1, #7, #9, #32).
3. State the single-route assumption under which φ entails the justification. Make the abstract match the real-world V_stat relaxation, and put V_dyn's no-effect run into the not_affected witness, or say plainly that it is not there (#3, #15, #17, #19).
4. Reframe RQ3 around the paper's utility claim, end each RQ with its answer, and move the up-front answer boxes, which use undefined terms, to the end of each RQ (#24, #26, #31, #33).
5. Cut repetition (the self-check caveat appears 8 times, the D_rej bookkeeping 7 times). Move the harvester internals, the crawl, Table 2 and the tool-forensics detail to appendices. Bring Table 20, the heart of contribution 1, into §3 (part C).

---

## A. The argument as it stands

**Abstract (p1).**
- Claim: VEX justifications need re-checkable ground truth, and VEX-DS imposes labels by construction with witnesses.
- It gives numbers for the synthetic part and the real-world part, then a caveat on verifier agreement, then the tool result.
- Thread issues:
  - It evaluates "an open-source agentic generator" (singular) although §5 runs two tools.
  - Its last clause presents the flip rate as a robustness failure, which RQ3.4 does not support.
  - The caveat sentence ("Because one verifier role checks...") sits between the construction numbers and the grading pipeline and interrupts the problem → method → result order.

**§1 Introduction (pp1-3).**
- Flow: SCA volume, then VEX as the answer, then agentic generators (blueprint, OWASP), then the gap (only VEX-Bench, unexecuted labels; binary datasets; Boolean reachability), then inverting label assignment, then the contributions.
- The problem → gap step is clear.
- Breaks:
  1. The gap paragraph ends on "Yet the NVIDIA blueprint reports only internal accuracy...". "Yet" does not follow from the Rasheed sentence before it.
  2. The method paragraph names an "external-validation protocol" as part of the primary contribution. Nothing in the paper delivers one (§6 says "No tool outside the construction re-labels the samples").
  3. There is no intuition or example of what "a transformation whose postcondition entails a justification" looks like. The reader meets it only in Fig. 2/3 on pp5-9.
  4. "We ... use the resulting benchmark to evaluate NVIDIA's vulnerability-analysis blueprint". OWASP's tool, named one paragraph earlier, disappears and comes back only in §5.
  5. Transitive dependencies are half the benchmark (15 of 32 seeds, 6 of 10 apps), but the introduction never says why they matter. Rasheed et al. are cited for something else.
  6. There is no roadmap paragraph.

**§2 Background (pp3-4).**
- Claim: CISA's five justifications versus the CycloneDX vocabulary, which does not map one-to-one. VEX-DS adopts CISA. SBOM is the complementary artifact.
- Hand-over to §3 is implicit (no closing sentence).
- The vocabulary-mapping argument (Table 2, Table 17) prepares a scoring problem that never arises: the blueprint runs with its CISA option, and OWASP's tool writes CISA values (§5.3.1 "Label mapping").
- The SBOM paragraph comes after VEX although VEX is defined relative to it.

**§3 Framework (pp4-12).**
- Claim: a language- and class-parametric construction made of three stages, each followed by the same verifier. §3.1 gives the overview, §3.2 the definitions, §3.3 the stages, §3.4 the verifier.
- Good: Fig. 2 (running example) and Fig. 3 (one lane per justification) carry the idea well. "Direction of the roles" and "Rejection as an observable signal" set up RQ1 precisely.
- Breaks:
  1. §3.1 uses P_s, V, γ, the PoC, D_rej with its four rejection types, the probes ("a variant's harmless run uses the probes", p6) and the fixed-version run before §3.2 defines any of them. §3.1 is an overview that is more detailed than the section it previews.
  2. The pipeline is stated by Algorithm 2 (Appendix B), Algorithm 1 (inside §4.2.3, p24, with the comment "CodeQL, then Pysa" and the clause "P is real-world") and Algorithm 3 (Appendix F). The framework's verifier is thus defined inside the implementation section, with implementation choices in it. This undercuts the claim that the framework is "stated independently of language and vulnerability class".
  3. The central claim, "postcondition entails the justification", is asserted ("a sufficient condition", p8), not argued. The φ per justification that would carry the argument (Table 20) is in Appendix D. §5.1.5 later gives a counterexample (a second route via yaml.load), so the entailment holds only under an unstated single-route assumption.
  4. §3.4 says the independence of a role's evidence is "an instantiation property ... §5 quantifies it". §5.1.5 is qualitative.

**§4 Reference implementation (pp13-27).**
- Claim: each stage and role realised with concrete tools.
- §4.1 (6.5 pp) is the seed harvester: sources, reconciliation rules, CWE→class rules, the scoring table for api_c, raw-sink re-anchoring, the grounding sandbox, LLM re-ranking, dispositions, provenance, the vulnerable-function derivation, and an accuracy study on "the ten CVEs of our first seed set" (Tables 6-7).
- Breaks:
  1. No contribution, RQ or claim asks for the harvester. §6 then says "Harvesting seeds lies outside the scope of this framework, because prior work already addresses it", which contradicts 6.5 pp of §4.
  2. The accuracy study is a result outside the evaluation, on a different seed set ("seven of which are in Table 3") and a 38-seed development set.
  3. §4.1.1 promises that the disclosure date "matters for the contamination analysis (§6)". §6 has no such analysis, only a TBD.
- §4.2 (8.5 pp) re-walks §3.3-3.4 stage by stage. Much of it restates §3 (D_rej, OBF order, which runs apply, comment stripping) before adding detail.
- Hand-over to §5: none. §4 ends on "Verifier caveats", a fourth statement of the self-check caveat.

**§5 Evaluation intro (pp28-29).**
- Two axes (construction, use), three RQs, with the answer boxes placed up front.
- The RQ3 box (p28) uses strict FNR, FPR, "fixes", "six defects", "a tool that always answers not_affected" and Gemma 4 26B-A4B. All are defined only on pp40-43, so the box cannot be read where it stands.
- "Benchmark build" (p29) is a good hand-over.

**RQ1, construction (pp29-33).**
- Asks: yield, rejections, cost, and the evidence beyond the postcondition. All four are answered (§5.1.2-5.1.5).
- §5.1.5, "What a label rests on", is the best paragraph of the paper for honesty. It also contains the counterexample that should be moved up into §3 as an explicit assumption.
- No closing answer: the subsection ends on "We claim no label validity beyond these witnesses" and RQ2 starts.
- Missing: a per-role analysis. On the synthetic part V_stat rejected one candidate (snorkel, which V_dyn and V_spec accept). On the real-world part V_stat would have removed 9 of 10 apps. The contribution-2 claim (three roles each add something) is not tested.

**RQ2, real-world (pp33-39).**
- Asks whether the later stages run unchanged on real apps, and which justifications cannot be imposed. Both are answered (§5.2.6, §5.2.5).
- About half of RQ2 (§5.2.1-5.2.3, Table 13, the lock-file-versus-code-first story) is a mining methodology that no question asks for.
- "Realism" (Table 14) is an answer to a threat (synthetic realism) that §6 then repeats.
- RQ2 ends on "Ethics and disclosure", not on its answer.
- The answer box says "three causes account for all refusals". The body restricts that to transformations that apply to the synthesized consumers, and lists "Other refusals" (CNP).

**RQ3, tools (pp39-52).**
- Four sub-questions (accuracy, why, fixes, obfuscation) plus §5.3.6 "side by side", which is not a question.
- Strong: the failure analysis (§5.3.3, "One pattern"). It is what makes the justification labels worth having.
- Thread problems:
  1. RQ3.3, "how much does fixing their defects help", is a question about the tools, not about VEX-DS. It adds about 2.5 pp and a second version of each tool, which then doubles every later table.
  2. RQ3.4's finding (obfuscation flips ≈ run-to-run flips) is the opposite of what the front matter claims.
  3. §5.3.6 holds the cleanest evidence for the utility claim of contribution 3. The two tools tie on affected recall (24/29 against 23/29), and only the justification labels separate them. It sits after the RQs, unasked.
  4. "neither tool is yet fit to issue VEX statements on its own" is a verdict no RQ asks for.
  5. "Elsewhere in the paper, the generator is the blueprint; this section names each tool" (p40) patches the inconsistency instead of fixing it.

**§6 Limitations and discussion (pp52-54).**
- Honest on self-check, scale and the two-tool comparison.
- Breaks:
  - It mixes threats with discussion ("Operational use", "Coverage and future classes").
  - It contradicts §4 on harvesting.
  - "Comparison of two tools" warns about a CycloneDX→CISA mapping that no evaluated tool needed.
  - "a single-shot LLM on the generator's base model is the first baseline" refers to a baseline that is never run.
  - Missing threats (part D).

**§7 Related work (pp55-56).**
- The VEX-Bench paragraph sharpens the gap well: no executed evidence, off-vocabulary labels, static rather than dynamic benchmark. SCARVA is used well (its control group corresponds to our matched parent).
- Missing: the closest methodological lineage, labels by construction through vulnerability injection, and the robustness-of-code-models literature (part D).
- The last paragraph repeats the surface-form claim that RQ3.4 does not support.

**§8 Conclusion (p56).**
- Restates the blueprint-only framing and the one-in-three-flips claim. Omits OWASP's tool and RQ2.
- "Regulation mandates VEX statements" is stronger than the introduction's "reinforced by regulations".

---

## B. Problem → gap → contribution → evidence

Problem: agentic VEX generators emit justifications at scale. Gap: no public ground truth at justification granularity whose labels a third party can re-check.

| # | Contribution as stated (§1) | Where delivered | Does the evaluation support it? |
|---|---|---|---|
| C0 | "This construction methodology, comprising the transformation taxonomy, witness format, three-role verifier, and **external-validation protocol**, is the primary contribution" (p2) | Taxonomy: §3.3. Witness: Def. 3.1. Verifier: §3.4. External-validation protocol: **nowhere**. | The external-validation protocol is undelivered. Remove it, or say what it is (the replay of witnesses, App. H.1(i)?). |
| C1 | Constructive, witness-backed labeling: each CISA justification mapped to a transformation whose postcondition **entails** it; 4 of 5 instantiated | §3.3, Fig. 3, Table 20 (appendix), §4.2.2 | **Partly.** RQ1 shows the construction works (106 not_affected over 4 justifications, 3 rejected). RQ2 shows where it cannot be applied. But "entails" is contradicted by §5.1.5 (second route) and §5.2.5 (several routes, refused). The not_affected witness is the imposed φ itself (Alg. 1, l.12-13), so "backed by a witness" is circular for not_affected. The independent evidence (V_dyn's no-effect run) is in the verification record, not in the witness. |
| C2 | Three-role verifier that gates admission; agreement cannot establish validity on its own | §3.4, §4.2.4 | **Partly.** No per-role contribution is reported. V_stat is relaxed on real-world consumers (14 of 23 samples admitted over a failing V_stat, p27), so "gates admission" holds for the synthetic part only. The contribution sentence spends half its length on the caveat. Better: state what the verifier provides (differential runtime evidence plus a structural check), and leave the caveat to §3.4 and §6. |
| C3 | Empirical study: 17 CVEs / 32 seeds / 135 + 231; eleven real seeds; benchmarking pipeline on the blueprint, "surfacing error classes invisible to binary benchmarks", with per-part numbers | §5 | **Supported in substance, misreported in the front matter.** OWASP's tool is missing. The numbers (44/68, 45/67) are on a different base from the RQ3 headline (55/81). The flip claim contradicts RQ3.4. The "invisible to binary benchmarks" claim is argued (§5.3.3 "One pattern", §5.3.6), not measured. That is fine if §5.3.6 becomes the answer to an RQ. "so that third parties can re-run their witnesses": the replay does not repeat the harmless and fixed-version runs (App. H.1(i), p67), which are exactly the runs the paper calls independent. |
| (none) | Seed harvester, vulnerable-function derivation, and their accuracy (§4.1, 6.5 pp) | §4.1 | Not claimed, not asked, and declared out of scope in §6. Either claim it (as an engineering contribution with its accuracy study) or move it to an appendix and fix §6. |
| (none) | Code-first mining of real applications (§5.2.2-5.2.3) | §5.2 | A useful negative result (lock-file search fails), but unasked. Appendix, with one sentence kept in RQ2. |

**Are the RQs the right questions?**
- RQ1 matches C1/C2 and should add "which role decides" (per-role rejection counts and a hypothetical V_stat-off yield).
- RQ2 matches the claim of generality to real code.
- RQ3 should test the utility claim of C3 directly. Proposed rewording: *RQ3: Do justification-level, witness-backed labels reveal tool behaviour that a status-only benchmark hides?*
  - RQ3.1: status versus status+justification, against constant baselines.
  - RQ3.2: what the per-justification errors reveal (the failure analysis).
  - RQ3.3: are verdicts stable on matched pairs beyond run-to-run noise?
- The defect fixes become evidence that the diagnoses are actionable: one subsection, the rest in an appendix.

**Does each RQ end with a clear, stated answer?**
- The answers exist, but only as boxes 1-24 pages before their evidence, and the RQ3 box is unreadable at p28.
- No RQ subsection ends with its answer.
- RQ2's box overstates ("all refusals").
- RQ3's box ends on an unasked verdict ("neither tool is yet fit...").

---

## C. Proportion and repetition

**Pages per part (main text 56 pp)**

| Part | Pages | Weight vs importance |
|---|---|---|
| Abstract + §1 | 1-3 (≈2.3) | Right length. Lacks an example and a roadmap. |
| §2 Background | 3-4 (≈1.3) | Table 2 is heavy for a mapping the evaluation never uses. Keep Table 1 and one paragraph, move Table 2 next to Table 17. |
| §3 Framework | 4-12 (≈8.5) | Core contribution, appropriate size. §3.1 is too detailed and §3.2 comes after it. Table 20 (the actual taxonomy) is in the appendix. |
| §4.1 Seeds, harvester | 13-19 (≈6.5) | **Over-weighted.** Not a claimed contribution. Keep about 0.75 pp: what a seed record holds, that it is drafted and confirmed, and the accuracy in one sentence. Move Tables 4-7 and the rules to a new appendix. |
| §4.2 Stages, verifier | 19-27 (≈8.5) | Needed for reproducibility, but about a third restates §3. Isolation, timeouts, the prompt-section table (Table 8) and the probe catalogue can go to appendices. |
| §5 intro + RQ1 | 28-33 (≈5.3) | Right. |
| RQ2 | 33-39 (≈6.5) | About 2.5 pp is selection/crawl methodology. Move it to an appendix and keep S1-S6 as a list. |
| RQ3 | 39-52 (≈13) | Over-weighted toward tool forensics. OWASP's defect list (§5.3.3 second half, §5.3.4 OWASP part, ≈2 pp) and the released/fixes/run-2 cross-product dilute the message. |
| §6 | 52-54 (≈2.7) | Mixes threats and discussion. Missing threats (part D). |
| §7 + §8 | 55-56 (≈1.8) | Related work is thin on lineage. The conclusion is short and blueprint-only. |
| Appendix | 58-72 (≈14) | Fine as a store. Several TBDs in App. J. |

**Concepts explained more than once** (each place listed)
1. *Verifier agreement is a construction self-check and cannot establish label validity* (8×): abstract; contribution 2 (main.tex:243); §3.4 "Rejection as an observable signal", last paragraph (p12); §4.2.4 "Verifier caveats" (p27); the RQ1 answer box (p28); §5.1 intro (p29); §5.1.5 "Not independent" (p32); §6 "Label reliability" (p53). Keep §3.4 (definition), §5.1.5 (evidence) and §6 (threat). Cut the rest to a pointer.
2. *Contents of D_rej (four rejection types; infrastructure failures excluded)* (7×): Fig. 1 caption; §3.1 (pp5-6); §3.4 (p12); §4.2.1 "What is recorded" (p22); §4.2.4 "Witness and rejected candidates" (p27); §5.1.1 "Procedure" (p29); App. H.1. Define once in §3.4.
3. *Order: OBF right after each admission, P_s first, then MUT* (5×): Fig. 1 caption; §3.1 (p6); §4.2 intro (p19); Fig. 5; Fig. 6. Keep §3.1 and the figures.
4. *Fixed-version run only for affected candidates, n/a for not_affected* (5×): §3.1 (p6); Table 9 caption; §4.2.4 "Runs of V_dyn" (p24); §4.2.4, harmless/fixed paragraph (p25); Alg. 2 l.13.
5. *V_stat advisory on real-world consumers* (6×): §3.4 "Witness" (p11); Alg. 1 l.6; §4.2.4 intro (p24); Table 9 caption; §4.2.4 "V_stat" (p27); Fig. 9 caption.
6. *IMAE not instantiated* (8×): §3.3.2 (p8); the registry paragraph (p9); Fig. 2 caption; Fig. 3; §4.2.2 "Coverage" (p23); §5.1.2 "Labels"; §5.2.5 "Other refusals"; §6 "Scale"; Table 20.
7. *Comment and docstring removal; real-world code keeps its comments* (4×): §3.3.4 (p10); §4.2.1 "Annotation removal" (pp21-22); §5.2.4 (p36); §6 "Residual surface cues".
8. *Clean, conservative instance, not the full semantic claim* (4×): §3.3.2, two consecutive paragraphs (p8); §6 "Scope of the transformations"; §6 "Realism".
9. *"A refusal is the construction declining a label it cannot make true"* (4×): §5.1.2 (p30); §5.2.5 (p37); §5.2.6, twice (pp38-39).
10. *VCNP needs F_c, VCCA needs H_c* (2×): §3.3.2 "What each transformation needs" (p9); §4.2.2 (p22).
11. *Blueprint pattern: dead guard yes, stub no, decides from version* (8×): abstract; contribution 3; RQ3 box; §5.3.2; §5.3.3 "One pattern"; §5.3.4; §5.3.6; §8.
12. *Blueprint's four-agent architecture* (3×): §1 (p2); §5.3.1 "The blueprint" (p40); App. J (p69).
13. *OWASP cannot be scored on CNP/VCNP* (5×+): §5.3.1 "OWASP's input"; "Two versions of each tool"; §6 "Comparison of two tools"; §7 "VEX-generation tools"; the captions of Figs. 10, 12, 14.
14. *Size gap, synthetic vs real (28 vs 2,692 LoC, 101 deps)* (2×, same numbers): §5.2.6 "Realism"; §6 "Realism".

**Move to the appendix:**
- §4.1.1-4.1.3 internals (Tables 4-7, reconciliation, the CWE rules, Table 5 weights, sandbox flags)
- Table 8
- §4.2.4 "Isolation" and the timeouts
- §5.2.2-5.2.3 with Table 13
- OWASP defect-by-defect paragraphs (§5.3.3 "The PyPI name...", "The target CVE does not reach...", "Failed checks...", "Fixed caps...", "The CVE under another name")
- the run-2 comparisons, except one summary sentence
- Table 2

**Move into the main text:**
- Table 20 (φ per justification): the one-table statement of contribution 1, belongs in §3.3.2.
- One sentence of Algorithm 2's loop structure, so §3.1 does not depend on Appendix B.

**Too thin for a reader:**
1. *No example in the introduction.* Add one sentence: "For example, wrapping each call of yaml.full_load in an `if False:` guard imposes vulnerable_code_not_in_execute_path; replacing the vulnerable constructors of the installed PyYAML by stubs imposes vulnerable_code_not_present."
2. *No argument for "entails".* Give, per justification, one sentence why φ implies the CISA definition, and state the assumption (all routes from P to F_c go through calls of api_c). Without it, §5.1.5's counterexample reads as a refutation.
3. *Transitive is not motivated.* One sentence in §1: most vulnerable libraries reach a product through another package, and a tool must then read past that package (which §5.3.3 shows the blueprint often does not).
4. *Attacker model.* "Adversary-controllable input" is never defined in §3. RQ2's S3 implicitly says a network entry point. State it in §3.2.
5. *"Witness" for not_affected.* The reader is told the independent evidence is V_dyn, but Alg. 1 puts only V_spec in the witness. One clarifying sentence is needed (finding #19).

---

## D. Academic positioning

**Is related work used to sharpen the gap?**
- Mostly yes for VEX-Bench (precise, two-pronged critique plus static versus dynamic), SCARVA, CVE-Genie and reachability SCA.
- Missing, and a reviewer will raise it:
  - *Labels by construction is not new in itself.* Vulnerability-injection corpora (e.g. LAVA, the Juliet/SARD test suites, Magma-style injected bugs) impose ground truth by construction. None is cited (refs.bib has none, unverified beyond grep). The paper should claim novelty in **what** is imposed: a not_affected *reason* on an exploitable consumer of a dependency, with a differential runtime witness. Not in constructing labels as such.
  - *Robustness to semantics-preserving transformations of code models and LLM vulnerability reasoning.* Only [31] (a co-author's relational-adversaries paper) is cited. There is a direct literature on renaming and refactoring attacks against code models and on LLM vulnerability reasoning under trivial edits. It would frame RQ3.4 and RAWR, and would temper the surface-form conclusion.
  - CyberGym and ExploitGym are cited in §3.3.1 and §6 but not in "Automated exploit reproduction", where they belong.
- §7 sits after §6, so the intro's two forward references "(§7)" ask the reader to jump 50 pages. That is acceptable, but then the intro's VEX-Bench critique must stand alone. It does.

**Threats and limitations: honest?** Yes on self-check, scale, the tool comparison and the VCCA line granularity. Incomplete on:
1. *Construct validity of RQ3.* The blueprint runs without web search. Its CVE agent finds no range or function in 293/366 runs, and its main reasoning finding ("decides from the version") may partly be a consequence of this. §6 uses the same fact only as evidence *against* contamination. It must also be a threat.
2. *Single generator of consumers.* Every synthesized consumer comes from one model and one template version, so diversity is bounded by one prompt. §7 concedes this generically through Chen et al., but §6 should say it concretely.
3. *Real-world concentration.* 3 CVEs, and 5 of 10 apps on one pdfminer.six CVE. RQ2's "pipeline runs unchanged" generalises from that.
4. *Single-route assumption.* Shown in §5.1.5 but absent from §6 "Label reliability", which says the labels rest on witnesses without the caveat that the witnesses cover only the calls of api_c.
5. *Experimenter-built "fixes".* The authors write, run and score the fixes. §6 says so for OWASP, not for the blueprint.
6. *Partial re-runnability.* Replay omits the harmless and fixed-version runs.

Structure: split §6 into "Threats to validity" (internal / construct / external) and "Discussion" (operational use, class boundary).

**Tone**
- Generally measured. Over-claims:
  - "Regulation mandates VEX statements" (§8)
  - "surfacing error classes invisible to binary benchmarks" (C3): prefer "that a status-only score does not show"
  - "keys on surface form rather than program semantics" (§7)
  - "neither tool is yet fit to issue VEX statements on its own" (RQ3 box, §5.3.6)
  - "The class boundary thus follows the vocabulary the benchmark labels, not an implementation convenience" (§6): rhetorical
- The causal "because it reasons from the declared package and its version" (abstract) rests on reading 76 VCNP runs and should be "consistent with".

---

## E. Proposed outline

Legend: **[keep]**, **[move]**, **[merge]**, **[cut]**, **[new]**.

1. **Introduction**
   - [keep] Problem: VEX volume and agentic generators (blueprint and OWASP's tool by name).
   - [keep] Gap: no re-checkable justification-level ground truth (VEX-Bench in two sentences).
   - [new] Idea with one example (if False → VCNIEP; stub → VCNP), and why transitive consumers matter.
   - [keep, edited] Contributions: (1) the taxonomy and φ; (2) the witness and three-role verifier with differential runtime evidence; (3) the reference implementation and benchmark (synthetic plus real-world); (4) the evaluation of two tools, showing what justification labels reveal. Drop "external-validation protocol".
   - [new] Roadmap sentence.
2. **Background**
   - [keep] VEX statuses and CISA justifications; SBOM first, then VEX.
   - [merge] Formats: Table 1 plus one paragraph on CycloneDX. [move] Table 2 to App. A beside Table 17.
3. **VEX-DS framework**
   - 3.1 [merge] Definitions first: seed, consumer (direct/transitive), label, witness, admitted sample, attacker model.
   - 3.2 [keep] Overview: Figs. 1 and 2, the stage order, without D_rej bookkeeping.
   - 3.3 [keep] Constructive labeling: Fig. 3, [move in] Table 20, one sentence per justification on why φ implies it, [new] the single-route assumption; then OBF and the label-neutral surface.
   - 3.4 [keep] Verifier: roles, admission (with the real-world parameter stated here), witness (state what is and is not in a not_affected witness), directions, D_rej (the only full definition), and the self-check caveat (here once).
   - [move] Algorithm 1 here, implementation comments stripped.
4. **Reference implementation**
   - 4.1 [cut to ≈0.75 pp] Seeds: what a record holds, how it is drafted and confirmed, and the accuracy in one sentence. [move] Tables 4-7 and the rules to a new App. "Seed harvester".
   - 4.2 [keep, trimmed] SYNTH, MUT, OBF, verifier: only what §3 leaves open. Pointers instead of restatements. [move] Table 8, Isolation and timeouts to the appendix.
5. **Evaluation**
   - 5.0 [keep] Build, RQs. [move] The answer boxes to the end of each RQ.
   - 5.1 RQ1 construction: [keep] yield, rejections, cost, what a label rests on; [new] which role decides (per-role counts, V_stat-off yield); [new] closing "Answer to RQ1".
   - 5.2 RQ2 real-world: [keep] apps (Table 12), the transitive rule, which justifications real code allows, results, realism; [move] selection/crawl (§5.2.2-5.2.3, Table 13) to the appendix, with S1-S6 kept as a list; [new] "Answer to RQ2"; [keep] ethics as a short paragraph before the answer.
   - 5.3 RQ3 [reframed] "Do justification labels reveal what status labels hide?"
     - 5.3.1 tools and setting
     - 5.3.2 accuracy against constant baselines on both bases (all samples / shared subset)
     - 5.3.3 what the justification errors reveal (blueprint pattern; OWASP name-search), [merge] §5.3.6 here as the direct answer (the tie on affected recall broken by the labels)
     - 5.3.4 stability: obfuscation versus run-to-run, stated as "not distinguishable from noise"
     - 5.3.5 [cut to ½ pp] the defects are actionable: fixes remove the defect errors and leave the reasoning pattern; per-defect detail and run-2 cross-comparisons to App. I
     - [new] "Answer to RQ3", without the "fit to issue" verdict.
6. **Threats to validity** [new split]: internal (self-check, single route, VCCA granularity, partial replay); construct (no web search, one model, authors' fixes, scoring subset); external (one LLM for consumers, 3 real CVEs, Python only, 4 justifications).
7. **Discussion** [merge from §6]: operational use, class boundary, harvesting at scale (rewritten to agree with §4.1).
8. **Related work** [keep, extended]: add injection-based benchmarks with labels by construction, and robustness of code models and LLM vulnerability reasoning.
9. **Conclusion** [rewritten]: both tools, RQ2 in one clause, and the flip claim matching RQ3.4.

**The 5 highest-value changes, in order**
1. Make the abstract, C3, §6 "Operational use", §7 and §8 match RQ3.4 (flips ≈ run-to-run), and name both tools with one headline basis and its constant baseline.
2. State the single-route assumption with φ ⇒ justification in §3.3, and align the abstract's "all three roles" and the not_affected "witness" with what the body does.
3. Reframe RQ3 around the utility claim. Promote §5.3.6 into its answer and shrink RQ3.3 (tool fixes) to an "actionability" paragraph.
4. Move the answers to the end of each RQ. Define terms before the RQ3 answer uses them.
5. Rebalance: harvester, crawl, Table 2 and OWASP defect detail to appendices; Table 20 into §3; cut the repetitions listed in part C (≈4-6 pp saved).

---

## 2. Findings

| # | page | file:line | current text (short quote) | problem | proposed text / fix | severity | evidence |
|---|---|---|---|---|---|---|---|
| 1 | 1 | main.tex:192 | "Applied to an open-source agentic generator, the pipeline shows that the generator returns the correct status on about two thirds" | The evaluation runs two tools. The front matter names one. "Two thirds" is given without the baseline: on all 135 synthetic samples a tool that always answers not_affected is right on 106/135, more than the blueprint's 89/135. | "Applied to two open-source agentic generators, NVIDIA's blueprint and OWASP's SBOM-VEX-Taint-Analysis, the pipeline shows that on the samples both can be scored on the blueprint is barely more accurate on status than a tool that always answers not_affected (55/81 against 52/81), and that only the justification labels separate the two tools." | fix | p28 RQ3 box (55/81 vs 52/81); p44 "89/135"; p31 Labels: 29 affected, 106 not_affected |
| 2 | 1 | main.tex:192 | "and changes about one verdict in three under an identifier rename or an import alias." | Contradicts RQ3.4: a second run of the same version flips about as many verdicts (38/109 vs 34/109), so the rename adds little beyond run-to-run noise. | "and its verdict changes under an identifier rename or an import alias about as often as between two runs of the same version, about one in three." | fix | p51 §5.3.5 "A second run of the same version changes about as many..."; p28 RQ3 box |
| 3 | 1 | main.tex:192 | "a three-role verifier admits a candidate only after all three roles confirm its label" | False for real-world consumers: V_stat is advisory, and 14 of 23 real-world samples are admitted over a failing V_stat. | "a three-role verifier admits a candidate only after its roles confirm the label (on real-world consumers the static-reachability role is recorded but does not gate)." | fix | p27 §4.2.4 V_stat: "14 of the 23 admitted real-world samples ... over a failing V_stat"; Alg. 1 l.6 |
| 4 | 2 | main.tex:234 | "Yet the NVIDIA blueprint reports only internal accuracy and consistency checks" | "Yet" does not follow from the Rasheed sentence. The point (vendors self-report) belongs before the gap statement. | Replace "Yet the NVIDIA blueprint" with "Meanwhile, the generators themselves are evaluated only internally: the NVIDIA blueprint reports only internal accuracy and consistency checks"; or move that sentence to the end of the generator paragraph. | minor | p2 |
| 5 | 2 | main.tex:237 | "comprising the transformation taxonomy, witness format, three-role verifier, and external-validation protocol, is the primary contribution" | No external-validation protocol is defined or evaluated anywhere. §6 says "No tool outside the construction re-labels the samples". | "comprising the transformation taxonomy, the witness format, and the three-role verifier, is the primary contribution". If the replay of App. H.1 is meant, name it: "...and a replay procedure by which a third party re-runs each witness". | fix | grep "external" → only main.tex:237; p53 §6 Label reliability |
| 6 | 2 | main.tex:237 | "selects a target justification and applies a transformation whose postcondition entails it" | No example; the reader meets one only on p5/p9. | Append: "For example, wrapping every call of yaml.full_load in an `if False:` guard imposes vulnerable_code_not_in_execute_path, and replacing the vulnerable constructors in the installed PyYAML by stubs imposes vulnerable_code_not_present." | minor | p5 Fig. 2, p9 Fig. 3 |
| 7 | 2 | main.tex:239 | "use the resulting benchmark to evaluate NVIDIA's vulnerability-analysis blueprint (§5)" | OWASP's tool, introduced in the previous paragraph and evaluated in §5.3, is dropped. | "...and use the resulting benchmark to evaluate two agentic VEX generators, NVIDIA's vulnerability-analysis blueprint and OWASP's SBOM-VEX-Taint-Analysis (§5)." | fix | p39 §5.3 "grade two agentic VEX-generation tools" |
| 8 | 2-3 | main.tex:243 | "intra-verifier agreement cannot establish label validity on its own.(§3.4, §4.2.4)" | The contribution is phrased as its own limitation and does not say what the verifier contributes. | "A three-role verifier (exploitability, reachability, structural) that gates admission on differential runtime evidence: the exploit's effect through the library that disappears with the fixed release, and, for not_affected samples, a run in which the same exploit has no effect (§3.4, §4.2.4)." Leave the caveat to §3.4 and §6. | minor | p12, p27, p53 repeat the caveat |
| 9 | 3 | main.tex:244 | "It returns the correct status on 44/68 direct and 45/67 transitive synthetic samples ... 34/109 and 40/122 of its verdicts flip under obfuscation." | A different base from the RQ3 headline (55/81, shared subset). There is no baseline, OWASP is missing, and the flip numbers are given without the run-to-run comparison that §5.3.5 says is needed to read them. | "On the samples both tools are scored on, the blueprint returns the correct status on 55/81, against 52/81 for a tool that always answers not_affected and 38/81 for OWASP's tool; its justification is almost never right for a stubbed library function (1/27); and obfuscation flips about as many of its verdicts as a second run does." | fix | p28 RQ3 box; p43 Table 16; p51 |
| 10 | 3 | main.tex:244 | "surfacing error classes invisible to binary benchmarks" | The claim is argued, not measured, and "invisible" overstates it. | "surfacing errors that a status-only score does not show (§5.3.6)". | minor | p52 §5.3.6 tie 24/29 vs 23/29 |
| 11 | 3 | main.tex:244 | "serialized as OpenVEX (§H.1) so that third parties can re-run their witnesses" | The replay does not repeat the harmless and fixed-version runs, which the paper calls the independent evidence. | "...so that third parties can re-run each sample's verifier (the harmless-input and fixed-version runs are not yet part of the replay, App. H.1)." Or extend the replay. | minor | appendix.tex:371, p67 "(i) ... are not repeated" |
| 12 | 3-4 | background.tex:54 | "The two vocabularies cannot be mapped one-to-one ..." (+ Table 2) | A full page on a mapping that the evaluation never exercises: the blueprint runs with CISA output, and OWASP writes CISA values. | Keep through "...has to fix a mapping, and its tie-breaking, in advance." Then add: "Both tools we evaluate answer in CISA terms (§5.3.1), so the mapping matters for VEX-Bench's labels (§7) and for future CycloneDX-native tools." Move Table 2 to App. A. | minor | p42 "Label mapping": "its answers need no vocabulary mapping"; OWASP CISA values scored as emitted |
| 13 | 4 | background.tex:100 | "Software bill of materials (SBOM). An SBOM is an inventory..." | SBOM is defined after VEX, which is defined relative to it ("VEX is the complementary artifact"). | Move the SBOM paragraph before the VEX paragraph and open the VEX paragraph with "VEX complements the SBOM: ..." | style | p3-4 |
| 14 | 4 | formalization.tex:24 | §3.1 "Overview" (uses P_s, V, γ, D_rej's four rejection types, probes) | The overview is more detailed than §3.2, which defines its symbols, and it uses "probes" (p6), defined only on p25. | Swap §3.1 and §3.2, or cut §3.1 to Fig. 1 plus the paragraph "A run of VEX-DS starts..." and move the D_rej bookkeeping (pp5-6, "Drej thus holds every rejected candidate...") to §3.4. | minor | p5-6 vs p6-7; "probes" p6 vs p25 |
| 15 | 8 | formalization.tex:284 | "that property is a sufficient condition for the justification (§6 discusses the gap to its full semantic claim)" | Asserted, not argued, and false without an assumption that §5.1.5 exposes (another route via yaml.load). | Add after the sentence: "It is sufficient under one assumption, which the construction does not check: every route from P to the code of F_c passes through a call of api_c (or of M.f). §5.1.5 shows a mutant that violates it, and §5.2.5 shows that on real applications the transformation is refused when it may." Move Table 20 here. | fix | p33 §5.1.5 "What no check catches"; p37 §5.2.5 second route |
| 16 | 9 | formalization.tex:324 | "Vulnerability classes. How a template is realized..." | The class concept is introduced in §3 but changes nothing in the instantiated transformations ("the four instantiated transformations are the same for both classes"). The reader asks why it is here. | Open with: "Classes matter only for IMAE in this paper; we define them because the registry is indexed by them and a new class enters through it." | minor | p9 "the class changes only the IMAE template, which is not instantiated" |
| 17 | 11 | formalization.tex:512 | "The verdict of V_stat is required for admission (unless the consumer is a real-world one, §4.2.4)" | A framework-level rule is deferred to the implementation, and §3.3.1 meanwhile claims "a real-world consumer is admitted on the same evidence as a synthesized one" (formalization.tex:268). | In §3.4 Admission add: "For a real-world consumer, which we do not write, V_stat is recorded but does not gate: a flow the engines miss there is a limit of the engines, not of the sample (§4.2.4)." Change formalization.tex:268 to "...is admitted by the same verifier as a synthesized one, with V_stat advisory." | fix | p8 vs p27 |
| 18 | 11-12 | formalization.tex:443 | "The degree to which a role's evidence is independent of the construction is ... an instantiation property ...; §5 quantifies it." | §5.1.5 describes it qualitatively; the only count is the real-world V_stat figure. | "...§5.1.5 states, for the reference implementation, which evidence is independent and which only restates the construction." | minor | p32-33 |
| 19 | 12 / 24 | algorithm-verify.tex:26-27; formalization (Witness para) | "checks ← {e_spec}, plus e_dyn's import check of L if j = CNP" | The not_affected witness contains only the imposed φ, yet the abstract says a not_affected label "rests on ... a run in which the attack has no effect". That run is in the verification record, not the witness, so "witness-backed" is circular for not_affected. | Either add the no-effect run to the witness (Witness(...) returns e_dyn's attack-run verdict for not_affected), or add to §3.4 "Witness": "For not_affected the witness records the imposed property; the independent evidence, the attack run with no effect, is kept in the verification record beside it." | fix | p24 Alg. 1 l.12-13; p1 abstract; p12 last para |
| 20 | 13 | impl.tex:12 | "We implement the VEX-DS pipeline and run it end-to-end..." | §4 opens without saying what it adds over §3, and then restates §3. | "This section gives only what §3 leaves to an instantiation: the tools behind each role, the prompts, and the concrete transformations. Where §3 already fixes a rule, we refer to it." | style | repetition list C.2-C.7 |
| 21 | 15 | impl.tex:169 | "The date matters for the contamination analysis (§6)" | §6 has no contamination analysis using disclosure dates; it has a TBD. | Run the analysis (CVEs disclosed after the generator's cutoff) or change to: "The date is what a contamination analysis needs; §6 states what we can say without one." | fix | limitations-V2.tex:10 TBD; p52 |
| 22 | 18 | impl.tex:429 | "4.1.3 Harvester accuracy." | An evaluation result outside the evaluation, on a different seed set, for an unclaimed component that §6 calls out of scope. | Move §4.1.1-4.1.3 to a new appendix. Keep in §4.1: "A harvester drafts each record and a person confirms every field it cannot establish; on ten earlier CVEs its first-ranked api_c was exact for 3/10, and its vulnerable-function proposal equalled the hand list on 13/20 seeds (App. K)." | minor | p13-19; limitations-V2.tex:142 |
| 23 | 27 | impl.tex:1051 | "Verifier caveats. Because the admission conjunction is a construction self-check..." | The fourth statement of the caveat, and §4 ends on it without a hand-over to §5. | Replace with a hand-over: "§5.1.5 measures which of this evidence is independent of the construction. We now turn to what the pipeline produces." Keep the Pysa sentence. | style | C.1 list |
| 24 | 28 | eval_v2.tex:79 | RQ3 answer box: "strict FNR 18/29 to 6/29, FPR 21/52 to 38/52 ... fixes ..." | Uses terms defined only on pp40-43 (strict FNR, fixes, the constant tool, Off). Unreadable where it stands. | Move each answer box to the end of its RQ subsection, headed "Answer to RQx". In §5 keep only the questions. | fix | definitions at p41 "Two versions", p42 "Status metrics" |
| 25 | 28 | eval_v2.tex:64-69 | "three causes account for all refusals" | The body restricts this to transformations that apply to synthesized consumers of the same CVE, and lists "Other refusals" (CNP, module-level). | "...and three causes account for every refusal of a transformation that applies to the synthesized consumers of the same CVE; CNP is further refused where other packages require the library." | minor | p37 §5.2.5 "Other refusals"; p38 "8 CNP" |
| 26 | 33 | eval_v2.tex:438 | "We claim no label validity beyond these witnesses." (end of RQ1) | RQ1 ends without its answer and has no per-role analysis. | Add a closing paragraph "Answer to RQ1" with the box content, plus one sentence: "Of the 31 rejected candidates, V_dyn decided 30 and V_stat one, a candidate the other two roles accept." | minor | p31 Fig. 8; p32 |
| 27 | 33 | eval_v2.tex:447 | "The consumers of RQ1 are written by SYNTH to exercise the vulnerability." | A good opening. But §5.2.2-5.2.3 (selection and crawl) then take 2.5 pp that no RQ part asks for. | Move §5.2.2-5.2.3 and Table 13 to an appendix. Keep: "Applications are selected by six criteria (S1-S6, App. L); real applications that pass attacker input to a vulnerable library are rare, and a code-first search found them where a lock-file search did not." | minor | p34-36 |
| 28 | 39 | eval_v2.tex:859 | "Ethics and disclosure." (last paragraph of RQ2) | RQ2 ends on ethics, not on its answer. | Put Ethics in §5.2.1 (Setting). End RQ2 with "Answer to RQ2". | style | p39 |
| 29 | 40 | eval_v2.tex:923-924 | "Elsewhere in the paper, the generator is the blueprint; this section names each tool." | A patch that admits the front matter is inconsistent. | Delete it after fixing #1, #7, #9 and #46. | minor | p40 |
| 30 | 40 | eval_v2.tex:941 | "[TBD: SCARVA meets the four criteria too ...]" | The tool-selection argument has a hole: a tool passes the criteria and is not run. A reviewer will ask why. | Either run SCARVA or add a fifth stated criterion (e.g. "evaluated on Python by its authors" or "runs on an open model"), apply it to all tools in Table 25, and say SCARVA fails it. | fix | p71 Table 25: SCARVA ✓✓✓✓ |
| 31 | 39-40 | eval_v2.tex:74-78, 921 | "RQ3.3 how much fixing their defects helps" | A question about the tools, not about the benchmark. The paper's utility claim (justification labels reveal what status hides) has no RQ, and §5.3.6 answers it unasked. | Reword RQ3: "Do justification-level labels reveal tool behaviour that a status-only benchmark hides? (RQ3.1 accuracy against constant baselines; RQ3.2 what the justification errors reveal; RQ3.3 stability on matched pairs beyond run-to-run variation.)" Fold the fixes into RQ3.2 as "the diagnosed defects are real: fixing them removes their errors but not the reasoning pattern". | fix | p52 §5.3.6 tie (24/29 vs 23/29) separated only by VCNIEP recall |
| 32 | 44 | eval_v2.tex:1231ff (§5.3.2 "The blueprint.") | "On all its admitted synthetic samples ... returns the correct status on 89/135." | The full-set number is given without its baseline (always-not_affected: 106/135). | Add: "...on 89/135, below the 106/135 of a tool that always answers not_affected, because 106 of the 135 labels are not_affected." | fix | p31 Labels; p44 |
| 33 | 47 | eval_v2.tex:1389 | "One pattern. Together these causes describe one pattern." | The best paragraph for the paper's thesis, but its last sentence ("A benchmark with only affected and not_affected labels registers the false alarms but not why...") is the answer to the reframed RQ3 and is buried. | Promote this paragraph together with §5.3.6 into the RQ3 answer. Topic sentence: "The justification labels show what the status hides: the blueprint judges reachability from the code but presence from the version." | minor | p47, p52 |
| 34 | 51 | eval_v2.tex:1650 | "A second run of the same version changes about as many of the blueprint's verdicts as an identifier rename or an import alias does" | The correct finding, which every front-matter mention contradicts (#2, #9, #41, #44, #46). | Keep, and add the consequence as the topic sentence of RQ3.4: "With these obfuscations and one replicate, we cannot distinguish sensitivity to surface form from run-to-run variation; a benchmark of this design needs repeated runs to measure robustness." | fix | p51 |
| 35 | 52 | eval_v2.tex:1747 / :99 | "neither tool is yet fit to issue VEX statements on its own" | A verdict no RQ asks for, in a single configuration (one open model, no web search). | "In this configuration, neither tool's statements could be used to suppress alerts without review: ..." | minor | p52; p28 |
| 36 | 52 | limitations-V2.tex:5-20 | "In our run the generator's CVE-research agent, without web search, reported neither ... in 293 of 366 runs ... so recall of the advisories did not drive its verdicts." | The same fact is a construct-validity threat to RQ3's main finding ("decides from the version"), and is not listed as one. | Add a paragraph "Tool configuration": "We run the blueprint without web search, so its CVE agent lacks the vulnerable range or function in 293 of 366 runs. Its reliance on the version (§5.3.3) is therefore measured in a configuration that withholds what it would normally look up; with search, the presence judgement may change." | fix | p45 §5.3.3; p41 "We do not evaluate a configuration with web search" |
| 37 | 53 | limitations-V2.tex:52 | "Label reliability ... rest label validity on the verifier's witnesses" | Omits the single-route limit, which §5.1.5 shows, and the partial replay. | Append: "The witnesses cover only the calls of api_c: a mutant that stays exploitable through another call to the vulnerable code passes all three roles (§5.1.5)." | minor | p33 |
| 38 | 53 | limitations-V2.tex:71-78 | "the eleven real-world seeds on ten applications [TBD: n] more ... a single-shot LLM on the generator's base model is the first baseline." | The TBDs are open (the numbers are 23 and 26 variants per §5.2.6), and the "first baseline" is never run. | "...and 23 real-world samples (49 with variants) ... A ranking additionally requires more seeds and more generators." Delete the single-shot sentence, or say "would be". | minor | p38 "23 witnessed samples and 26 obfuscated variants" |
| 39 | 53-54 | limitations-V2.tex:82ff | "Labels of a tool that answers in another vocabulary are scored through our mapping to the CISA one" | No evaluated tool needs the mapping (#12). The threat is hypothetical. | "No tool we run needs a vocabulary mapping; a CycloneDX-native tool would be scored through Table 17, whose tie-breaking is ours." | minor | p42 Label mapping |
| 40 | 54 | limitations-V2.tex:142 | "Harvesting seeds lies outside the scope of this framework, because prior work already addresses it." | Contradicts §4.1 (6.5 pp, harvester and accuracy). | "Seed harvesting is not part of the construction method; our harvester (§4.1) drafts records that a person confirms, and at scale the pipelines below could supply seeds and PoCs." | fix | p13-19 |
| 41 | 54 | limitations-V2.tex:162-167 | "The test measures ... a status that changes under an identifier rename or an import alias (the paired status-flip rate)." | Presents the flip rate as a measure of the tool's surface sensitivity. RQ3.4 shows it is confounded with run-to-run variation. | "...and the stability of its status on matched pairs, read against a repeated run of the same version (§5.3.5)." | fix | p51 |
| 42 | 55 | related.tex:5 | "Vulnerability datasets and the VEX gap. Big-Vul, CVEfixes..." | Labels by construction have a lineage (vulnerability-injection corpora such as LAVA, Juliet/SARD) that is not cited. Reviewers will ask how VEX-DS differs. | Add: "Injection-based corpora also fix ground truth by construction, but what they impose is the vulnerability, and the label is binary; VEX-DS imposes the reason a vulnerability in a dependency is not exploitable in a consumer, and backs it with a differential runtime witness." (add citations) | fix | refs.bib: no LAVA/Juliet/Magma entry (grep) |
| 43 | 55 | related.tex:64 | "Automated exploit reproduction. ... CVE-Genie" | CyberGym and ExploitGym, cited in §3.3.1 and §6, are missing from the paragraph that positions against them. | "...CyberGym [33] and ExploitGym [32] benchmark PoC generation at scale, and CVE-Genie [30] rebuilds..." | style | p8, p54 |
| 44 | 56 | related.tex:113 | "a generator whose verdict flips under it keys on surface form rather than program semantics (§5.3.5)" | §5.3.5 shows the flips are indistinguishable from run-to-run variation. The positioning against the robustness literature needs the comparison with prior code-model robustness work, which is missing. | "...a generator whose verdict flips under it more often than between two of its own runs keys on surface form (§5.3.5)." Add the code-model robustness and LLM-vulnerability-reasoning literature. | fix | p51 |
| 45 | 56 | conclusion.tex:5 | "Regulation mandates VEX statements" | Stronger than the introduction ("reinforced by regulations such as the EU Cyber Resilience Act") (unverified that the CRA mandates VEX). | "Regulation increasingly expects vulnerability handling that VEX statements document, and agentic tools now produce them at scale..." | minor | p1 main.tex:212 |
| 46 | 56 | conclusion.tex:13-17 | "NVIDIA's vulnerability-analysis blueprint gets the status right on about two thirds ... about one verdict in three changes under an identifier rename" | Blueprint-only, no baseline, the flip claim contradicts RQ3.4, and the RQ2 result is absent. | "On this benchmark, two agentic generators score little or no better on status than a constant answer, and only the justification labels show why: the blueprint recognizes a dead guard but almost never a stubbed library function, deciding presence from the declared version, while OWASP's tool decides from whether the library's name occurs in the code. On real applications, every stage after consumer generation ran unchanged and admitted 23 samples." | fix | p28, p52, p38 |

## 3. Outside my role

- Number consistency: the blueprint "89/135" (p44) against contribution 3's "44/68 + 45/67" = 89/135 is consistent. But the RQ3 box says real-world "9/16" while p44 also says "On the real-world consumers it returns the correct status on 9/23". Two denominators for the same phrase; the numbers reviewer should check.
- Open TBDs that block the argument: main.tex:226 (PR #218), eval_v2.tex:941 (SCARVA), eval_v2.tex:1000 (web search), eval_v2.tex:1382 (tool-call share), limitations-V2.tex:10, 73-74, 158, and App. J (6 TBDs).
- p50: "§5.3.5" heading is separated from its body by Fig. 14 on the next page (layout).
