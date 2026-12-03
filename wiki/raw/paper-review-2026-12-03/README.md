# Whole-paper review, 2026-12-03

A review of the whole paper, from Overleaf `main` at **a7925eb** (2026-12-03 06:27, 72 pages). Nothing in the paper
has changed yet. Each fix goes to Overleaf in batches, after the authors agree.

## How it was made

Eight agents, one per role, each read the same frozen copy of the paper, today's code (`main` 1fd07cb0) and the
data of record (`rebuild-2026-11-25/all-repack-35c01bab`). They did not see earlier reviews. Rules and output
format: [BRIEF.md](BRIEF.md).

| File | Role |
|---|---|
| [language-a.md](language-a.md) | Language, abstract to §4 |
| [language-b.md](language-b.md) | Language, §5 to the appendix |
| [claims-framework.md](claims-framework.md) | §3-§4 against the code |
| [claims-rq12.md](claims-rq12.md) | RQ1 and RQ2 against the data |
| [claims-rq3.md](claims-rq3.md) | RQ3, abstract, introduction, limitations and conclusion against the data |
| [figures.md](figures.md) | Figures and tables (rendered pages) |
| [storyline.md](storyline.md) | The argument as a whole |
| [consistency.md](consistency.md) | Numbers, terms, cross-references, markers, bibliography, anonymity, LaTeX |
| [M7-provenance.md](M7-provenance.md) | Follow-up: what the released records say about how each program was generated |

**[MERGED.md](MERGED.md)** combines them: 491 findings in 164 clusters (48 fix, 94 minor, 22 style), each with
the place, the problem, a proposed fix, its sources and a batch (B-head, B-method, B-rq12, B-rq3, B-structure,
B-figs, B-lang, B-hygiene, B-arxiv).

The data holds up: about 310 RQ1-RQ3 numbers and every figure and table total match the data of record. Most
of the problems are in the framing (abstract, introduction, conclusion) and in method claims.

## Who reviews what

The **review** column in MERGED.md says who checks each cluster, by the section the cited lines are in:

- **Jawed:** §5 Evaluation (setup, RQ1, RQ2, RQ3, with their figures and tables); §4 without the harvester (§4 intro
  and configuration, impl.tex:1-88; §4.2 stages, impl.tex:524-end, with Figs. 4-7 and Algorithm 1); the appendices
  that belong to them (pipeline and SYNTH algorithms, mutation templates, synthesis prompts, V_dyn probes, RQ3
  results per part, surveyed tools).
- **Cathrine:** everything else: abstract and introduction, background, §3 framework (Figs. 1-3), the harvester
  (§4.1.1-4.1.3, impl.tex:89-523, Tables 4-7), limitations, related work, conclusion, and the appendices on the
  CycloneDX/CISA vocabularies, the levels of vulnerable code and the artifact reference.

A cluster that cites both areas goes to whoever has most of its references: "(+Jawed)" or "(+Cathrine)" when the
other person has at least a third of them, and "Jawed + Cathrine" on a tie.

| Tag | Clusters |
|---|---|
| Cathrine | 67 |
| Cathrine (+Jawed) | 8 |
| Jawed | 70 |
| Jawed (+Cathrine) | 10 |
| Jawed + Cathrine | 9 |

To list yours: `grep '| \*\*Cathrine' MERGED.md`. The abstract, introduction and conclusion (B-head) are
Cathrine's to review, but they must report what §5 shows, so the RQ3 decisions (B-rq3) come first or together.

## Decisions taken so far (Jawed, 2026-12-03, §3-§4)

- PR #179 (`vex-ds-v4-2c/full-runs-vstat-rule`) will be merged, so the paper cites no build commit (METH-01).
- Drop "a seed whose mode does not match its consumer is refused when it is loaded (below)" (impl.tex:984-985).
- The missing fixed-run readings (7 programs) are already reported in RQ1 (eval_v2.tex:232-234), so nothing to add.
- The single-route (`yaml.load`) limit is already in §5.1.5, so nothing to add in §3 (METH-06).
- METH-13 (what the not_affected witness holds): no change.
- IMAE: only impl.tex:219 contradicts "IMAE is not instantiated", so that line is fixed (METH-20).
- METH-05 (attacker model): one sentence in §3.2.
- **Open, for Cathrine:** METH-23 / M6. Tables 6 and 7 (harvester accuracy) were measured on the first seed set
  of 2026-09-29 (`paper10-direct`), not on the 17 CVEs of the evaluation, and Table 7's caption names the wrong
  seed sets. Rerun on the current seeds, or relabel?
- **Open, for Jawed:** METH-26 / M7 (provenance: change the text, or patch the release from the original
  records), METH-28 (the two V_dyn exceptions). Then B-head.
