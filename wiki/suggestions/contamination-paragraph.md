---
title: Proposed text for the paper's LLM knowledge-contamination paragraph (issue 9)
type: suggestion
status: draft
sources: [../../paper/tables/contamination_macros.tex, ../../paper/tables/contamination_table.tex, 2026-10-01-paper10-cve-dates.md, ../entities/qwen3.6-35b-a3b.md]
updated: 2026-10-01
updated_by: claude
---

Replacement for the "LLM knowledge contamination" paragraph in the Limitations section
(`limitations.tex`, lines 30-34 in the July local draft, `writing paper/`; the Overleaf copy may
differ). It turns the generic statement into the empirical one reviewers asked for. **Rewritten
in the paper on Overleaf from this draft (2026-10-01), awaiting review; the Overleaf text is the
current version.** Every number is a macro from `paper/tables/contamination_macros.tex`, which
`vexds report contamination` writes from the seeds' `cve.date` (see
[[2026-10-01-seed-cve-date]]).

## Producing the numbers

```bash
vexds report contamination \
  --seeds-dir datasets/paper10/spec/seeds --seeds-dir datasets/paper10-direct/spec/seeds \
  --bound 2026-04-16 --out paper/tables
```

Output on 2026-10-01: 10 distinct advisories (20 seed files). 4 after the bound (banks, pyjwt,
snorkel, utcp-cli), 6 on or before it, 0 undated.

## Current text

> \paragraph{LLM knowledge contamination.}
> Every seed CVE is in the public training data of mainstream LLMs, so a model evaluated on
> $\mathcal{D}$ may be memorizing rather than reasoning. Seeding from advisories published after a
> model's training cutoff mitigates this but does not eliminate it.

Its first sentence is not accurate for the evaluated model: 4 of the 10 advisories post-date it.

## Proposed text

Preamble, once: `\input{tables/contamination_macros}`.

```latex
\paragraph{LLM knowledge contamination.}
A model evaluated on $\mathcal{D}$ may recall a seed's advisory rather than
reason about the sample. The evaluated generator is Qwen3.6-35B-A3B
(Q4\_K\_M weights, digest \texttt{sha256:f5ee307a\ldots}); its vendor
publishes no training-data cutoff, so we take its release date,
\ContamBound, as an upper bound on the cutoff. Dating each seed by its
earliest public advisory (NVD, CVE.org, the GitHub Advisory Database or the
vendor), \ContamAfter{} of the \ContamAdvisories{} seeds
(\ContamAfterLibs) were disclosed after this bound and cannot be in the
model's training data; the other \ContamBefore{} may be. Exposure to an
advisory is not exposure to the sample: the seed programs are synthesized
by a different model and are not upstream code, so what a generator could
have memorized is the advisory text, not the code it triages.
% Numbers: vexds report contamination --seeds-dir datasets/paper10/spec/seeds
%   --seeds-dir datasets/paper10-direct/spec/seeds --bound 2026-04-16 --out paper/tables
```

Optional, for the appendix: `\input{tables/contamination_table}` is the per-advisory table
(library, advisory id, date, days from the bound). It needs `booktabs`.

## Choices made, open to review

- **Bound, not cutoff.** No cutoff is published (see [[qwen3.6-35b-a3b]]). The text says
  "upper bound" and never gives a cutoff date.
- **On or before the bound means "may be in the training data".** That includes ai-prompter,
  disclosed 2026-04-15, one day before the bound. An earlier draft of this page counted it as
  "undetermined". That reading was wrong: the bound only rules out advisories after it, so
  anything before it is in the same "may be" bucket.
- **Digest, not the Ollama tag.** The `qwen3.6:35b-a3b` tag was re-released with other weights
  on 2026-08-24. The eval-setup section still names `qwen3.6-nothink`. A footnote there could map
  the tag to the build.
- **The ai-prompter id.** The table prints the seed's `CVE-2026-10478`, which is not a real CVE
  (`AIKIDO-2026-10478`, issue #10). Fix the seed before using the table.
- **Left out:** the model's self-reported cutoff, which is unreliable, and the 4-advisory recall
  probe (0 of 4 recalled). The probe could go in as one supporting sentence, with its caveats:
  small sample, 4-bit build, and bare-id recall is a weak proxy.
- **Not done:** RQ2 accuracy split by before/after seeds. It is the direct test of memorization,
  but 4 vs 6 seeds is a small split. Worth a sentence only if `vexds report` produces the numbers.

## See also
- [[2026-10-01-paper10-cve-dates]] - the dated table behind `cve.date`
- [[2026-10-01-seed-cve-date]] - the seed field and the report command
- [[qwen3.6-35b-a3b]] - model build and cutoff bound
