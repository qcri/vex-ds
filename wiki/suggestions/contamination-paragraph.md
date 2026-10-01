---
title: Proposed text for the paper's LLM knowledge-contamination paragraph (issue 9)
type: suggestion
status: draft
sources: [2026-10-01-paper10-cve-dates.md, ../entities/qwen3.6-35b-a3b.md]
updated: 2026-10-01
updated_by: claude
---

Replacement for the "LLM knowledge contamination" paragraph in the Limitations section
(`limitations.tex`, lines 30-34 in the July local draft, `writing paper/`; the Overleaf copy may
differ). It turns the generic statement into the empirical one reviewers asked for. **Awaiting
review.** The numbers come from [[2026-10-01-paper10-cve-dates]], not yet from a `vexds` command.

## Current text

> \paragraph{LLM knowledge contamination.}
> Every seed CVE is in the public training data of mainstream LLMs, so a model evaluated on
> $\mathcal{D}$ may be memorizing rather than reasoning. Seeding from advisories published after a
> model's training cutoff mitigates this but does not eliminate it.

Its first sentence is not accurate for the evaluated model: 4 of the 10 advisories post-date it.

## Proposed text

```latex
\paragraph{LLM knowledge contamination.}
A model evaluated on $\mathcal{D}$ may recall a seed's advisory rather than
reason about the sample. The evaluated generator is Qwen3.6-35B-A3B
(Q4\_K\_M weights, digest \texttt{sha256:f5ee307a\ldots}); its vendor
publishes no training-data cutoff, so we take its release date, 2026-04-16,
as an upper bound on the cutoff. Dating each seed by its earliest public
advisory (NVD, CVE.org or the GitHub Advisory Database), 4 of the 10 seeds
(banks, snorkel, utcp-cli, PyJWT) were disclosed after this bound and cannot
be in the model's training data; 5 predate it and may be. The ai-prompter
advisory, which has no CVE record (\texttt{AIKIDO-2026-10478}), appeared on
2026-04-15, one day before the bound, and cannot be placed on either side.
Exposure to an advisory is not exposure to the sample: the seed programs are
synthesized by a different model and are not upstream code, so what a
generator could have memorized is the advisory text, not the code it triages.
% Counts: wiki/sources/2026-10-01-paper10-cve-dates.md. Replace with the output
% of the vexds contamination report once seed schema v2 carries the dates (issue 9).
```

## Choices made, open to review

- **Bound, not cutoff.** No cutoff is published (see [[qwen3.6-35b-a3b]]). The text says
  "upper bound" and never gives a cutoff date.
- **Digest, not the Ollama tag.** The `qwen3.6:35b-a3b` tag was re-released with other weights
  on 2026-08-24. The eval-setup section still names `qwen3.6-nothink`. A footnote there could map
  the tag to the build.
- **ai-prompter is counted on neither side.** Placing it before the bound would also be
  defensible, since its date is before the bound. "Undetermined" is the conservative reading.
- **Left out:** the model's self-reported cutoff, which is unreliable, and the 4-advisory recall
  probe (0 of 4 recalled). The probe could go in as one supporting sentence, with its caveats:
  small sample, 4-bit build, and bare-id recall is a weak proxy.
- **Not done:** RQ2 accuracy split by before/after seeds. It is the direct test of memorization,
  but 4 vs 5 seeds is a small split. Worth a sentence only if the numbers are produced by
  `vexds report`.

## See also
- [[2026-10-01-paper10-cve-dates]] - the dated table behind the counts
- [[qwen3.6-35b-a3b]] - model build and cutoff bound
