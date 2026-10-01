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

## Proposed text (final, agreed 2026-10-01)

No per-seed table: everything is in the paragraph. Three edits on Overleaf.

**1. Preamble**, once (the file is `paper/tables/contamination_macros.tex`):

```latex
\input{tables/contamination_macros}
```

**2. Limitations**, replaces the whole "Model overlap and data contamination" paragraph (both
threats; the model-overlap sentence is kept):

```latex
\paragraph{Model overlap and data contamination.}
If \textsc{Synth} and the generator share a base model, high generator accuracy
could reflect a shared prior rather than reasoning; we use distinct models
(\textsc{Synth} \texttt{claude-opus-4-6}; generator Qwen3.6-35B-A3B)
(\S\ref{sec:impl}, \S\ref{sec:eval-setup}). Separately, a generator may recall
a seed's advisory rather than reason about the sample. Qwen publishes no
training-data cutoff for this model, so we take its release date,
\ContamBound, as an upper bound on the cutoff, and date each seed by the
earliest public record of its advisory. Of the \ContamAdvisories{} seeds,
\ContamAfter{} (banks, snorkel, utcp-cli and PyJWT) were disclosed after the
bound, between \ContamAfterFirst{} and \ContamAfterLast{}, and so
cannot be in the model's training data; the other \ContamBefore{} may be. Even
for those, exposure to an advisory is not exposure to the sample: the consumer
programs are synthesized, not upstream code, so what could be memorized is the
advisory text, not the code under triage. Because samples are generated from
seeds, the benchmark can be regenerated from advisories published after a newer
model's cutoff.
```

**3. RQ3 setup**, replaces the sentence "We drive the agent with the `qwen3.6-nothink` model, ...".
It drops the local Ollama tag (it means nothing to a reader) and pins the build:

```latex
We drive the agent with Qwen3.6-35B-A3B (4-bit Q4\_K\_M weights, digest
\texttt{sha256:f5ee307a\ldots}, served locally with Ollama), which differs from
\texttt{claude-opus-4-6}, the model that \textsc{Synth} used to generate the
consumer programs, so that the model under evaluation is not the model that
built the benchmark.
```

Do not add "with thinking disabled" unless it is confirmed for the frozen run:
`configs/generators.yml` points `nat-qwen` at `:11435`, which the v3 `nothink_proxy.py` docstring
calls a raw `ollama serve` instance, not the think:false proxy (`:11436`).

Library names are typed to match the seed table's casing (PyJWT); they are names, not numbers.
`\ContamAfterLibs` (lowercase package names) is therefore not used.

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
