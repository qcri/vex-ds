---
title: Proposed text for the paper's LLM knowledge-contamination paragraph (issue 9)
type: suggestion
status: draft
sources: [../../paper/tables/contamination.json, ../sources/2026-10-01-paper10-cve-dates.md, ../entities/qwen3.6-35b-a3b.md]
updated: 2026-10-01
updated_by: claude
---

Replacement for the "Model overlap and data contamination" paragraph in the Limitations section,
plus one sentence in the RQ3 setup. It turns the generic contamination statement into the
empirical one reviewers asked for. **Pasted on Overleaf 2026-10-01, awaiting review.** The
numbers are typed in plain text (no macros, no per-seed table), and a LaTeX comment names the
`vexds report contamination` command that produced them (see [[2026-10-01-seed-cve-date]]).

## Producing the numbers

```bash
vexds report contamination \
  --seeds-dir datasets/paper10/spec/seeds --seeds-dir datasets/paper10-direct/spec/seeds \
  --bound 2026-04-16
```

Output on 2026-10-01: 10 distinct advisories (20 seed files). 4 after the bound (banks, pyjwt,
snorkel, utcp-cli), disclosed between 2026-05-08 and 2026-05-28; 6 on or before it; 0 undated.

## Current text

From the arXiv copy (`main.md`, Limitations):

> **Model overlap and data contamination.** If SYNTH and the generator share a base model, high
> generator accuracy could reflect a shared prior rather than reasoning; we use distinct models
> (SYNTH `claude-opus-4-6`; generator `qwen3.6-nothink`) (§4, §5.3). Separately, every seed CVE
> is in the public training data of mainstream LLMs, so a model evaluated on $\mathcal{D}$ may be
> memorizing; seeding from advisories published after a model's training cutoff mitigates but
> does not eliminate this.

Its "every seed CVE is in the public training data" is not accurate for the evaluated model: 4 of
the 10 advisories post-date its release.

## Proposed text

Two edits on Overleaf.

**1. Limitations**: replaces the whole "Model overlap and data contamination" paragraph. The
model-overlap sentence is kept.

```latex
\paragraph{Model overlap and data contamination.}
If \textsc{Synth} and the generator share a base model, high generator accuracy
could reflect a shared prior rather than reasoning; we use distinct models
(\textsc{Synth} \texttt{claude-opus-4-6}; generator Qwen3.6-35B-A3B)
(\S\ref{sec:impl}, \S\ref{sec:eval-setup}). Separately, a generator may recall
a seed's advisory rather than reason about the sample. Qwen publishes no
training-data cutoff for this model, so we take its release date, 2026-04-16,
as an upper bound on the cutoff, and date each seed by the earliest public
record of its advisory. Of the ten seeds, four (banks, snorkel, utcp-cli and
PyJWT) were disclosed after the bound, between 2026-05-08 and 2026-05-28, and
so cannot be in the model's training data; the other six may be, although one
of them (ai-prompter) was disclosed only a day before it. Even for those,
exposure to an advisory is not exposure to the sample: the consumer programs
are synthesized, not upstream code, so what could be memorized is the advisory
text, not the code under triage. Because samples are generated from seeds, the
benchmark can be regenerated from advisories published after a newer model's
cutoff.
% Numbers from: vexds report contamination --seeds-dir datasets/paper10/spec/seeds
%   --seeds-dir datasets/paper10-direct/spec/seeds --bound 2026-04-16
```

**2. RQ3 setup**: replaces the sentence "We drive the agent with the `qwen3.6-nothink` model, ...".
It drops the local Ollama tag, which means nothing to a reader, and pins the build:

```latex
We drive the agent with Qwen3.6-35B-A3B (4-bit Q4\_K\_M weights, digest
\texttt{sha256:f5ee307a\ldots}, served locally with Ollama), which differs from
\texttt{claude-opus-4-6}, the model that \textsc{Synth} used to generate the
consumer programs, so that the model under evaluation is not the model that
built the benchmark.
```

Do not add "with thinking disabled" unless it is confirmed for the frozen run.
`configs/generators.yml` points `nat-qwen` at `:11435`, which the v3 `nothink_proxy.py` docstring
calls a raw `ollama serve` instance, not the think:false proxy (`:11436`).

## Choices made, open to review

- **Bound, not cutoff.** No cutoff is published (see [[qwen3.6-35b-a3b]]). The text says
  "upper bound" and never gives a cutoff date.
- **On or before the bound means "may be in the training data".** That includes ai-prompter,
  disclosed 2026-04-15, one day before the bound. Its date is the only one entered by hand
  (Aikido, no CVE record), and the 4/6 split depends on it: two days later it would be 5/5. The
  paragraph names it as borderline (PR #24 review, CathrineShalby). An error in that date can
  only move it to "after", which strengthens the claim. "At least four" holds either way.
- **The `qwen3.6-nothink` tag is removed** from the RQ3 setup and Limitations. The build is
  pinned by its weights digest, because the `qwen3.6:35b-a3b` tag was re-released with other
  weights on 2026-08-24.
- **No per-seed table; numbers in plain text.** Library names are typed in the seed table's
  casing (PyJWT). The ai-prompter row of the seed table still shows `CVE-2026-10478`, which is
  not a real CVE (`AIKIDO-2026-10478`, issue #10).
- **Left out:** the model's self-reported cutoff, which is unreliable, and the 4-advisory recall
  probe (0 of 4 recalled). The probe could go in as one supporting sentence, with its caveats:
  small sample, 4-bit build, and bare-id recall is a weak proxy.
- **Not done:** RQ2 accuracy split by before/after seeds. It is the direct test of memorization,
  but 4 vs 6 seeds is a small split. Worth a sentence only if `vexds report` produces the numbers.

## See also
- [[2026-10-01-paper10-cve-dates]] - the dated table behind `cve.date`
- [[2026-10-01-seed-cve-date]] - the seed field and the report command
- [[qwen3.6-35b-a3b]] - model build and cutoff bound
