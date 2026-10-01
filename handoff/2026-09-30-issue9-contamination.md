---
topic: seed CVE publication dates against the evaluated model's training cutoff (issue 9)
status: in-progress
owner: claude (for jkhelif)
created: 2026-09-30
branch: claude/issue-9-contamination
---

## Goal

Close qcri/vex-ds#9: state in the paper's contamination paragraph how many seed CVEs post-date
the evaluated model's training cutoff, with the count produced by a `vexds` command.

## Current state (what is done, what is verified)

- Step 1 (model build and cutoff): ingested the findings of qcri/vex-ds-old#20 (branch
  `jkhelif/issue-16-contamination-provenance`, head `0d8648e9`) into `wiki/raw/issue9-contamination/`,
  and re-verified them on 2026-09-30. See `wiki/entities/qwen3.6-35b-a3b.md`.
- Step 2 (dates): every date of the 10 paper CVEs fetched live 2026-10-01
  (`wiki/sources/2026-10-01-paper10-cve-dates.md`) and recorded as `cve.date` in both seed files
  of each of the 10 paper CVEs (20 files). The field is excluded from dumps, so seed.json is byte-identical
  (`wiki/decisions/2026-10-01-seed-cve-date.md`).
- Step 3 (command): `vexds report contamination`, with 5 unit tests; offline suite 145 passed.
  Output committed in `paper/tables/contamination_{macros,table}.tex` and `contamination.json`:
  4 after the 2026-04-16 bound, 6 on or before.
- Step 4 (paper): rewritten in the paper on Overleaf from the draft in
  `wiki/suggestions/contamination-paragraph.md` (2026-10-01). Awaiting review.

## Next steps

1. Get the Overleaf paragraph reviewed. Check that it uses `\input{tables/contamination_macros}`.
2. `make test-slow` has not been run. The change is a seed-model field, and the in-container
   code loads the same model. Run it with fresh images once the issue-5 runs that share the
   Docker images have finished.
3. Push, open a PR, and tick issue #9's boxes.
4. When seed schema v2 lands: copy `cve.date` into `advisory.disclosed`, point the report at it,
   and retire `cve.date`.

## Gotchas / do not repeat

- Do not cite the model's self-report of its cutoff (see the raw doc, section 1.4).
- Cite the weights digest, not the Ollama tag: the tag was re-released on 2026-08-24.
- ai-prompter's id is `AIKIDO-2026-10478`, not a CVE (issue #10). Disclosed 2026-04-15, one day
  before the bound, so it counts as "before" (may be in the training data).
- A seed id like `on` parses as a YAML boolean (bit the first test run).

## Relevant wiki pages and files

- `wiki/entities/qwen3.6-35b-a3b.md`, `wiki/sources/2026-09-30-contamination-provenance.md`
- `wiki/sources/2026-10-01-paper10-cve-dates.md`, `wiki/suggestions/contamination-paragraph.md`
- `wiki/raw/issue9-contamination/`
- `configs/generators.yml` (`nat-qwen`)
