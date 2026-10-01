---
topic: seed CVE publication dates against the evaluated model's training cutoff (issue 9)
status: blocked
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
- Step 2 (dates), wiki part: every date of the 10 paper CVEs, fetched live 2026-10-01, in
  `wiki/sources/2026-10-01-paper10-cve-dates.md`. 4 after the bound, 5 before, ai-prompter
  undetermined. Not in the seeds yet.
- Step 4 (paper), draft: `wiki/suggestions/contamination-paragraph.md`, awaiting review.
  Not in the paper yet; its count is a hand count until step 3 exists.

## Next steps

Blocked on seed schema v2 (with `advisory.dates` / `advisory.disclosed`), which a colleague is
pushing (`origin/claude/seed-harvester`, `src/vexds/spec/v2.py`). Decided 2026-10-01 to wait for
it instead of adding a date field to the current seed format. Once it lands:

1. Fill `advisory.dates` / `advisory.disclosed` in the 10 paper seeds (both datasets) from the
   table in `wiki/sources/2026-10-01-paper10-cve-dates.md`. The harvester fetches the same sources.
2. Add a `vexds report` subcommand that counts seeds disclosed after a given bound
   (`--bound 2026-04-16`) and lists the undetermined ones.
3. Swap the hand count in `wiki/suggestions/contamination-paragraph.md` for that output, get the
   paragraph reviewed, and put it in the paper (Overleaf).

## Gotchas / do not repeat

- Do not cite the model's self-report of its cutoff (see the raw doc, section 1.4).
- Cite the weights digest, not the Ollama tag: the tag was re-released on 2026-08-24.
- ai-prompter's id is `AIKIDO-2026-10478`, not a CVE (issue #10). Disclosed 2026-04-15, one day
  before the bound: undetermined, not "after".

## Relevant wiki pages and files

- `wiki/entities/qwen3.6-35b-a3b.md`, `wiki/sources/2026-09-30-contamination-provenance.md`
- `wiki/sources/2026-10-01-paper10-cve-dates.md`, `wiki/suggestions/contamination-paragraph.md`
- `wiki/raw/issue9-contamination/`
- `configs/generators.yml` (`nat-qwen`)
