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

## Next steps

1. Record the publication date of each of the 10 paper seeds (NVD `published`, GHSA if earlier).
   Open question: reuse the seed harvester (`origin/claude/seed-harvester`, `advisory.dates` and
   `advisory.disclosed` in `spec/v2.py`) or add a field to the current seed format.
2. A `vexds` command that counts seeds after the bound.
3. The paper paragraph.

## Gotchas / do not repeat

- Do not cite the model's self-report of its cutoff (see the raw doc, section 1.4).
- Cite the weights digest, not the Ollama tag: the tag was re-released on 2026-08-24.
- ai-prompter's id is `AIKIDO-2026-10478`, not a CVE (issue #10). Disclosed 2026-04-15, one day
  before the bound: undetermined, not "after".

## Relevant wiki pages and files

- `wiki/entities/qwen3.6-35b-a3b.md`, `wiki/sources/2026-09-30-contamination-provenance.md`
- `wiki/raw/issue9-contamination/`
- `configs/generators.yml` (`nat-qwen`)
