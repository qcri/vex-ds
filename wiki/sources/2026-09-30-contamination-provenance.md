---
title: Provenance of the evaluated model build and the seed CVE dates (from vex-ds-old PR 20)
type: source
status: stable
sources: [../raw/issue9-contamination/PROVENANCE-model-build-and-cve-dates.md, ../raw/issue9-contamination/cve_publication_dates.json, ../raw/issue9-contamination/qwen_selfreport_probe.json]
updated: 2026-10-01
updated_by: claude
---

Ingest of the provenance work done for issue 9 in the old repository (qcri/vex-ds-old PR #20,
branch `jkhelif/issue-16-contamination-provenance`, head `0d8648e9`, not merged; files recorded
2026-09-20). **The evaluated model is Qwen3.6-35B-A3B Q4_K_M (weights blob `sha256:f5ee307a…`),
released 2026-04-16; no training cutoff is published, so the release date is the bound.** The PR
also dated every v3 seed CVE from NVD and GHSA. The three files are copied unchanged into
`raw/issue9-contamination/`.

## Model build

Details in [[qwen3.6-35b-a3b]]. In short: `qwen3.6-nothink` is a local Ollama re-tag of
`qwen3.6:35b-a3b` with the same weights blob and only sampling parameters changed (raw doc §1.1).
Its architecture matches the vendor card field by field. The library tag was re-released on
2026-08-24 with different weights, so the digest identifies the run and the tag does not.

## Cutoff

Four vendor sources publish none: the Hugging Face card, the QwenLM/Qwen3.6 repo, the release
blog and Alibaba Cloud Model Studio. There is no Qwen3.6 technical report (raw doc §1.3). The
release date, 2026-04-16, is an upper bound on the cutoff. This one-sided bound is the direction
the contamination argument needs.

Not usable as sources (raw doc §1.4, §1.5):
- The model's self-report: three phrasings gave "April 2026", "2026" and "2026", and in the same
  session it placed the present in 2024.
- A recall probe on 4 seed CVEs (2 before the bound, 2 after): none were recalled correctly, and
  it misattributed PyYAML's 2021 CVE to lxml. This is supporting evidence only, since the sample
  is small and the build is 4-bit.

## Seed dates (v3 seed set)

Dates in UTC: NVD 2.0 `published`, and GitHub Advisory `published_at` (raw doc §2 table; JSON
roll-up in `cve_publication_dates.json`). Over 25 identifiers (41 seed files, 38 live), 12 were
disclosed before the bound, 12 on or after it, and 1 has no CVE record (ai-prompter). GHSA
published before NVD for 6 of the 24 real CVEs: bentoml, giskard-agents, fastmcp, banks (by 18
days), utcp-cli and py7zr.

The 10 paper CVEs, by earliest public date:

| CVE | library | earliest | source | vs 2026-04-16 |
|---|---|---|---|---|
| CVE-2020-14343 | pyyaml | 2021-02-09 | NVD | before |
| CVE-2025-58757 | monai | 2025-09-09 | NVD | before |
| CVE-2025-61492 | terminal-controller | 2026-01-07 | NVD | before |
| CVE-2025-56005 | ply | 2026-01-20 | NVD | before |
| CVE-2026-34172 | giskard-agents | 2026-03-27 | GHSA | before |
| (AIKIDO-2026-10478) | ai-prompter | 2026-04-15 | Aikido | before (by one day; the raw doc §2.2 calls it undetermined) |
| CVE-2026-44209 | banks | 2026-05-08 | GHSA | after |
| CVE-2026-31223 | snorkel | 2026-05-12 | NVD | after |
| CVE-2026-45369 | utcp-cli | 2026-05-14 | GHSA | after |
| CVE-2026-48522 | pyjwt | 2026-05-28 | NVD | after |

So 4 of the 10 paper seeds post-date the bound and 6 do not. Since 2026-10-01 this count comes
from `vexds report contamination` reading each seed's `cve.date` ([[2026-10-01-seed-cve-date]]).
The dates were re-fetched that day: [[2026-10-01-paper10-cve-dates]].

The seed harvester found some dates earlier than NVD's: giskard 4 days (GHSA, as above) and
MONAI 1 day (CVE.org, 2025-09-08, which is now its `cve.date`) (`sources/2026-09-29-paper10-harvest.md` on branch
`origin/claude/seed-harvester`). Neither changes a before/after side.

## Where the PR stored the dates

It stored them as a `cve.published` block in each v3 seed YAML, which the loader drops because of
`extra='ignore'`. v4 uses a real field instead, `cve.date`, which is excluded from dumps so
`seed.json` is unchanged ([[2026-10-01-seed-cve-date]]).

## See also
- [[qwen3.6-35b-a3b]] - the evaluated build and its cutoff bound
- [[2026-09-29-seed-harvester]] - the harvester records `advisory.dates` and `advisory.disclosed`
