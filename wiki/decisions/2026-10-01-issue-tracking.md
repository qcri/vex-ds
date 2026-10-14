---
title: Issues and the board live on qcri/vex-ds and qcri project 35
type: decision
status: stable
sources: [../../handoff/archive/2026-09-28-issue-migration.md]
updated: 2026-10-11
updated_by: claude
---

**Decision.** Work is tracked on **qcri/vex-ds** (the new repo; formerly JK-code505/VEXDS, then
qcri/vex-ds-new, renamed 2026-09-30) and its board, **qcri project 35** "VEX-DS ArXiv"
(https://github.com/orgs/qcri/projects/35, linked to the repo). The old repo is **qcri/vex-ds-old**
with its board, qcri project 34. Issues were migrated one to one and redrafted in a common format,
each reviewed by Cathrine (2026-09-28 to 2026-09-30).

**Why.** The team moved to a clean repo (src layout); the old issues cited v3 paths and states,
and the team asked for the migration to be done issue by issue under review, so no issue ended up
wrong.

## Old to new

| qcri/vex-ds-old | qcri/vex-ds | Topic |
|---|---|---|
| #9 | #4 | Xi_cwe vs San_cwe naming |
| #12 | #5 | real-world applications |
| #13 | #6 | tornado survey (closed, not planned) |
| #14 | #7 | seed harvesting |
| #15 | #8 | mutation limitations |
| #16 | #9 | CVE dates vs model cutoff |
| #17 | #10 | verify CVE ids, CWEs, versions |
| #18 | #11 | CNP and IMAE samples |
| #19 | #12 | seed schema |
| #22 | #13 | repo cleanup |
| #10 | #14 | ply transitive seed |
| #11 | #15 | sample/admission/disagreement recount |

New since: #16–#23 from the schema review feedback (2026-09-30: mutation profiles, critic,
safe-alternative note, MITRE labels, PoC as a script, prompt bank, temperature experiment, one-hop
transitive examples), #28 (sandbox `--resolve`).

State as of 2026-10-11: issues #4–#23, #28, #30 and #34–#36, of which #6 (not planned) and #9 are
closed; PRs #1–#3, #24–#27, #29 and #31–#33, of which #1–#3, #25, #27 and #33 are merged. Issues
and PRs share one numbering.

## Conventions

- Issue body: **Problem.** paragraph, **Fix.** with checkboxes, optional **Notes.** (facts from
  comments that still hold), and a last line saying where it came from.
- Status and Sprint on board 35 (Todo / In Progress / Done; weekly sprints from Sundays,
  Sprint 1 = 2026-09-20).

## Known leftovers

- The migrated issues end with "Migrated from qcri/vex-ds#N". Since the rename that link points
  into the **new** repo; it means **qcri/vex-ds-old#N**. Not edited (Cathrine, 2026-09-29).
- The old issues on qcri/vex-ds-old were left untouched (no "moved to" comment).
- JK's personal board (users/JK-code505/projects/1) is a stale duplicate of project 35.

## See also
- [[2026-09-27-src-layout]]
