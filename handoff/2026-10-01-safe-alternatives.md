---
topic: per-seed safe-alternative note from the seed's own fix (issue #18)
status: in-progress
owner: claude (for CathrineShalby)
created: 2026-10-01
branch: claude/safe-alternatives
---

## Goal

Issue #18: the harvester's LLM fills a free-text `safe_alternatives_note` and, when it names a
real callable, the structured `safe_alternatives`, from the seed's own fix patch. Based on the
RESCUE experiment (comment on #18, 2026-10-01): the useful knowledge is per library, so extract
per seed, not per CWE; fall back to the CWE default when no fix exists.

## Plan

1. `fixcommit.gather_fix`: fix patches with their source (commit, PR, OSV range, PyPI release
   diff). c.api ranking keeps using commits and ranges only.
2. `harvest/safealt.py`: one LLM call per seed (model as the judge), JSON note + callables;
   callables kept as verified only when `--resolve` finds them.
3. `vexds seed harvest --safe-alt`; both writers; schema field `safe_alternatives_note`.
4. Offline tests (fake client); run on the 10 paper CVEs against the seeds.

## Out of scope

Passing the note to SYNTH's prompt (#18 last task), the critic (#17).

## Current state (2026-10-01)

- Done: `fixcommit.gather_fix`, `harvest/safealt.py`, `--safe-alt`, `safe_alternatives_note` in
  both seed formats, 3 offline tests, a fix for long flagged values breaking legacy YAML.
- Live run on the 10 paper CVEs: wiki/sources/2026-10-01-safe-alternatives-run.md.
- Next: PR into claude/seed-harvester (like #26); comments on #8/#18 (VCNP vs upgrade) and #17.
- Not done: passing the note to SYNTH's prompt (#18 last task).
