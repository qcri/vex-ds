---
topic: dataset layout named by lineage (option B)
status: done
owner: claude
created: 2026-09-28
branch: claude/dataset-layout
---

## Goal
Implement [wiki/suggestions/dataset-layout.md](../wiki/suggestions/dataset-layout.md) (option B,
approved by the user on 2026-09-28): each built program in one folder named by its lineage
(`synth/`, `mut-<id>/`, `<parent>.obf-<id>/`) holding `code/` + `sample.json`, one `shared/`
per seed, no stored build-context files (replay/export assemble them), `_app/` removed.
Migrate `datasets/paper10` and `datasets/paper10-direct` with `vexds migrate-layout`.

## Current state (what is done, what is verified)
Done on `claude/dataset-layout` (not pushed): code d93c32d, datasets bb7b5af, wiki after that.
- Layout implemented as in wiki/decisions/2026-09-28-dataset-layout.md (differences from the
  suggestion are listed there). New: `vexds export`, `vexds migrate-layout`.
- paper10 / paper10-direct migrated: samples and code identical to before (except the new
  `provenance.origin` and the corrected V_stat engine); 6 migrated programs replayed with
  their original verdicts; a fresh fixture build admits 8/8 and replays.
- `make test-slow`: 147 passed on fresh images.

## Next steps
- Merge `claude/dataset-layout` (it contains `claude/consistency-fixes`).
- The kubectl real-app work (handoff 2026-09-28-kubectl-real-app, branch
  `claude/kubectl-real-app`) started before this layout; a dataset it builds after merging
  gets the new layout, one built before converts with `vexds migrate-layout`.
- Open issue: check whether v3's RQ2 program dirs exposed `poc.body` / `poc.py` to NAT.

## Gotchas / do not repeat
- Most readers go through the DB (`samples -> programs.repo_path`); keep that the only path contract.
- Build-time verification already assembles harness files in a temp dir (`verify/gate.py`); reuse that for replay.
- The committed paper10 programs build `FROM vexds-harness:base-v0-2-0` (legacy name, see src-layout follow-ups).

## Relevant wiki pages and files
- wiki/suggestions/dataset-layout.md, wiki/decisions/2026-09-27-src-layout.md
- src/vexds/store/{progstore,db,replay}.py, src/vexds/build/{run,writer}.py
