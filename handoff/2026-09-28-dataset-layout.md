---
topic: dataset layout named by lineage (option B)
status: in-progress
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
- Suggestion page written and committed (e51a908 on claude/consistency-fixes, which this
  branch starts from).
- Defaults taken for the page's open questions (user can overrule):
  1. Rejected synth attempts are not archived yet (follow-up).
  2. `vexds build` refuses to write into an existing seed folder instead of overwriting.
  3. V_dyn logic unchanged; only where its harness files come from changes.

## Next steps
1. Decision page `wiki/decisions/2026-09-28-dataset-layout.md`.
2. Writer side: progstore/db/run/writer produce the new tree; `origin` field; fix the
   hard-coded `bandit` V_stat engine in sample JSON.
3. Reader side: replay (assembled context), `vexds export`, realism, reaggregate, rq1.
4. `vexds migrate-layout` + migrate paper10*; verify counts, labels, code hashes, replay.
5. `make test-slow` on fresh images; update README/datasets README/wiki.

## Gotchas / do not repeat
- Most readers go through the DB (`samples -> programs.repo_path`); keep that the only path contract.
- Build-time verification already assembles harness files in a temp dir (`verify/gate.py`); reuse that for replay.
- The committed paper10 programs build `FROM vexds-harness:base-v0-2-0` (legacy name, see src-layout follow-ups).

## Relevant wiki pages and files
- wiki/suggestions/dataset-layout.md, wiki/decisions/2026-09-27-src-layout.md
- src/vexds/store/{progstore,db,replay}.py, src/vexds/build/{run,writer}.py
