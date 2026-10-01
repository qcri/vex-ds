---
topic: issue 5, real apps through the pipeline: S3a closed, PoC step next
status: in-progress
owner: claude (real-app-poc session, 2026-10-01)
created: 2026-10-01
branch: claude/real-app-poc (on top of claude/synth-targets; worktree .claude/worktrees/real-app-poc)
---

## Goal
qcri/vex-ds issue 5: run real-world apps through `vexds build` with an LLM-written PoC that is
accepted only after V_dyn verifies it, instead of synthesized consumer apps. Stages: S1 select,
S2 clone, **S3a reachability (done)**, S3b write the PoC, S3c verify it, S4 seed, S5 pipeline.
This handoff continues the earlier `2026-09-28-kubectl-real-app.md` (issue 12, now migrated to
issue 5); its remaining steps are folded in here and it is left untouched.

## Current state (what is done, what is verified)
- **S1/S2 done.** 24 CVEs swept, 78 (app, CVE) pairs meet criteria 1-3, 44 apps cloned at exact
  pre-bump refs, 5 candidates. Material: `wiki/raw/py-reach/s3a-2026-09-30/{cases,discovery}/`.
- **S3a done for four of five** (live-process py-reach, every unresolved hop checked by hand):
  01 kubectl-mcp-server, 04 kapitan, 06 nautobot, 07 MegaTTS3 are REACHABLE. 05 supervisor was
  not completed. Details and the five py-reach defects: `wiki/sources/2026-10-01-s3a-reachability-real-apps.md`.
- **Order proposed** (by blocker): 04, 01, 07, 06; drop 05. `wiki/suggestions/real-app-order.md`.
- **Nothing is written or run for S3b/S3c.** No PoC, no seed, no lockfile, no `vexds build`.
- Committed on this branch: the S3a wiki material and `real-app-order` (one wiki commit). The
  pages were first drafted on `claude/real-app-discovery`, which is left as it was; its V_dyn
  rework wiki pages (for example the rework decision page) were not brought over.

## Next steps
1. **User decisions** (not mine to take): drop case 05 or continue it; for case 07, re-anchor the
   seed to general unsafe deserialization or swap the app (it never passes `weights_only`).
2. The synth-targets live run is done (run1: 1 of 3 seeds admitted, $0.45; the handoff on that
   branch does not record it yet). This branch is built on it; `verify/dyn.py`, `build/run.py`,
   `spec/models.py` are its files, so ask before editing them. Merge order: synth merges last of
   the four.
3. Then, on this branch, for **kapitan first**: lockfile from the app's own
   `requirements.txt`; a launcher `app.py`; a benign input; then
   `synthesize(seed, "poc", given=app)` and record tokens and cost (issue 5 asks for this).
4. Settle the two open points in `real-app-order.md` before trusting a verdict: child-process
   coverage (kapitan's sink runs in a pool worker) and whether stock git lets the CVE's URL form
   through.
5. Try kubectl (01) with a `stdin` builder that prints the JSON-RPC exchange before adding an
   MCP transport to `PocSpec`.
6. Framework work, only after the synth merge and only with a decision page
   (`wiki/decisions/`): app source from `repo + ref` with sha256; seed schema v2; both follow
   the colleague's seed-file split.
7. File the five py-reach defects upstream (list on the source page); the case 07 patch is
   `wiki/raw/py-reach/s3a-2026-09-30/case-07-megatts3/pyreach-local-patch.diff`.

## Gotchas / do not repeat
- py-reach `--app` must be the module the process runs as: `python -m pkg.mod` means `__main__`
  (case 01 read NOT REACHED for this reason).
- py-reach cannot see Celery `shared_task` bodies and prints context-insensitive chains; check
  the printed chain against the guard conditions in source (case 06).
- Case 07 needs a local guard to avoid a py-reach crash; the result carries it (15 edges).
- **Reachable is not exploitable.** Case 01 `mcp_server` and case 06 (URL validator) are
  reachable and probably `not_affected`.
- Do not write seed YAMLs: the seed file is being split by a colleague (AGENTS.md: one item, one file).
- Docker inside the lab guest breaks host SSH (subnet clash): `LAB-GOTCHA-docker-in-guest.md`.
- The 4.3 GB dumps are in the lab, not in the repo; do not commit them.
- `kubectl`'s `execute_command` returns early with no kubeconfig: a `not_affected` run without
  a dummy one passes for the wrong reason.

## Relevant wiki pages and files
- `wiki/sources/2026-10-01-s3a-reachability-real-apps.md`, `wiki/sources/2026-09-28-real-app-triage.md`
- `wiki/suggestions/real-app-order.md`, `wiki/suggestions/{poc-form,synth-targets}.md`
- `wiki/concepts/vdyn-flow.md`
- `wiki/raw/py-reach/s3a-2026-09-30/` (README there lists what is and is not committed)
- `src/vexds/spec/models.py` (`AppSpec`, `PocSpec`, `VDynSpec`), `src/vexds/sandbox/docker.py`
