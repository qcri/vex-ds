---
topic: real-world apps through vexds without synthesis (issue 12), kubectl first
status: in-progress
owner: claude
created: 2026-09-28
branch: claude/kubectl-real-app (local only, not pushed)
---

## Original request (verbatim)

> here is the task the goal is to answere to issue 12 under the qcri pojrct vex ds archive , i know it not the same as here but its a cleanr version here that we might migrate to but i whant you for now to do the task here follow our new layout ect ,
>
> so previsouly the app that was given wasnt good for being real world test case , so we analyse new ones , the result are here [text](../../py-reach/results/vex_bench)
>
> fstart wiht the case that doesnt need to have a fixture runn them ,
>
> try to passe throught the pipline vexds see if we have a option where we dont need to synth ise ,see if we can mutat ect

## Goal

Answer qcri/vex-ds issue 12: can real-world apps (already checked with py-reach) go
through `vexds build` without LLM synthesis, and does mutation still work on them?
Cases that do not match the current verifier are set aside for now.

## Scope agreed (2026-09-28)

- VEX-Bench's 6 Python cases: set aside (DoS/memory CWEs, no V_dyn witness).
- kubectl-mcp-server CVE-2025-65719: first target, two entry points.
- docling-serve CVE-2026-24009: later.
- All work is local. No push, no GitHub comments, until the user is present.

## Current state

- [ ] Step 0: claim (this commit).
- [ ] Step 1: wiki page on why VEX-Bench is set aside plus the kubectl two-entry-point finding.
- [ ] Step 2: dry run of two kubectl seeds in `datasets/kubectl-real/spec/seeds/`; record where the build fails.

## Next steps (after step 2, need user approval)

- `app:` source as git repo + ref (sha256 verified, git-ignored cache).
- `app:` names the program file to mutate and the start command.
- MCP stdio transport for V_dyn only if the existing stdin transport fails
  (touches `verify/dyn.py`, overlaps the V_dyn rework handoff).

## Gotchas / do not repeat

- `natural_language.execute_command` returns early when no kubeconfig file exists.
  A not_affected run without a dummy kubeconfig passes for the wrong reason.
- MCP stdio servers exit on stdin EOF (py-reach handoff trap 5).

## Relevant wiki pages and files

- `../py-reach/results/vex_bench/NOTES.md`, `../py-reach/results/handoff/`
- v3 seeds: `vex-ds-v3/seeds/kubectl_mcp_*cve_2025_65719.yaml`
- `src/vexds/spec/models.py` (AppSpec, PocSpec, VDynSpec), `src/vexds/build/run.py`
