---
topic: check the other-VEX-tools branch (code, pipeline, smoke test), if there is time
status: open
owner:
created: 2026-11-22
branch: vex-ds-v4-c7/other-vex-tools (stacked on PR #153 `vex-ds-v4-53/nat3-run`)
---

## Goal

A second pair of eyes on the branch that scores the other VEX tools on VEX-DS next to NAT,
before the full runs on the rebuilt dataset. Not urgent; check what you have time for. The
design choices that need a decision are Jawed's (the 10 items in
`handoff/2026-11-22-other-vex-tools.md`, "Needs Jawed"); your view on them is welcome in the
issue.

## Current state (what is done, what is verified)

The tools, each a `configs/generators.yml` entry scored like NAT (rows in
`generator_verdicts`, metrics by `vexds report rq2 --generator <key>`):

| Tier | Tool | Entry | Runs as |
|---|---|---|---|
| 1 | VEX-Bench setup (their prompt) | `vexbench-claude-opus-4-6` | Claude Code in Docker (Foundry) |
| 1 | hve-core CVE Analyzer + `vex` skill | `hvecore-claude-opus-4-6` | Claude Code in Docker (Foundry) |
| 1 | SCARVA analyst (no judge) | `scarva-claude-opus-4-6` | their Claude image (Foundry) |
| 1 | OWASP SBOM-VEX-Taint-Analysis | `owasp-sbomvex-claude-opus-4-6` | their .NET image + LiteLLM proxy |
| 2 | OWASP dep-scan (atom reachability) | `depscan` | dep-scan image |
| 2 | Kubescape | not built (needs a cluster + traffic) | - |
| 3 | Trivy | `trivy` | Trivy image |
| 3 | OSV-Scanner | `osv-scanner` (existing entry, now pinned) | OSV image |

- Every tool gets the sample's **repository view** (`src/vexds/evaluate/generators/staging.py`,
  `tool_view`): the files of /app in the sample's NAT 3 image (#153's rule), plus `deps/` of
  a synthetic transitive project, then #153's leak scan. Tools run in their own containers on
  that view; the sample app is not installed (NAT 3 analyses the installed image instead).
- Labels map through `src/vexds/resources/other_tools_cisa_mapping.json`; raw labels are kept.
- `vexds tools run` (`src/vexds/evaluate/generators/tools_run.py`) runs several entries over
  several datasets, one after the other, resumable, `under_investigation` truth left out by
  default. It reuses `vexds nat3 run`'s selection.
- Verified on 2026-11-22, on copies of the freeze (`local-paper-freeze-dataset`): staging and
  the leak scan on every part (only the 3 snorkel VCCA samples refused: their app loads
  `vcca_benign_*.pkl`); Trivy, OSV and dep-scan on synthetic, transitive and real-world samples;
  the agents on 10 synthetic-direct and 4 synthetic-transitive samples (Claude Opus 4.6 on
  Foundry, ~$20 in all). Unit suite 2559 passed (`-m "not slow"`), 30 of them new
  (`tests/unit/test_other_vex_tools.py`). Results: the smoke-test section of
  `handoff/2026-11-22-other-vex-tools.md`.

## Next steps (what to check)

1. **Read the view and the leak scan** (`staging.tool_view`, `scan_view`). Is there anything a
   tool sees that names the form or the label, or anything a real checkout of the project
   would have that it lacks?
2. **Read the mapping** (`resources/other_tools_cisa_mapping.json`). Each tool's labels against
   its own definitions (links in the file's `_doc` lines and in the registry `provenance`).
3. **Run the free tools** on a COPY of a dataset (scoring writes into its `vexds.db`):
   ```bash
   git worktree add ../wt-check origin/vex-ds-v4-c7/other-vex-tools && cd ../wt-check
   cp -a <some dataset part> /tmp/check-ds
   PYTHONPATH=src python -m vexds tools run --run-tag check --dataset /tmp/check-ds \
       --generator trivy --generator osv-scanner --generator depscan --limit 5
   PYTHONPATH=src python -m vexds report rq2 --dataset /tmp/check-ds --generator trivy
   ```
   dep-scan downloads a 5 GB vulnerability DB into `~/.cache/vexds/depscan-vdb` on first use.
4. **Optional, paid:** one agent sample. Needs `ANTHROPIC_FOUNDRY_RESOURCE` and
   `ANTHROPIC_FOUNDRY_API_KEY` in `configs/nat/.env` and the images built as
   `src/vexds/evaluate/generators/README.md` (Images) says. Add `--limit 1` and
   `--generator vexbench-claude-opus-4-6` to the command above (~$0.3).
5. Write what you find in the issue. Code changes: on your own branch from this one, or as
   comments; this branch has no PR yet.

## Gotchas / do not repeat

- Score a copy, never a frozen dataset.
- One `vexds score` / `vexds tools run` per dataset copy at a time: runners restage into the
  shared `<dataset>/nat_workspace/<sid>/`, and two at once race.
- Real-world parts hold apps from the private disclosure list: keep them off cloud models
  (the agent entries) unless Jawed says yes. The local tools (Trivy, OSV, dep-scan) are fine;
  OSV sends only package names and versions.
- The branch sits on #153, which conflicts with main today; check it as it is.

## Relevant wiki pages and files

- `handoff/2026-11-22-other-vex-tools.md` (the full write-up: what is built, both smoke-test
  rounds, the 10 decisions for Jawed)
- `src/vexds/evaluate/generators/README.md` (the generator table, image builds)
- `wiki/decisions/2026-11-11-nat-redesign.md` (NAT 3, its mapping and leak scan)
