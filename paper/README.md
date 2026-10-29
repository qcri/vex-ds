# paper/

Home of the VEX-DS methodology paper.

| Folder | Holds |
|---|---|
| `latex/` | LaTeX sources (`main.tex`, sections, `.bib`). Can be replaced by an Overleaf-linked clone. |
| `figures/` | Final figures included by the LaTeX. Regenerable figures should record the script that makes them. |
| `tables/` | `.tex` tables emitted by `vexds report` commands (e.g. `realism_table.tex`). |

Rules:

- Numbers in the paper must come from a `vexds` command, never be typed by hand.
  Note the producing command in a comment next to each table or figure include.
- LaTeX build output (`*.aux`, `*.log`, `*.pdf` in `latex/`, ...) is git-ignored.
- If the LaTeX lives in Overleaf, clone it into `paper/latex/` as its own git repo and
  add `paper/latex/` to `.gitignore`. The previous repo used this pattern under `Paper/`.
- Paper-related reasoning, reviewer notes and claim-to-evidence mappings go in the wiki
  (`wiki/`), not here.

## Replaying the committed datasets

`datasets/paper10/` and `datasets/paper10-direct/` were built before the V_dyn rework (PR #33):
each program stores its exploit as `shared/poc.txt`, which the current code no longer reads.
`vexds replay` refuses them. Until the step-10 rebuild replaces them, **replay them with the
code at commit `05e1120`** (`git worktree add ../pre-rework 05e1120`), and cite that commit
for any number taken from these datasets (see decision 21 in
`wiki/decisions/2026-09-30-synth-targets.md`). Their specs have also moved on since: in
`paper10-direct` the seeds are schema v2 (#81), whose VCNP mutant is `mut-vcnp_dummy_function`,
while the committed outputs carry the old hand-named `mut-vcnp_remove_*`; the transitive `paper10`
seeds keep the old names, so one CVE's VCNP mutant has two names across the two datasets.

