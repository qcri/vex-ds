# paper/

Home of the VEX-DS methodology paper.

| Folder | Holds |
|---|---|
| `latex/` | LaTeX sources (`main.tex`, sections, `.bib`). Can be replaced by an Overleaf-linked clone. |
| `figures/` | Final figures included by the LaTeX. Regenerable figures should record the script that makes them. |
| `tables/` | `.tex` tables emitted by `experiments/` scripts (e.g. `realism_table.tex`). |

Rules:

- Numbers in the paper must come from a script under `experiments/`, never be typed by hand.
  Note the producing command in a comment next to each table or figure include.
- LaTeX build output (`*.aux`, `*.log`, `*.pdf` in `latex/`, ...) is git-ignored.
- If the LaTeX lives in Overleaf, clone it into `paper/latex/` as its own git repo and
  add `paper/latex/` to `.gitignore`. The previous repo used this pattern under `Paper/`.
- Paper-related reasoning, reviewer notes and claim-to-evidence mappings go in the wiki
  (`wiki/`), not here.
