# Paper review 2026-12-03: common brief (all agents)

Whole-paper review of the VEX-DS methodology paper (arXiv preprint, no page limit; comprehensive is fine,
but every page must earn its place). **Review only: you do not edit the paper, the code or any data.**

## Inputs (frozen)

- Paper source, Overleaf `main` @ **a7925eb** (2026-12-03), read-only:
  `/tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/0bb7f483-acb1-43fa-b166-e34832caed0b/scratchpad/ov-review/`
  (`main.tex` inputs background, formalization (+ algorithm*.tex, schema.tex), impl, eval_v2, limitations-V2, related,
  conclusion, appendix; `Figures/`, `tables/`, `palette.tex`, `refs.bib`). Do not write in this folder.
- Built PDF (72 pages): `/home/user/Documents/Vex-DS/paper-review-2026-12-03/paper-a7925eb.pdf`.
  Render pages to images if you need to look: `pdftoppm -r 110 -png -f N -l N <pdf> <your-scratch-dir>/p`.
  Extract text: `pdftotext -layout`.
- Markers in the source: `\jawed{...}` / `\cath{...}` = recent edits by co-authors (coloured in the PDF); `\tbd{...}` = open.
- Framework code, today's `main` (1fd07cb0), read-only worktree: `/home/user/Documents/Vex-DS/.wt-review-main/`
  (`src/vexds/`, `configs/`, `wiki/` = knowledge base, start at `wiki/index.md`).
- Data of record (read-only): `/home/user/Documents/Vex-DS/rebuild-2026-11-25/all-repack-35c01bab/` (420 samples,
  `vexds.db` SQLite), tables `rebuild-2026-11-25/tables/paper-repack-35c01bab/` (+ `RUN.txt`), RQ3 tool runs
  `rebuild-2026-11-25/tables/nat-3f*`, `/home/user/Documents/Vex-DS/owasp-run-2026-11-26/tables/`,
  `/home/user/Documents/Vex-DS/replicate-2026-11-28/tables/` (second run of each tool version).

**Fresh eyes:** do NOT read `/home/user/Documents/Vex-DS/paper-review-2026-11-29/` or earlier review files; form your own view.

## Rules

- No Docker, no model/API calls, no git push, no commits, no edits outside your own output file and a scratch dir
  you create under `/home/user/Documents/Vex-DS/paper-review-2026-12-03/scratch-<role>/`.
- Hidden real application names must never appear in your output: the paper calls them App A-D; keep that.
- Stay in your role; if you notice something big outside it, add it under "Outside my role" at the end (one line each).

## Output

One file: `/home/user/Documents/Vex-DS/paper-review-2026-12-03/<role>.md`, structured as:

1. **Summary** (5-10 lines): overall judgement and the top 5 findings.
2. **Findings**, in paper order, one row each, as a Markdown table:
   `# | page | file:line | current text (short quote) | problem | proposed text / fix | severity | evidence`
   - severity: **fix** (wrong, misleading, or would draw a reviewer's objection), **minor** (clear improvement),
     **style** (taste).
   - proposed text: give the actual replacement sentence where it is a text change, not "rephrase".
   - evidence: file:line in code, a db query + result, a table file, or a page reference. A "fix" without evidence is a "minor".
3. **Outside my role** (optional).

Quote the paper exactly so each finding can be found with grep. Prefer fewer, verified findings to many guesses;
mark anything you could not verify as `(unverified)`.
