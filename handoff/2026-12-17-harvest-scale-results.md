---
topic: harvest scale test results (100 accepted CVEs built unreviewed) - reports and samples to review
status: open
owner:
created: 2026-12-17
branch: vex-ds-v4-hs/catherine-handoffs (docs only)
---

For Catherine, from Jawed (written with Claude, session 9522fd35).

## Goal

Look at the harvest scale test: its reports, its samples and its rejected attempts, and give your own reading.
The summary is `wiki/sources/2026-12-13-harvest-scale-run.md`.

## Current state (what is done, what is verified)

- **Run:** full harvester until 103 CVEs were accepted (190 harvested, 5.4 h, $7.41 LLM), then the accepted seeds
  with a V_dyn witness built **unreviewed** (option A) as direct + transitive copies with `--synthesize`, in three
  steps (20, 50, 100). Result: 4 CVEs admitted (fpdf2, gitpython, pypickle, sqlparse), 51 samples, 1,578 SYNTH
  attempts, $89.48 SYNTH.
- **Investigated (steps 20 + 50):** every rejected attempt of the 32 never-admitted checkable CVEs. One root cause
  per CVE: wrong sink 20, wrong witness 7, app can't host the CVE 4, environment 1. V admitted nothing wrongly;
  V false negatives touched 4 CVEs and 19 attempts. The corrected numbers are in
  `wiki/raw/2026-12-13-harvest-scale/pages/harvest-scale-review.html` (open in a browser).
- **Not investigated:** step 100 (48 CVEs, 819 attempts; pypickle and sqlparse admitted, direct copies only).
- **Reports:** `wiki/raw/2026-12-13-harvest-scale/` (see its README for the list and the known errors in the
  older `poc-investigation-2026-12-15/REPORT.md`).
- **Samples and all run outputs:** `harvest-scale-2026-12-13-builds.tar.gz` (3.4 MB) on the draft GitHub release
  `harvest-scale-2026-12-13-data` of this repo (drafts are visible to collaborators only). It holds:
  - `build20/`, `build50only/`, `build100only/`: one folder per seed copy with its verdicts, samples and
    rejected attempts, plus `vexds.db` and `rq1_metrics.json` per build;
  - `build*-seeds/`: the seed copies that were built (option A markers in the provenance);
    `build20-skipped-no-oracle/`: seeds left out because their CWE has no witness;
  - `runs/`: the harvest outputs (`harvest.json` per batch); `accepted-*.txt`; build logs, timings and per-call
    LLM logs (`build*.llm_calls.jsonl`). The Foundry endpoint host is replaced by `FOUNDRY-RESOURCE`.
  `verdict.evidence.v_dyn.side_effect_observed` tells "the effect fired" apart from "it never fired".
- **Proposed at the 2026-12-16 meeting** (ask Jawed what was decided): a seed validation pass in the harvester,
  then rebuild the 27 seed-fault CVEs with corrected seeds to measure the gain; wire `file_read` for read bugs;
  decide whether a PoC may stage input the app needs (hydra-core, clickmigrate); small V fixes (V_spec receiver
  resolution, tempfile exemption, `ssrf_canary_hit` label). The redesign that grew out of this is
  `handoff/2026-12-17-harvester-chain-redesign.md`.

## Next steps

1. Download and unpack the tarball; open the review page and the source page.
2. Read a few rejected attempts yourself (e.g. one wrong-sink CVE, one wrong-witness CVE, one admitted CVE).
3. If useful: investigate step 100 the same way as steps 20 + 50 (`poc-investigation-2026-12-15/BRIEF.md`,
   `seed-sink-investigation-2026-12-16/BRIEF.md` are the briefs we used).
4. Note anything you read differently on the source page (a "Disputed" section) and in `wiki/log.md`.

## Gotchas / do not repeat

- The figures were drawn by scripts in `wiki/raw/2026-12-13-harvest-scale/figures/`, not by `vexds report`;
  numbers for `paper/` must come from a `vexds` command.
- The builds used a local image tag `-v0-2-0-hs` and the harvester at PR #183 (f5244de0); a rebuild on main may
  differ.
- Do not commit the run outputs to the repo (`AGENTS.md`).

## Relevant wiki pages and files

- `wiki/sources/2026-12-13-harvest-scale-run.md`, `wiki/raw/2026-12-13-harvest-scale/README.md`
- Issue #184 (harvester bugs from this run), PR #183 (fixed-version run + harmless input)
- `handoff/2026-12-17-harvester-chain-redesign.md`
