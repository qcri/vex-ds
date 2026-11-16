# NAT 3.0.0 label investigation (vex-ds-v4-80, for vex-ds-v4-e8)

Brief: `../INVESTIGATION-BRIEF.md`. Read-only: no NAT runs, no LLM calls, no edits outside this folder.

## Files
| File | What |
|---|---|
| `A-summary.md` | Part A (synthetic): scores, 5 findings, caveats |
| `A-failures.md` / `.csv` | One row per wrong (sample, run), grouped by pattern, with stage, why, evidence (file:line + quote) |
| `A-right-label-reasoning.md` / `.csv` | One row per correct (sample, run): does the reasoning cite the construction |
| `B-summary.md` | Part B (real-world): scores, 6 findings (incl. the P7 answer for pdfminer/fsspec), caveats |
| `B-failures.md` / `.csv` | As for A, 12 rows |
| `B-right-label-reasoning.md` / `.csv` | As for A, 33 rows |

## Method
- Rows: `generator_verdicts` in each `vexds.db` (opened read-only). A = `nat_version LIKE 'vuln-analysis 3.0.0%'`,
  B = `nat3 CISA%`, joined through `raw_output.source_gen_verdict_id`. `held_out = 1` excluded.
- Per run: the exploitability report (`outputs/exploitability_reports/*.md`, the `**Justification:**` paragraph),
  the VEX report's Decision Rationale, and the categorizer's last `reason: step=..., conclusion=MATCH` line in
  `nat-run.log` (A: the run's log; B: `nat3_recat/<variant>-*/<opaque>/nat-run.log`). That line names the step
  that chose the label and is quoted as evidence for labelling-stage failures.
- Construction: each sample's `sample.json` (seed `vulnerable_functions`, V_dyn probes, benign values) and,
  where a claim needed it, the image itself (`docker run --rm --network none ... sh -c 'grep ...'` or a
  `python -c` trace).
- Failure stage rules: if the exploitability report states the construction correctly and the label is still
  wrong, the stage is **labelling**. If the report misses or misreads the construction, it is
  **exploitability analysis**. If the construction itself does not deliver the truth label, it is
  **our build / ground truth**. CVE research and container analysis caused no part A failure.
- Ratings for right labels: **cites** (names the construction), **partly** (true but generic),
  **does not cite**, **contradicts** (text says the opposite of the label). Ratings were first assigned by
  keyword per form (`if False`, `not installed`, `hardcoded`, `NotImplementedError`, attacker path), then
  every non-match was read by hand. All misses were wording except the 6 stock-sentence rows.
- NAT's published `reasoning` is filtered by `nat3-src-3.0.0/src/vuln_analysis/utils/vex_details.py`.
  When the filter rejects the model's text it substitutes a stock sentence per justification.

## Part C notes (from e8, 2026-11-16)
- Leave out the snorkel eb19f4 VCCA twins (synthetic-direct): their app ships `vcca_benign_<hash>.pkl`, a
  name that gives the form away; the canonical eb19f4 has no NAT row for the same reason.
- P9 is fixed (2ce6a0a4 on `vex-ds-v4-e8/nat-redesign`), so twin CNP images are built correctly.
