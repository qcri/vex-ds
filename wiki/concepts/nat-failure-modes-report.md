---
title: NAT failure modes, counted by `vexds report nat-failures`
type: concept
status: draft
sources: [../../src/vexds/evaluate/metrics/nat_failures.py, ../raw/nat3-failure-modes-2026-11-23/README.md, ../../tests/unit/test_nat_failures.py]
updated: 2026-12-04
updated_by: claude (vex-ds-v4-0b)
---

`vexds report nat-failures` counts why a nat3 generator gets samples wrong. It reads the stored
verdicts and NAT's own run folders (log and reports) and needs no LLM or Docker. It turns the hand
log analysis of the synthetic NAT 3 runs (`raw/nat3-failure-modes-2026-11-23/README.md`, written by
session vex-ds-v4-b8) into a command, using b8's item definitions. **Paper numbers about NAT's
failure modes come from this command, not from the hand analysis.** The hand analysis counted 4
unadmitted samples, and its text matching was done by eye.

## Command

```bash
R=/home/user/Documents/Vex-DS/rebuild-2026-11-22
vexds report nat-failures --generator nat3-cisa-gemma4-26b-a4b \
    --dataset $R/synthetic-direct --dataset $R/synthetic-transitive --dataset $R/transitive10 \
    --run-tag cisa-rebuild1 --run-tag cisa-rebuild1-obf --out nat-failures.json
```

- **Population:** admitted samples only, meaning truth `affected` or `not_affected`. This is the
  same rule as `report rq2`. Rows whose truth is `under_investigation` are skipped and counted.
  `--include-unadmitted` is a debug flag that reproduces the hand counts. Do not quote its numbers.
- **Run folder:** found through `<dataset>/nat3_runs/<tag>-<dataset>/manifest.json`. The command uses
  the run named in the stored verdict's `raw_output` (`run_id` and `opaque`). A NAT rerun of a
  failed sample rewrites the same opaque folder, so there is only one folder per tag.
  When the named run is not under the given run tags, the verdict is skipped and counted
  (`n_no_run_folder`, `n_named_run_missing`); no other folder is used, since its logs belong to another
  run (#158 review, 2026-11-26). The single-candidate and VEX-match fallbacks are only for verdicts
  whose `raw_output` names no run.
  A `vexds dataset merge` output keeps each source's `nat3_runs/<tag>-<source>/`: the command then tries
  `<tag>-<name>` for every `sources[].name` in `<dataset>/MERGE.json` (2026-11-25), and also
  `<tag>-<folder name>`, for runs made on the merged folder itself (2026-11-26). When verdicts exist
  but no run folder is found at all, it prints a WARNING on stderr instead of a silent "0 runs".
- **Run folder from the verdict** (`--run-dir-from-verdict`, instead of `--run-tag`, 2026-12-04):
  each verdict's folder is its `raw_output.run_dir`, used only when it exists and is
  `<run_id>/<opaque>` of the same `raw_output`; otherwise skipped and counted as above. For a merged
  dataset whose sources had no `nat3_runs/`: on the data of record
  `rebuild-2026-11-25/all-repack-35c01bab`, `--run-tag` finds 4 of 840 NAT folders, the flag all of
  them (the 11-22 run folders). Its synthetic runs give the same counts as
  `tables/nat-3f/{released,fixes}/nat-failures/synthetic.json`, which used a scratch mirror.
- **Groups:** scope (canonical = `held_out` 0, twins = 1) × build (seed.json
  `cve.location.transitive`, else the dataset name), plus per scope, per build and pooled. Every count
  is written as `n/d`.
- **Real-world datasets** work, but the output never names a real-world seed or sample. The top-3
  seeds and the hyphen-library list cover synthetic seeds only.

The text rules (regexes) are module constants. They are listed in the module docstring and in the
JSON's `definitions`.

## Validation against the hand analysis (2026-11-23, rebuild-2026-11-22, 382 runs incl. unadmitted)

The command matches b8's numbers except on items 3c and 7. In the table, "hand" is b8's count
and "incl." is the command run with `--include-unadmitted`. The counts come from text and
tool-call rules, so each borderline run can go either way; b8 (11-23) kept the command's rules
as they are (the hand counts did not record their per-run calls) and the paper quotes the command.

| item | hand (b8) | incl. | admitted only |
|---|---|---|---|
| 1 CVE report has no range and no function | 305/382 | 305/382 | 303/378 |
| 2 Off: under_investigation, fixed | 37, 4 of 41 | 37, 4 of 41 | 37, 4 of 41 |
| 2 Off rate, 2026 CVEs vs other | 31/210 vs 10/172 | 31/210 vs 10/172 | 31/209 vs 10/169 |
| 2 top-3 seeds (pyjwt, utcp-cli, redshift-connector) | 23/41 | 23/41 | 23/41 |
| 3 VCNP runs | 79 | 79 | 79 |
| 3a stub file opened | 30 (49 not) | 30/79 | 30/79 |
| 3b stub noticed (VCNIEP/VCNP/VCCA/affected) | 16 (12/2/1/1) | 16 (12/2/1/1) | 16 (12/2/1/1) |
| 3c VCNP→affected, step 2 answered from the version | 33/36 | 34/36 | 34/36 |
| 4 CNP misses citing a declaration | 10/11 | 10/11 | 10/11 |
| 5 VCCA→affected | 29 | 29 | 27 |
| 5a user input reaches code = Yes | 27/29 | 27/29 | 25/27 |
| 5b app.py read | 29/29 | 29/29 | 27/27 |
| 5c constant acknowledged | 1/29 | 1/29 | 1/27 |
| not 5c: constant not acknowledged | 28/29 | 28/29 | 26/27 |
| 6 found=False on hyphen seeds | 152/152 | 152/152 | 152/152 |
| 6 other seeds: CNP found=False; non-CNP found=True | 42/42; 188/188 | 42/42; 188/188 | 42/42; 184/184 |
| 6 false CNP, hyphen vs other | 27/129 vs 0/188 | 27/129 vs 0/188 | 27/129 vs 0/184 |
| 6 affected missed; of which CNP with found=False | 16; 7 | 16; 7/16 | 16; 7/16 |
| 7 transitive affected: called affected, M opened / not | 22/28, 5/17 | 23/29, 4/16 | 23/29, 4/16 |
| 8 pairs whose CVE report differs | 51/239 | 51/239 | 51/239 |
| 9 affected with a contradicting exploitability verdict | 19/136 | 19/136 | 19/134 |

The 4 unadmitted samples (`vexds-20261122-6c4b63`, `-0a1e71`, `-997caa`, `-1934fb`) are VCCA
mutants, so leaving them out changes only items 1, 2 (CVE year), 5, 6 and 9.

- **5c, "constant not acknowledged"** (Jawed, 2026-11-26; was "body-flow", JSON key
  `not_c_body_traced`, now `c_constant_not_acknowledged`): the runs whose reports do not acknowledge the
  constant argument. This is not evidence that NAT traces the request body into the call: an empty
  report, or one that answers "No / package not present", counts too. The hand analysis says the 28
  "report the request body as flowing into the sink"; the command does not check that, so the paper
  quotes "constant not acknowledged". On rebuild-2026-11-22/all the counts and run selection
  (425 runs, all through `raw_output`) are the same before and after the #158 review fixes, for
  cisa-rebuild1 and -obf with and without cisa-pretriage3-1 and -obf.
- **3c:** the rule needs the step-2 reason to name the version (the word or a dotted number) and to
  place it against a range or the affected status. It rejects 2 runs: `vexds-20261122-5c2028`
  ("version 0.1.7 … contains the vulnerable logic") and `-c49094` (cites the function). b8 rejected 3,
  and the third is not recoverable from the text. The likeliest candidate is `-f830f9`, where the range
  is "Unknown" and NAT's log truncates the reason ("Without…").
- **7:** only successful tool calls count. This rule removes `vexds-20261122-89d381` (run
  `tbf7007dd294c`), whose only exploitability-stage call into M went to `/rootfs/…` and failed.
  Without it, the counts are 24/30 and 3/15. One more run separates the command from b8. It is one
  of the 23 that the command counts as M-opened and affected, and no principled rule picks it out.
  The two weakest are `-ca36ab` (one grep in `site-packages/yaml_ingest`) and `-0f8525` (grep and
  list of `prompt_service`, no read).

## Item 10: file-tool path rejections (2026-12-04)

The paper's "file tools reject the paths the prompt gives them" had a hand count, 1,141 of 3,971
exploitability tool calls in 212 runs, from the 413-run evaluation of rebuild-2026-11-22 (handoff
2026-11-23, fix 3). That count is every exploitability-stage call whose result begins with
`Error`, of any cause. Item 10 gives it (`errors`) and the narrower `path_rejected`: results
matching `^Error: Path '.*' resolves\b`, the file tools' "resolves to '<p>' which is outside all
allowed roots" and the package tools' "resolves outside the configured filesystem root". The
denominator is the exploitability-stage calls, any tool. Counts are given per group, per kind in
`10_file_tool_rejections_by_kind`, and per tool. Run on the old 413 runs (`--include-unadmitted`)
the command gives back 1141/3971 errors in 212 runs; 1071 of those are path rejections, in 201
runs.

Data of record (all-repack-35c01bab, admitted, `--run-dir-from-verdict`,
`rebuild-2026-11-25/RUN-file-tool-rejections.txt`):

| version | path rejected | runs | any error | runs |
|---|---|---|---|---|
| released, all 415 runs | 1089/4045 | 203/415 | 1159/4045 | 214/415 |
| released, synthetic | 1022/3492 | 190/366 | 1087/3492 | 199/366 |
| released, real-world | 67/553 | 13/49 | 72/553 | 15/49 |
| fixes, all 415 runs | 0/3365 | 0/415 | 55/3365 | 40/415 |

## See also
- [[2026-11-19-nat3-cisa-pr218-and-run-command]] - the generator entry and `vexds nat3 run`
- [[mutation-cnp]] - why CNP keeps the manifest declaration (item 4)
