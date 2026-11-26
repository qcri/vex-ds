# paper-figs-tmp: Evaluation figures (temporary scripts)

> **On this branch (2026-11-26):** the scripts that made the Evaluation figures on Overleaf, shared so co-authors can
> read and rerun them. They are temporary, not `vexds` subcommands (AGENTS.md rule waived by Jawed until they are
> ported to `vexds report`). Inputs are the build outputs (`rebuild-2026-11-25/...`, git-ignored, on the build
> machine); the absolute paths in the commands below are that machine's: point them at your copy of the data.
> `run-realworld.sh` makes the RQ2 real-world table and figure (`--part realworld`).

Temporary scripts, allowed by Jawed in place of `vexds report` subcommands until they are ported.
Standard-library Python 3 only. They only read data; they write one TikZ file each, a `figure` (the RQ1 outcomes: a `table`) (first lines: the
script and exact command) plus a notes fragment in `notes/`. `make_all.sh` runs all six and writes `numbers.md`
(every number shown, its source, and check lines against the paper's current `tables/*.tex`).

## Rerun everything

```
./make_all.sh [BUILD] [PAPER]
# default BUILD = /home/user/Documents/Vex-DS/rebuild-2026-11-22
# default PAPER = .../scratchpad/ov-eval-review (figures to PAPER/Figures, checks read PAPER/tables)
# on the new build:  ./make_all.sh /home/user/Documents/Vex-DS/rebuild-2026-11-25 <paper worktree>
```
Inputs can be overridden by env vars: `STORES` (default `BUILD/stores`), `DB` (default `BUILD/all/vexds.db`; empty: check skipped), `NUMBERS`, `RELEASED`, `FIXES`, `COMPARE` (empty: check skipped), `TAB`
(dir of the tables the check lines compare with; default `PAPER/tables`). The header of `numbers.md` records them.

**Current figures (2026-11-26, rebuild-2026-11-25), exact command:**
```
B=/home/user/Documents/Vex-DS/rebuild-2026-11-25
NUMBERS=$B/tables/paper-3f/all/numbers.json RELEASED=$B/tables/nat-3f/released FIXES=$B/tables/nat-3f/fixes \
TAB=$B/tables/paper-3f/check-tables COMPARE= \
./make_all.sh $B /tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/0dae8204-c439-44b6-85b8-fa53921880f2/scratchpad/ov-drej
```
- `paper-3f/all/numbers.json`: `vexds report paper` on the merged build plus the three seeds that have no sample
  (numexpr, PyYAML CVE-2017-18342, featurebyte), which `tables/paper/all/` lacks (see `paper-3f/RUN.txt`).
- `nat-3f/{released,fixes}`: `vexds report rq3` + `nat-failures` on the build (`nat-3f/COMMIT.txt`, `run-nat-3f.sh`).
- `TAB`: the paper no longer inputs `per-cve-synthetic`, `synth-failures` and `rq3-*`, so the checks read
  `paper-3f/check-tables/` (the paper-3f tables + `vexds report rq3-tables` on the nat-3f released JSONs).
- `COMPARE=`: `COMPARE-3way.txt` exists only for 11-22; `nat-3f/COMPARE-2way.txt` (released vs fixes, every
  cell copied from the JSONs by `nat-3f/compare_2way.py`) is the side-by-side for the new build.
- Adaptations for the store layout (2026-11-26): `fig_rq1_rejections.py` reads a rejected mutant's sample.json
  under `<seed>/D_rej/mut-<id>/` (old layout `<seed>/mut-<id>/` still read); `fig_rq3_causes.py`'s text check
  compares with the eval text's new numbers. All checks: yes.
A new build needs the same layout: `tables/paper-fresh/numbers.json` (`vexds report paper`), `tables/nat`,
`tables/nat-pretriage3-nosearch` (`vexds report rq3` JSON per part, and
`vexds report nat-failures` synthetic.json in `<dir>/nat-failures/`, released in `tables/nat-failures/`).
Check lines compare with the paper's *current* tables, so on a new build a "NO" means the tables (or text) need
regenerating, not that the figure is wrong.

## Scripts

| Script | Output | Inputs | Shows |
|---|---|---|---|
| `fig_rq1_outcomes.py --numbers N --out F [--stores S] [--notes M] [--check-table tables/per-cve-synthetic.tex]` | `Figures/eval-rq1-outcomes.tex`, `tab:rq1-outcomes` (a `table`, caption on top; was `fig:rq1-outcomes`) | numbers.json of `vexds report paper` (`seeds`, synthetic kinds: `library`, `version`, `admitted`, `forms`, `obf_kept/obf_tried/obf_planned`); `--stores`: the reason of a build with no admitted affected program = first failed check of its rejected SYNTH attempts (`fig_rq1_rejections.read_stores`, same wording as its causes; without `--stores`: numbers.json `rejection_causes`/`rejected_by`) | outcome matrix: one row per L@v (Library@version column), direct and transitive build, affected + four mutations (admitted / rejected by V / skipped / refused) + variants kept/planned; a grey band with the reason where no affected program was admitted; totals |
| `fig_rq1_rejections.py --stores S --numbers N --out F [--db all/vexds.db] [--notes M] [--check-table tables/synth-failures.tex] [--check-percve tables/per-cve-synthetic.tex]` | `Figures/eval-rq1-rejections.tex`, `fig:rq1-rejections` | the stores of the synthetic parts (`<part>/<seed>/{D,D_obf,D_rej}`; type of a D_rej entry from its `rejection.json` `rej_kind` (PR #169) or its folder name; pre-#169 refused rewrites from `<seed>/refused/`); cause of a rejected SYNTH attempt = first failed check of its stored `verdict.json` (report paper's rule + V_stat), else the earlier build's attempt via `origin.json` (listed in the notes); numbers.json `seeds` rows for the rejecting role of each rejected mutant (`<run>/<seed>/D_rej/mut-<id>/sample.json`, `provenance.disagreement`); `--db` checks the counts against `programs.store/step` | rejected candidates per rejection type (SYNTH attempt rejected by first failed check and blamed program; MUT rejected; OBF rejected; OBF refused: reversal fails / does not start); the notes give the per-type rates and the pooled r_rej |
| `fig_rq3_versions.py --released D --fixes D --out F [--notes M] [--check-table tables/rq3-utility.tex] [--compare COMPARE-3way.txt]` | `Figures/eval-rq3-versions.tex`, `fig:rq3-versions` | `<part>.rq3.json` (scopes.canonical) for synthetic-direct, transitive-merged, realworld-merged | accuracy, strict FNR, FPR, RAWR, Off with Wilson 95%, per part, two versions |
| `fig_rq3_labels.py --released D --fixes D --out F [--notes M] [--check-figure tables/rq3-verdicts.tex]` | `Figures/eval-rq3-labels.tex`, `fig:rq3-labels` | `synthetic-direct.rq3.json`, `transitive-merged.rq3.json` (canonical table6) | 100%-stacked verdict outcome per true label, two versions, synthetic builds pooled |
| `fig_rq3_causes.py --released D --fixes D [--released-failures F ...] --out F [--notes M]` | `Figures/eval-rq3-causes.tex`, `fig:rq3-causes` | nat-failures `synthetic.json` (groups.pooled) per version; CNP/VCCA run counts from the rq3 JSON | runs in which each failure cause was observed, two versions |
| `fig_rq3_robustness.py --released D --fixes D --out F [--notes M] [--check-table tables/rq3-robustness.tex] [--check-figure tables/rq3-flips.tex] [--compare COMPARE-3way.txt]` | `Figures/eval-rq3-robustness.tex`, `fig:rq3-robustness` | `paired_flips` of the three rq3 JSON (one per part) per version | paired status-flip rate with Wilson 95%, per part and per label (synthetic pooled), two versions |
| `count_vstat_fixed.py STORES` | stdout (kept in `notes/7-text-counts.txt`) | the store layout (`<part>/<seed>/{D,D_obf}/*/sample.json`, `<seed>/metrics.json`) | two text counts no `vexds report` prints: real-world admitted samples whose `provenance.admission.oracle_agreement` lacks V_stat (and the apps whose affected program lacks it), impl.tex Verifier; fixed-run reading (`fixed_run`) of each admitted synthetic affected program, eval RQ1 Programs. Run: `python3 -I count_vstat_fixed.py /home/user/Documents/Vex-DS/rebuild-2026-11-25/stores` |
| `figlib.py` | | | shared: `VERSIONS` (the versions shown, in order), version markers, colours, Wilson interval (same formula as `vexds report rq3`, asserted against its JSON) |

Style: plain TikZ (libraries already in main.tex: calc, patterns, shapes.geometric), greys plus one accent
(RGB 170,51,119; not a revision-mark colour); versions: released = black circle / black bar, fixes = grey
triangle / grey bar (fixes + search had a white square / white bar; its styles are kept, unused, in `figlib.py`).

## Versions shown (2026-11-26)

RQ3 compares two versions of the generator: **released** and **fixes** (six defects fixed, no web search).
The third run, **fixes + search** (`tables/nat-pretriage3`), is no longer shown, by Jawed's decision: its
self-hosted SearXNG backend's useful engines failed (CAPTCHA, 429, access denied), 6 of 382 runs got any
security link, so the run measured junk search, not web search (`.claude/WORKBOARD.md` item 38). A corrected
search run is planned; to show it, add it to `figlib.VERSIONS` and pass `--<key> DIR` to the RQ3 scripts in
`make_all.sh`. `COMPARE-3way.txt` still has three columns; the checks compare each shown version with its column.

## RQ1 rejections from the stores (2026-11-26, D_rej decision)

Refused faulty rewrites now go into D_rej, and rejections are reported per type (Jawed, 2026-11-26).
`fig_rq1_rejections.py` therefore takes every count from the stores (`--stores`, default `$BUILD/stores` in
`make_all.sh`) instead of numbers.json: SYNTH 28 of 57 attempts rejected (the earlier builds' metrics gave 27/55:
+ snorkel-T, rejected by V_stat in this build, a new V_stat row; + linuxfabrik-T and redshift-T, admitted with no
recorded attempt), MUT 3/109, OBF 0/231 rejected and 0/231 refused (new rows: reversal fails / does not start),
pooled r_rej 31/397. Every stored SYNTH verdict gives its cause, so no attempt needed the earlier build's cause;
the check lines confirm the 27 copied attempts have the earlier tally per cause, and the DB (`--db`) agrees.

## RQ1 outcomes as a table (2026-11-26, co-author review of Fig. 8)

`fig_rq1_outcomes.py` now writes a `table` with the caption on top, label `tab:rq1-outcomes` (eval_v2.tex refs
repointed, "Figure" -> "Table"); the first column has a header, `Library@version`, and each row is `L@v` with the
seed's pinned version (direct and transitive share it for every CVE; the script prints `v_d/v_t` if they ever
differ). The "(2017)"/"(2020)" tags of the two PyYAML rows are gone: the versions (3.13, 5.3.1) tell them apart,
and the caption points to Table `tab:seedset` for each row's CVE (no CVE column: it does not fit the text width).
The three builds with no admitted affected program keep their rows, with the reason in the grey band:
numexpr "no effect observed in all 15 attempts", PyYAML 3.13 "effect also on the fixed release", transitive
snorkel "V_stat finds no path in the consumer" (the legend says the band means "no affected program: why").
Header comments now drop the home and session prefixes, as the committed files had them.
Last run: the "Current figures" command with PAPER = `.../scratchpad/ov-fig8` (paper branch `local/fig8-table`);
there only `Figures/eval-rq1-outcomes.tex` was kept, the other five regenerated files were reverted.
The paper's own `tables/per-cve-synthetic.tex` (no longer `\input`) predates the V_stat gate: its check gives NO
only for transitive snorkel (admitted there) and the total row (28/28/30/23 vs 27/27/29/23); the
`paper-3f/check-tables` copy matches.

## Hand edits folded into the scripts (2026-11-26)

The committed figures had been edited by hand after generation; the scripts now produce those edits, so a
regeneration keeps them: `fig_rq1_rejections.py` writes \textsc{SYNTH}/\textsc{MUT}/\textsc{OBF} (heads and
caption) as in Sections 3-4; `fig_rq3_causes.py` has the caption that says what a bar and its label are;
`fig_rq3_versions.py` says "variants excluded" in the caption. With these, the RQ1 figures regenerate byte for
byte as committed at paper 4962536.

## RQ3 with featurebyte direct (2026-11-26)

RQ3's real-world part now includes the featurebyte direct seed (NAT run 2026-11-26 on
`fb-direct-2026-11-24-v2`), so it covers the same seeds as RQ2: canonical n 22 -> 23, pairs 25 -> 26; synthetic
inputs unchanged (`tables/nat-3f-fbd/COMMIT.txt`). Command (only RELEASED/FIXES and PAPER differ from the
"Current figures" block above):
```
B=/home/user/Documents/Vex-DS/rebuild-2026-11-25
NUMBERS=$B/tables/paper-3f/all/numbers.json RELEASED=$B/tables/nat-3f-fbd/released FIXES=$B/tables/nat-3f-fbd/fixes \
TAB=$B/tables/paper-3f/check-tables COMPARE= \
./make_all.sh $B /tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/0dae8204-c439-44b6-85b8-fa53921880f2/scratchpad/ov-fbd
```
Paper branch `local/fbd-rq3` (from origin/main 304e28e, local only): only `Figures/eval-rq3-versions.tex` and
`Figures/eval-rq3-robustness.tex` changed beyond their header comments and were kept (header paths shortened as
committed); the other four were reverted. `numbers.md` and `notes/` are now this run's; the previous run's
(nat-3f) are in `prev-nat-3f/`. Two checks say NO, as expected: `paper-3f/check-tables` rq3-utility and
rq3-robustness still hold the nat-3f real-world row (9/22, 3/9, Off 3/22; 12/25).

## RQ2 real-world versions of the two RQ1 figures (2026-11-26, Cathrine's request)

Both RQ1 scripts take `--part {synthetic,realworld}` (default `synthetic`). The synthetic output is byte-identical
to before (both `make_all.sh` RQ1 commands rerun before and after the change into the same paths: `.tex` and notes
`cmp`-identical; bodies also identical to `ov-fbd/Figures/eval-rq1-*.tex`). The scripts as they were are in
`prev-rq1-synthetic/`. Outputs went to a scratch folder (no paper worktree touched); exact commands:
```
H=/home/user/Documents/Vex-DS/paper-figs-tmp
B=/home/user/Documents/Vex-DS/rebuild-2026-11-25
R=$B/tables/paper-rq2-v2/all
O=/tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/0dae8204-c439-44b6-85b8-fa53921880f2/scratchpad/rq2-figs
python3 $H/fig_rq1_outcomes.py --part realworld --numbers $R/numbers.json --out $O/Figures/eval-rq2-outcomes.tex \
  --notes $O/notes/1-rq2-outcomes.md --check-table $R/per-cve-realworld.tex
python3 $H/fig_rq1_rejections.py --part realworld --stores $B/stores --add-part $B/fb-direct-2026-11-24-v2/stores/realworld-direct \
  --numbers $R/numbers.json --out $O/Figures/eval-rq2-rejections.tex \
  --notes $O/notes/2-rq2-rejections.md --check-table $R/synth-failures.tex --check-percve $R/per-cve-realworld.tex
```
(`$O/run-realworld.sh` runs both and writes `$O/numbers.md`; preview `$O/preview.pdf`.)
- `fig_rq1_outcomes.py --part realworld` -> `tab:rq2-outcomes`: one row per seed (app and build: 11 seeds, 10 apps,
  featurebyte direct and transitive), grouped by CVE in the order of `per-cve-realworld.tex`, columns CVE (library),
  app, build, then the same affected / four mutations / variants cells; App A-D from numbers.json `alias`.
  Refused forms ("--") read "not built: does not apply to the app". Reason of the no-affected row (featurebyte
  transitive: "V_spec refused the app") from numbers.json `rejection_causes`; `--stores` is refused in this mode.
  Totals per build, then all. Check: every cell and the total row against `per-cve-realworld.tex`: yes.
- `fig_rq1_rejections.py --part realworld` -> `fig:rq2-rejections`: SYNTH counts and causes from the numbers.json
  `seeds` rows (`pocs`, `failed_attempts`, `rejection_causes`; the rejected attempts of reused seeds are not in the
  stores: App B's p150 store dir holds 8 attempts of another build, docsifer's and App D's none); MUT and OBF from the
  stores `realworld-{direct,transitive,p150}` + `--add-part` (featurebyte direct). "consumer" -> "app"; no V_stat
  row, and V_stat is dropped from a rejected mutant's roles (dtale CNP: V_dyn+V_stat -> V_dyn), since V_stat never
  rejects on a real-world app. Shown: SYNTH 33/43 (direct 11/15, transitive 22/28; V_spec 1, PoC causes the effect
  itself 18, effect without the code of L 10 (app since 2026-11-26, see below), no effect 4), MUT 2/15 (V_dyn: dtale CNP, titiler VCCA), OBF 0/26
  rejected, 0 refused. Checks against `synth-failures.tex` (Real direct / Real trans.), `per-cve-realworld.tex`
  (PoC 43, 2 x marks, 26/26/46) and numbers.json `synth_failures`: yes.

## Effect without the code of L blames the consumer (2026-11-26, Table blame)

`library_reach` (the effect appeared, but not from the code of L) moved from the PoC group to the consumer group
("app" with `--part realworld`) and reads "effect appears without the code of $L$", as Table `tab:blame` (row 7),
impl.tex and `blame()` in src/vexds/build/run.py have it (Jawed: follow the table). `vexds report paper` CAUSES still
blames the PoC and says "PoC does not reach the library"; the `--check-table` checks accept that row text
(`REPORT_TEXT`). `DYN_ORDER` now follows `blame()`: poc_client before benign_handled (report paper has the reverse).
No stored verdict of either part fails both checks (RQ2 recomputed from the synth-from builds' verdicts: same 33
causes either way), so no count changed: RQ1 library_reach 0, RQ2 10 (now under the app; PoC group 18 + 4).
The RQ2 caption says "most rejected attempts are PoCs that cause the effect themselves, or runs in which the
effect appears without the code of $L$, which blames the app". Same commands as the figures' header lines
(the RQ1 one with `--out` into a scratch dir); notes and numbers.md rows updated; the scripts as they were: this file's git history.
