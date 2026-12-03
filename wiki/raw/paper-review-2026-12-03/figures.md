# Review: figures and tables (role: figures), paper @ a7925eb

## 1. Summary

I rendered every page that holds a float (34 pages, 130 dpi, plus 250–300 dpi crops) and recomputed every total I could from the marks. The set holds up well. Every count in Tables 10, 11 and 15 adds up. Every bar in Figs 8–11 sums to its n. Every Fig 12 point I checked (50 of 60) matches Table 24, and Fig 13's sums (1.02 / 0.94 / 0.60 / 0.40) match the text. The schematics (Figs 1, 2, 4, 5, 6) share one TikZ vocabulary. The data figures (8–14) all come from one generator and use the `palette.tex` roles consistently. There are no overfull boxes. Every caption except one ends with a period, and tables put the caption above, figures below.

The problems are captions that disagree with their float, check names that change from one float to the next, a few unreadable 5 pt labels, and two pairs of floats that repeat each other.

Top 5 findings:
1. **Table 7's caption cannot be right.** It says "20 seeds (Table 3's direct seeds, Table 12's apps)", but those two sets hold 17 + 11 = 28 seeds over 20 CVEs. The table and the text use a 20-seed, 16-CVE subset (#12).
2. **Fig 8's caption says "named and ordered as there" (Table 21), and the order is wrong.** The figure groups the checks by the program they blame (order 1,2,3,6,7,0,4,5,8). Check names also change across Fig 8, Fig 9, the grey bands of Tables 11/15 and Table 21. "hard mode" is never defined (#21–#23).
3. **Table 25 shows a red `[TBD: not run]` in the SCARVA row.** The same row also shows ✓ for all four criteria, which contradicts the table's own rule that the first failed criterion is why RQ3 does not run a tool (#35).
4. **Two captions point to the wrong thing.** Table 11's caption cites Table 3 for each library's CVE, but only Table 19 gives CVE IDs (#18). Table 10's caption promises "the rejection rate of each rejection type", which only Fig 8 gives (#17).
5. **Some text is too small, and two scales don't match.**
   - Figs 3, 10 and 11 use `\tiny` (≈5 pt) text, including white digits on the dotted RAWR fill in Fig 10.
   - In Table 4, `\smalltt` makes the Option column larger than the table body.
   - In Table 16, the k/n columns are centred and the intervals are 0–1 proportions, while every figure uses %.
   - Figs 8 and 9 put tick 25 and tick 20 at the same x position, so equal bar lengths mean different counts.

### Float inventory: placement (page of first reference vs page of the float)

| Float | first ref p. | float p. | note |
|---|---|---|---|
| Tab 1 | 4 | 3 | numbered 1, but Tab 2 is cited first (p3) (#1) |
| Tab 2 | 3 | 4 | ok |
| Fig 1 / Fig 2 | 4 / 5 | 5 / 5 | ok |
| Fig 3 | 2 (intro), 7 (§3.2), 8 (§3.3 walk-through) | 9 | lands after the paragraph that walks through it (#5) |
| Tab 3 / 4 / 5 | 13 / 14 / 16 | 14 / 14 / 16 | ok |
| Tab 6 / 7 / 8 | 18 / 18 / 19 | 19 / 19 / 20 | ok |
| Fig 4 / 5 / 6 | 20 / 22 / 24 | 21 / 23 / 23 | ok (Fig 6 lands one page *before* its first ref) |
| Tab 9 | 6 (forward ref in §3.1), 24 | 25 | ok: main use p24 |
| Fig 7 | 25 | 26 | ok |
| Tab 10 / 11 / Fig 8 | 29 / 29 / 30 | 29 / 30 / 31 | ok |
| Tab 12 / 13 | 33 / 35 | 34 / 35 | ok |
| Tab 14 / 15 / Fig 9 | 34 (Tab 12 caption), main use 39 / 37 / 37 | 38 / 38 / 39 | ok, all stay in §5.2 (FloatBarrier works) |
| Tab 16 | 28 (eval intro), main use 42 | 43 | ok |
| Fig 10 / 11 / 12 / 13 / 14 | 44 / 45 / 48 / 49 / 51 | 44 / 46 / 49 / 50 / 51 | ok |
| Tab 17–25, Fig 15 (appendix) | — | 60–71 | all in their own appendix section; Tab 22 (App. G) sits at the top of a page of App. H, harmless |

## 2. Findings (paper order)

| # | page | file:line | current text (short quote) | problem | proposed text / fix | severity | evidence |
|---|---|---|---|---|---|---|---|
| 1 | 3–4 | background.tex:57, :64 | "Table~\ref{tab:cdx-cisa} lists the values that do not" (p3) … "Table~\ref{tab:vex-standards} summarizes the three formats" (p4) | Table 2 is cited before Table 1, and Table 1's float (top of p3) comes before both citations. A reader meets "Table 2" first. | Cite Table 1 at the first mention of the formats. Change "OpenVEX [22] and the OASIS CSAF VEX profile [21] adopt this CISA vocabulary directly" to "OpenVEX [22] and the OASIS CSAF VEX profile [21] adopt this CISA vocabulary directly (Table 1)". | style | p3, p4 renders |
| 2 | 4 / 60 | background.tex:75, :90–93; appendix.tex (Tab 17 Kind column) | Table 2 Kind: "split", "merged", "none"; Table 17 Kind: "1:1", "n:1", "1:n", "none" | The same notion has two vocabularies in two tables that point to each other. | Use one vocabulary. In Table 2, replace "split" with "1:n" and "merged" with "n:1", and in the caption change "*Split*: one CycloneDX value has several CISA readings; *merged*: several CycloneDX values share one CISA value" to "*1:n*: one CycloneDX value has several CISA readings; *n:1*: several CycloneDX values share one CISA value". | minor | p4 vs p60 |
| 3 | 5, 21, 23 | main.tex:54; Figures/pipeline-figure.tex:45 | `\Drej` = `\mathcal{D}_{\mathit{rej}}` vs `\mathcal{D}_{\mathrm{OBF}}` | Two store subscripts sit side by side in Figs 1, 2, 4, 5, 6: *rej* is italic, OBF is upright. | `\newcommand{\Drej}{\mathcal{D}_{\mathrm{rej}}}` | style | p5 crop |
| 4 | 5 / 21 | Figures/pipeline-figure.tex; Figures/impl-synth-figure.tex | Fig 1 seed box "CVE, L@v"; Fig 4 seed box "CVE c, L@v" | The same input node is labelled two ways in two figures. | Use "CVE $c$, $L@v$" in Fig 1 too. | style | p5, p21 crops |
| 5 | 9 | formalization.tex:311 (`\input{Figures/labels-figure}`), refs at :279, :293 | "Figure~\ref{fig:labels} draws, on the left, the chain…" | `figure*[t]` is input after the paragraph that walks through it (p8), so it floats to the top of p9 and the reader turns the page back and forth. | Move `\input{Figures/labels-figure}` to just before `\subsubsection{Mutation ($\textsc{MUT}$)}` (formalization.tex:273) so it lands on top of p8. | minor | first-ref table above |
| 6 | 9 | Figures/labels-figure.tex:100 | lane subtitles `{\tiny\nm}` (e.g. "vulnerable_code_not_in_execute_path") | ≈5 pt text, below the 7 pt of the rest of the figure and far below the 9 pt caption. It is the only place the figure gives the full CISA names. | Change `\tiny` to `\scriptsize`. The names already wrap at `\_`. | minor | p9 crop at 250 dpi |
| 7 | 9 | Figures/labels-figure.tex:150, :156–157 | VCNIEP note "`if False:` around each call of $\capi$ (or $M.f$)"; VCCA bypass `++(-0.22,0)` with its ✗ | The VCCA "link broken" ✗ sits on the lane divider, right after the VCNIEP note. It reads as part of the VCNIEP lane. | Wrap the VCNIEP note to 2 lines with `text width=1.6cm` ("`if False:` around each \\ call of $\capi$ (or $M.f$)"), and pull the VCCA bypass inside its lane (`++(-0.12,0)`). | minor | p9 crop |
| 8 | 14 | tables/seed-set.tex:23; tables/seed-list.tex:29 | Table 3: "template injection (94, 1336) … banks, flask-reuploaded"; Table 19: flask-reuploaded "22, 1336" | The CWE list of the Kind row omits CWE-22, which Table 19 gives for flask-reuploaded. Also "pyyaml" in the table vs "PyYAML" in the caption. | "template injection (22, 94, 1336)", and one spelling, `PyYAML`, in Tables 3, 11, 19. | minor | p14 vs p61 |
| 9 | 14 | impl.tex:132–141 (via main.tex:41–45) | `\smalltt{--resolve}` in a `\footnotesize` table | `\smalltt` sets an absolute `\small`, so the Option column (9 pt) is larger than the Module column and the body (8 pt). The size jump is visible at 250 dpi. Table 4 is the only float with this problem. | In this table, write `\texttt{-{}-resolve}` etc. Or make `\smalltt` relative: drop `\small` when `\f@size` ≤ 9. | minor | p14 crop |
| 10 | 16 | impl.tex:244–256 | Table 5 weights +4, +4, +3, +1, +6, +2, −5, −4, −8 | The rows are in no order, so the strongest signals (+6, −8) are hard to find. | Sort by weight: +6, +4, +4, +3, +2, +1, −4, −5, −8. | style | p16 |
| 11 | 19 / 35 | impl.tex:513; eval_v2.tex:626 | headers "**seeds** **CVEs**" (Tab 7), "**found** **maintained** **pinned** **vulnerable**" (Tab 13) | Lower-case headers. Every other table capitalises its header cells (e.g. "Field / Agrees", "Library (search)" in the same row). | "Seeds, CVEs"; "Found, Maintained, Pinned, Vulnerable". | style | p19, p35 |
| 12 | 19 | impl.tex:509 | "Proposed vulnerable functions against the hand-filled lists of 20 seeds (Table 3's direct seeds, Table 12's apps), 2026-11-22." | Table 3 has 17 CVEs, each with a direct seed; Table 12/15 have 11 seeds. That is 28 seeds over 20 CVEs, not 20 seeds. The table's "CVEs" column says /16, and the text says "the 20 seeds that have one … cover 16 CVEs". | "Proposed vulnerable functions against the hand-filled lists of the 20 seeds that have one (synthetic direct seeds and real-world seeds, 16 CVEs), 2026-11-22." | fix | Table 3 (p14), Table 15 caption "11 seeds of 10 apps" (p38), impl.tex:465 comment "(27 seeds; 20 with a hand-filled list)", text p18 |
| 13 | 20 | impl.tex:587 | "…and the expected output of the consumer-generation prompt" | The only caption without a closing period (all 40 checked in main.aux). | add "." | style | main.aux |
| 14 | 23 | Figures/impl-mut-figure.tex, impl-obf-figure.tex | Figs 5 and 6 stacked on one page | The two figures have different widths. Their *V* boxes are not aligned. The 𝒟 store in Fig 5 is wide (2 lines), but 𝒟_OBF in Fig 6 is narrow and wraps to 3 lines ("𝒟_OBF / parent's / label"). | Give both `sink` styles the same `minimum width` (2.1 cm) and shift Fig 6 so its *V* column lines up under Fig 5's. Or merge them into one figure with two rows. | style | p23 crops |
| 15 | 25 | impl.tex:895–905 | Table 9 columns V_spec, V_stat, attack, harmless | All four columns are ✓ in every row. The table's information is in "fixed" and "Containers". Also, the harmless run is conditional (caption), but the ✓ marks show it as unconditional. | Keep columns Candidate / fixed-version run / Containers. Move the rest into the caption: "V_spec, V_stat and the attack run apply to every candidate; the harmless run follows a passing attack run." | style | p25 |
| 16 | 26 | Figures/vdyn-probes-figure.tex:46 | `\textbf{$V_{\text{dyn}}$}` | `\text` inherits bold, so "dyn" is bold here and nowhere else (Figs 4–6, text). | `$V_{\text{dyn}}$` without `\textbf`, or `{\boldmath$V$}$_{\mathrm{dyn}}$`. | style | p26 crop |
| 17 | 29 | eval_v2.tex:187–189 | "the admission rate $Y$, and the rejection rate of each rejection type" | Table 10 has one Rejected (r) column per stage, not per type; the per-type split is Fig 8. Also mixed notation in one table: "7 of 116" vs "29/57". | "…candidates submitted to $V$, the admission rate $Y$, and the rejection rate $r$ of each stage (Figure 8 splits it by the check that failed); the last row pools the stages." Write "7/116", "39/270". | minor | p29 |
| 18 | 30 | Figures/eval-rq1-outcomes.tex:5 | "one row per pinned library $L@v$ (Table~\ref{tab:seedset} gives its CVE)" | Table 3 lists libraries per class, with no CVE IDs. Table 19 is the one that gives them. | "(Table~\ref{tab:seed-list} gives its CVE)" | fix | p14 (Table 3 has no CVE column) vs p61 |
| 19 | 30, 38 | Figures/eval-rq1-outcomes.tex, eval-rq2-outcomes.tex | Tables 11, 15 drawn in TikZ, `\sffamily\scriptsize` | These two tables are sans 7 pt. All 23 other tables are serif booktabs. Version notation also varies: "pyyaml@5.3.1" (Tab 11), "pyyaml 5.3.1" (Tab 19), "PyYAML 5.3.1" (Fig 2), header "$L$ @ $v$" (Tab 12, eval_v2.tex:519). | Keep TikZ, but set `font=\rmfamily\footnotesize` for body text and keep sans only for the symbols. Use one notation everywhere, e.g. "`PyYAML` 5.3.1", header "$L@v$". | style | p30, p34, p38, p61 |
| 20 | 30 | Figures/eval-rq1-outcomes.tex:116, :187 | grey bands "no effect observed in all 15 attempts", "$V_{\text{stat}}$ finds no path in the consumer" | The caption says the band gives "the first failed check of its rejected SYNTH attempts (Figure 8)". Fig 8 calls these checks "no effect" and "no path (hard mode)". | Use the Fig 8 / Table 21 names: "no effect, in all 15 attempts"; "no path, V_stat (all attempts)". See #21 for "hard mode". | minor | p30 vs p31 |
| 21 | 31, 66 | Figures/eval-rq1-rejections.tex (row "no path (hard mode)"); appendix.tex Table 21 row 2 | "no path (hard mode)" | "hard mode" appears only in Fig 8 and Table 21 and is never defined in the text (grep on the PDF text finds 2 hits, both in floats). | "no path ($V_{\text{stat}}$)", or define the term in Table 21's caption. | minor | `grep -n "hard mode"` on pdftotext output: lines 1528, 3316 only |
| 22 | 31 | Figures/eval-rq1-rejections.tex:71 | "The checks are those of Table~\ref{tab:blame}, named and ordered as there" | Fig 8 lists the checks in Table 21's order 1,2,3,6,7,0,4,5,8 (grouped by consumer / PoC / seed), not 0–8. | "The checks are those of Table~\ref{tab:blame}, named as there and grouped by the program they blame, plus the seed's fixed-version run; …" | fix | p31 vs p66 |
| 23 | 31, 39 | Figures/eval-rq1-rejections.tex:25 vs eval-rq2-rejections.tex:21; :32, :35 | Fig 8 tick "25" and Fig 9 tick "20" both at x = 11.8; Fig 9 rows "no effect observed", "PoC causes the effect itself, not through the app" | **Two figures with the same layout but different scales.** A 14-attempt bar is longer in Fig 9 than it would be in Fig 8. The same checks also carry different names in the two figures ("no effect" / "no effect observed", "PoC acted itself" / "PoC causes the effect itself…", "harmless input not handled" / "app fails on a harmless input"). 9 of Fig 8's 14 rows and 6 of Fig 9's 10 rows are 0. Fig 8's group headers also repeat Table 10. | Merge Figs 8 and 9 into one figure: shared check rows named as in Table 21, two bar columns (synthetic / real-world) on one 0–25 axis, and the all-zero checks in a one-line note under the bars. Then Table 10 can drop its Rejected column. | minor | p31, p39, source ticks |
| 24 | 31, 39 | Figures/eval-rq1-rejections.tex:56; eval-rq2-rejections.tex:43 | "$V_{\text{dyn}}$ rejects the mutant (all \textsf{CNP}, \textsf{VCCA})" | Reads as "all CNP and VCCA mutants". Table 15 shows 1 CNP (dtale) + 1 VCCA (titiler-multidim). | Fig 9: "(1 CNP, 1 VCCA)"; Fig 8: "(3 VCCA)". | minor | Table 15 marks p38 |
| 25 | 34 | eval_v2.tex:503–530 | Table 12 shows featurebyte once (Depth 1) | The text (p29) and Table 15 count 11 seeds, 4 direct and 7 transitive. Table 12 has 4 depth-1 and 6 depth-2 rows. featurebyte's refused transitive route is missing without notice. The apps are also ordered by depth here but by CVE in Table 15. | Add to the caption: "featurebyte's second, transitive route (Table 15) is refused by $V_{\text{spec}}$ and not listed." Order Table 12's rows as in Table 15. | minor | p29, p34, p38 |
| 26 | 43 | tables/rq3-results.tex:10, :16ff (generator table_rq3_results.py) | `{@{}l cc cc ccc@{}}`; "$55/81$ {\scriptsize[0.57,0.77]}" | The k/n columns are centred, so 9/29 and 55/81 do not line up. The intervals are 0–1 proportions in ≈7 pt, while Figs 10–14 show the same quantities on % axes. Fig 12 plots every interval and Table 24 lists them all. | Right-align (`r`), drop the intervals from Table 16 (say "intervals: Figure 12, Table 24"), and keep k/n only. If kept, print them in %: "55/81 [57–77]". | minor | p43, p49, p70 |
| 27 | 44 | Figures/eval-rq3-labels.tex:25–147 | in-bar counts `font=\sffamily\tiny\bfseries`, white on `vexOutRawr` dots | ≈5 pt digits. On the dotted RAWR segments ("10", "12", "3" in VCNP/VCCA) the white digits blur into the dot pattern even at 300 dpi. | Use `\scriptsize`, and give RAWR counts black text with `fill=white, inner sep=0.5pt` (as the Off counts already have). | minor | p44 crop at 300 dpi |
| 28 | 46 | Figures/eval-rq3-causes.tex:24–106 | bar labels `font=\sffamily\tiny` ("293", "285", …) | ≈5 pt. Fig 8/9 bar labels are `\scriptsize`. | `\scriptsize`, as in Figs 8/9. | minor | p46 |
| 29 | 49 | Figures/eval-rq3-versions.tex | Fig 12 per-part points | Fig 12 plots exactly Table 24's per-part numbers. I checked 50 of the 60 points against Table 24 (all but OWASP's transitive row), e.g. blueprint direct status 29/41 → 32/41, OWASP real-world Off 10/16 → 0/16. Table 16 repeats the pooled part with intervals. The text needs one carrier. | Keep Fig 12 (main) + Table 24 (appendix). Make Table 16 the compact k/n table of #26, or fold its constant-answer columns into Fig 12 as grey tick marks and drop Table 16. | style | p43, p49, p70 |
| 30 | 49–51 | Figures/eval-rq3-robustness.tex:18–21 | Fig 14 ticks 0, 20, 40, 60, 80, 100 % | Figs 10, 11 tick at 25 % steps, and Figs 12, 13 grid at 25 %. Fig 14 alone uses 20 % steps. | 0, 25, 50, 75, 100 % (generator `share_tick`, same scale as Figs 10–13). | style | p44, p46, p49, p51 |
| 31 | 50 | Figures/eval-rq3-tradeoff.tex | real-world panel, blueprint released → fixes arrow | The arrow runs exactly along the point's own vertical Wilson whisker (FPR 2/6 in both versions), so it is hard to see. | Draw whiskers in `vexRule` at 0.4 pt and the arrows in `vexInk` at 0.9 pt, or shift whiskers 0.5 mm off the arrow. | style | p50 |
| 32 | 30, 38, 49–51 | palette.tex (vexAccent comment) | magenta = "rejected by $V$" (Tables 11, 15) and = "OWASP's tool" (Figs 12–14) | One colour carries two meanings within a few pages. A reader coming from Table 11 can read Fig 12's magenta OWASP points as "rejected". | Give the reject cross `vexOutWrong` (already "wrong" in Fig 10) or `vexInk`, and keep `vexAccent` for OWASP only. | style | palette.tex lines "vexAccent … OWASP's tool, and a 'rejected' mark" |
| 33 | 60 | appendix.tex:51 | "(none) & & \textsf{CNP} & none & Expressible only through the false_positive state or a loose reading of code_not_present." | Table 17's own rows map code_not_present → "VCNP or CNP" (1:n) and false_positive → "not_affected with CNP or VCNP". A "none" row for CNP contradicts them. Table 2 has no such row. | Delete the row, or change Kind to "1:n only" with the reason "No CycloneDX value means CNP alone; CNP is one reading of code_not_present and of false_positive (rows above)." | minor | p60, p4 |
| 34 | 61 | Figures/walkthrough-figure.tex | Fig 2 seed box "CVE-2020-14343 (CWE-502)" | Table 19 gives "20, 502" for this CVE. | "(CWE-20, -502)", or keep 502 and say "main CWE" nowhere else. Trivial. | style | p5 vs p61 |
| 35 | 71 | appendix.tex:433 and the SCARVA row | caption "…against the selection criteria of Appendix~\ref{app:vex-tools}."; row "SCARVA [2] **[TBD: not run]**" with ✓ ✓ ✓ ✓ | (a) The table is in Appendix J, and the criteria are defined in §5.3.1 (the text on p69 says "selection criteria of §5.3.1"). (b) A red TBD in a float. The all-✓ row contradicts the rule stated for the table: "the first criterion a tool fails is the reason RQ3 does not run it". | (a) "Surveyed VEX-generation tools against the selection criteria C1–C4 of §5.3.1." (b) Run SCARVA, or give the reason in the table: "SCARVA [2]‡" with the footnote "‡ meets C1–C4; not run in RQ3 (scope limited to two tools, Appendix J)". | fix | p69, p71 |

Checked and found correct (no finding):
- Table 10: every row adds up.
- Table 11: every column total (15/17, 13/13, 14/14, 15/15, 11/12, 109/136; 14/15, 14/14, 13/13, 14/14, 12/14, 122/134; footer 116/109/106, 270/231/231).
- Table 15: every column total and the footer (40/15/13, 46/26/26), plus the text's 13 / 14 / 11 (8 CNP + 3 VCCA) split.
- Fig 8: 28 = 1+3+23+1. Fig 9: 33 = 1+18+14.
- Fig 10: all 18 bars sum to n. The text's 23/29, 22/27, 7/23, 1/27, RAWR 16/69 and FPR 32/106 come straight from the bars.
- Fig 11: every before/after number quoted in its caption and on p46–49.
- Table 16: every cell agrees with Fig 10 and with Table 24's pooled rows (= direct + transitive).
- Fig 13: all eight points and the sums 1.02 / 0.94 / 0.60 / 0.40.
- Fig 14: the per-label rates quoted on p51 (16/53, 14/53, 17/41; 19 vs 22 of 67, 28 vs 30 of 80).
- Table 14: real-world LoC median 2,692 = median of Table 12's LoC column.
- Placement: all floats are referenced. None is pushed into another section; the §5.2 FloatBarrier works.

## 3. Art direction verdict

The figures read as two coherent families plus two outliers.

**Schematics (Figs 1, 2, 4, 5, 6).** One shared TikZ style: white rounded stage boxes, the grey bold-bordered *V*, bold-framed stores, and a dashed 𝒟_rej. It is clean, greyscale-safe and consistent.

**Data figures (Figs 8–14).** One generator and one palette. Colour carries one variable per figure: version as shade, tool as hue, outcome as grey vs salmon. Patterns and shapes back up every colour pair, so the set survives greyscale and CVD. Fonts are 7 pt sans throughout, against 9 pt sans captions. That is acceptable for ACM, except where it drops to 5 pt.

**Outliers.**
- Fig 3 and Fig 7 have their own idioms (lane chart; small-caps zone labels with letter badges). Both are justified by their content.
- Tables 11 and 15 are sans TikZ "tables" among 23 serif booktabs tables.

**What breaks coherence.** Small divergences that a reader notices across pages:
- check names that change between Figs 8, 9, Tables 11, 15 and 21;
- two count scales for twin Figs 8/9;
- three tick spacings on % axes;
- intervals as proportions in tables but % in figures;
- magenta meaning both "rejected" and "OWASP";
- `\tiny` labels in Figs 3, 10, 11.

**The three changes that would improve the set most:**
1. **Name each check once.** Take Table 21's names, define or drop "hard mode", and use those names verbatim in Fig 8, Fig 9 and the grey bands of Tables 11/15. Merge Figs 8 and 9 into one two-column figure on a shared 0–25 axis, and fix Fig 8's "ordered as there".
2. **One number format.** Show shares in % everywhere (or proportions everywhere), with 25 % ticks on every share axis. Drop the intervals from Table 16 (Fig 12 and Table 24 carry them) and right-align its k/n.
3. **Nothing below 7 pt, one meaning per colour.** Replace every `\tiny` (Fig 3 subtitles, Fig 10 in-bar counts with white halos on the dotted RAWR fill, Fig 11 bar labels) with `\scriptsize`. Fix Table 4's `\smalltt` size. Move the "rejected" cross off `vexAccent` so magenta means only OWASP's tool.

## 4. Outside my role

- Table 10 footer: "SYNTH cost: $2.40 in total, median $0.05 per seed" for 57 claude-opus-4-6 attempts over 30 builds looks low for that model. Worth one check against the run's cost log (unverified).
- Table 13: pyarrow "vulnerable 1" against 4 pyarrow apps in Table 12. The caption explains it (Step 3 finds past commits), but the body text never says so; a reader of the funnel alone will be puzzled.
- Table 25 SCARVA / hve-core: the red TBD paragraphs on p71 are open decisions for the authors (scope of RQ3), not a layout issue.
