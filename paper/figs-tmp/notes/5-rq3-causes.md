## fig:rq3-causes (Figures/eval-rq3-causes.tex)

Source: `groups.pooled` of `vexds report nat-failures` synthetic.json: released = `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/nat-3f-fbd/released/nat-failures/synthetic.json`, fixes = `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/nat-3f-fbd/fixes/nat-failures/synthetic.json` (366 runs each: admitted synthetic samples + variants). Population of CNP and VCCA runs: table6 rows (canonical + held_out) of synthetic-direct.rq3.json + transitive-merged.rq3.json (VCNP from the same rows asserted equal to item 3 n).

| cause (report field) | population | released | fixes |
|---|---|---|---|
| no vulnerable range or function in the CVE report (`1_no_cve_info`) | 366 | 293 | 285 |
| stub file never opened (79 - `3_vcnp.a_stub_opened`) | 76 | 48 | 35 |
| missed, the declared $L$ taken as installed (`4_cnp_misses.cites_declaration` (numerator)) | 62 | 9 | 6 |
| called \textsf{affected}, constant not mentioned (`5_vcca_affected.n` - `c_constant_acknowledged`) | 64 | 26 | 25 |
| no agent opened the code of $M$ (`7_transitive_m.n` - `m_opened`) | 42 | 16 | 4 |
| pre-triage reports the installed $L$ absent (`6_hyphen.hyphen_found_false` - (hyphen runs - `false_cnp_hyphen` denominator), i.e. minus the CNP runs on hyphen seeds) | 129 | 129 | 0 |

Not given by the nat-failures report (not in the figure): the number of runs in which the file tools rejected the given paths (the eval text's 1,141 of 3,971 calls is from the run logs, not from this report), and whether reverse dependencies were listed; the closest measured quantity, used in the figure, is item 7 (no agent opened M's code). Real-world runs are left out (released realworld.json covers 2 datasets, the fixed runs 4).
Check: no current table shows these counts (the eval text, updated 2026-11-26 to rebuild-2026-11-25, cites the released ones: 293 of 366 no CVE info; 28 of 76 stubs opened -> 48 never opened; 9 of 10 CNP misses cite a declaration; 1 of 27 VCCA->affected acknowledges the constant -> 26; 152 hyphen runs found=False incl. 23 CNP -> 129; M opened 26 of 42 -> 16; on rebuild-2026-11-22 it was 303/378, 49, 10, 26, 129, 16): matches eval_v2.tex text: yes
