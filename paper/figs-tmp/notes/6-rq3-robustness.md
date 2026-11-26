## fig:rq3-robustness (Figures/eval-rq3-robustness.tex)

Source: `paired_flips` of `<part>.rq3.json` in released = `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/nat-3f-fbd/released`, fixes = `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/nat-3f-fbd/fixes`. Per part: `flip_rate.raw` (and its `wilson95`, asserted equal to ours). Per label: `per_label.<label>.n_flips` / `n_pairs`, summed over synthetic-direct and transitive-merged; Wilson interval computed here.

| row | released | fixes |
|---|---|---|
| synthetic, direct | 34/109 [0.23, 0.40] | 31/109 [0.21, 0.38] |
| synthetic, transitive | 40/122 [0.25, 0.42] | 31/122 [0.19, 0.34] |
| real-world | 13/26 [0.32, 0.68] | 6/26 [0.11, 0.42] |
| \textsf{affected} | 16/53 [0.20, 0.44] | 11/53 [0.12, 0.33] |
| \textsf{CNP} | 9/35 [0.14, 0.42] | 10/35 [0.16, 0.45] |
| \textsf{VCNP} | 18/49 [0.25, 0.51] | 17/49 [0.23, 0.49] |
| \textsf{VCNIEP} | 14/53 [0.16, 0.40] | 7/53 [0.07, 0.25] |
| \textsf{VCCA} | 17/41 [0.28, 0.57] | 17/41 [0.28, 0.57] |

Per label and build (released / fixes): affected synthetic-direct: 4/25 / 6/25; affected transitive-merged: 12/28 / 5/28; component_not_present synthetic-direct: 6/19 / 6/19; component_not_present transitive-merged: 3/16 / 4/16; vulnerable_code_not_present synthetic-direct: 9/23 / 7/23; vulnerable_code_not_present transitive-merged: 9/26 / 10/26; vulnerable_code_not_in_execute_path synthetic-direct: 6/25 / 4/25; vulnerable_code_not_in_execute_path transitive-merged: 8/28 / 3/28; vulnerable_code_cannot_be_controlled_by_adversary synthetic-direct: 9/17 / 8/17; vulnerable_code_cannot_be_controlled_by_adversary transitive-merged: 8/24 / 9/24

Check (released, per part, against `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/paper-3f/check-tables/rq3-robustness.tex`): matches tables/rq3-robustness.tex: NO: Real-world: 13/26 [0.32,0.68] vs `25`, `$12/25$ {\scriptsize[0.30,0.67]}`
Check (released, status flips per label and build, against `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/paper-3f/check-tables/rq3-flips.tex`; the figure pools the two builds): matches tables/rq3-flips.tex: yes
