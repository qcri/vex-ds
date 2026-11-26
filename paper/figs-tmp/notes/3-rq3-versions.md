## fig:rq3-versions (Figures/eval-rq3-versions.tex)

Source: `scopes.canonical` of `<part>.rq3.json` in released = `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/nat-3f-fbd/released`, fixes = `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/nat-3f-fbd/fixes`. Off = `n_off_out_of_vocab`/`n`, its Wilson interval computed here (same formula as the report; the report's own intervals for the other metrics are asserted equal to it).

| part | metric | released | fixes |
|---|---|---|---|
| synthetic, direct (n=68) | acc | 44/68 [0.53, 0.75] | 49/68 [0.60, 0.81] |
| synthetic, direct (n=68) | FNR | 4/15 [0.11, 0.52] | 3/15 [0.07, 0.45] |
| synthetic, direct (n=68) | FPR | 16/53 [0.20, 0.44] | 12/53 [0.13, 0.36] |
| synthetic, direct (n=68) | RAWR | 5/33 [0.07, 0.31] | 5/37 [0.06, 0.28] |
| synthetic, direct (n=68) | Off | 6/68 [0.04, 0.18] | 7/68 [0.05, 0.20] |
| synthetic, transitive (n=67) | acc | 45/67 [0.55, 0.77] | 50/67 [0.63, 0.84] |
| synthetic, transitive (n=67) | FNR | 5/14 [0.16, 0.61] | 2/14 [0.04, 0.40] |
| synthetic, transitive (n=67) | FPR | 16/53 [0.20, 0.44] | 13/53 [0.15, 0.38] |
| synthetic, transitive (n=67) | RAWR | 11/36 [0.18, 0.47] | 8/38 [0.11, 0.36] |
| synthetic, transitive (n=67) | Off | 4/67 [0.02, 0.14] | 2/67 [0.01, 0.10] |
| real-world (n=23) | acc | 9/23 [0.22, 0.59] | 10/23 [0.26, 0.63] |
| real-world (n=23) | FNR | 4/10 [0.17, 0.69] | 1/10 [0.02, 0.40] |
| real-world (n=23) | FPR | 8/13 [0.36, 0.82] | 9/13 [0.42, 0.87] |
| real-world (n=23) | RAWR | 0/3 [0.00, 0.56] | 0/1 [0.00, 0.79] |
| real-world (n=23) | Off | 4/23 [0.07, 0.37] | 4/23 [0.07, 0.37] |

Check (released: counts and Wilson intervals against `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/paper-3f/check-tables/rq3-utility.tex`; Off has no interval there): matches tables/rq3-utility.tex: NO: realworld-merged status_accuracy: 9/23 vs table $9/22$; realworld-merged status_accuracy: [0.22,0.59] vs table {\scriptsize[0.23,0.61]}; realworld-merged fnr: 4/10 vs table $3/9$; realworld-merged fnr: [0.17,0.69] vs table {\scriptsize[0.12,0.65]}; realworld-merged off: 4/23 vs table $3/22$
