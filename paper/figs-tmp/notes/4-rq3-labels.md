## fig:rq3-labels (Figures/eval-rq3-labels.tex)

Source: `scopes.canonical.table6.cells` of `synthetic-direct.rq3.json` + `transitive-merged.rq3.json` in released = `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/nat-3f-fbd/released`, fixes = `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/nat-3f-fbd/fixes`. Categories: correct = emitted label equals the truth; RAWR = truth not_affected, emitted another not_affected justification; wrong status = truth affected emitted not_affected (any justification), or truth not_affected emitted affected; Off = column Off. Shown: direct + transitive pooled (per build in brackets).

| label | version | correct | RAWR | wrong status | Off | n | (direct; transitive) |
|---|---|---|---|---|---|---|---|
| affected | released | 20 | 0 | 4 | 5 | 29 | 11/0/2/2/15; 9/0/2/3/14 |
| affected | fixes | 24 | 0 | 2 | 3 | 29 | 12/0/0/3/15; 12/0/2/0/14 |
| component_not_present | released | 22 | 1 | 4 | 0 | 27 | 9/1/3/0/13; 13/0/1/0/14 |
| component_not_present | fixes | 23 | 0 | 0 | 4 | 27 | 11/0/0/2/13; 12/0/0/2/14 |
| vulnerable_code_not_present | released | 1 | 10 | 13 | 3 | 27 | 1/4/7/2/14; 0/6/6/1/13 |
| vulnerable_code_not_present | fixes | 1 | 12 | 13 | 1 | 27 | 1/5/7/1/14; 0/7/6/0/13 |
| vulnerable_code_not_in_execute_path | released | 23 | 2 | 4 | 0 | 29 | 13/0/2/0/15; 10/2/2/0/14 |
| vulnerable_code_not_in_execute_path | fixes | 27 | 0 | 1 | 1 | 29 | 14/0/0/1/15; 13/0/1/0/14 |
| vulnerable_code_cannot_be_controlled_by_adversary | released | 7 | 3 | 11 | 2 | 23 | 5/0/4/2/11; 2/3/7/0/12 |
| vulnerable_code_cannot_be_controlled_by_adversary | fixes | 11 | 1 | 11 | 0 | 23 | 6/0/5/0/11; 5/1/6/0/12 |

Check (released, per build and label, every segment and n, against `/home/user/Documents/Vex-DS/rebuild-2026-11-25/tables/paper-3f/check-tables/rq3-verdicts.tex`): matches tables/rq3-verdicts.tex: yes
