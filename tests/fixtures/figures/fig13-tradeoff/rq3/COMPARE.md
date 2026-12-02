# hand-made COMPARE.md for the fig13-tradeoff unit test (layout of owasp-run tables/COMPARE.md)

### synthetic-direct

| tool | scope | n | strict FNR | lenient FNR | FPR | Off |
|---|---|---|---|---|---|---|
| NAT released | canonical | 9 | 1/4 | 0/4 | 2/5 | 0 |
| NAT released | held_out | 18 | 0/8 | 0/8 | 0/10 | 0 |
| NAT fixes | canonical | 9 | 0/4 | 0/4 | 1/5 | 0 |
| NAT fixes | held_out | 18 | 0/8 | 0/8 | 0/10 | 0 |
| OWASP shipped | canonical | 9 | 3/4 | 0/4 | 1/5 | 0 |
| OWASP shipped | held_out | 18 | 0/8 | 0/8 | 0/10 | 0 |
| OWASP patched | canonical | 9 | 1/4 | 0/4 | 4/5 | 0 |
| OWASP patched | held_out | 18 | 0/8 | 0/8 | 0/10 | 0 |

### transitive-merged

| tool | scope | n | strict FNR | lenient FNR | FPR | Off |
|---|---|---|---|---|---|---|
| NAT released | canonical | 7 | 2/3 | 0/3 | 1/4 | 0 |
| NAT released | held_out | 14 | 0/6 | 0/6 | 0/8 | 0 |
| NAT fixes | canonical | 7 | 1/3 | 0/3 | 1/4 | 0 |
| NAT fixes | held_out | 14 | 0/6 | 0/6 | 0/8 | 0 |
| OWASP shipped | canonical | 7 | 2/3 | 0/3 | 0/4 | 0 |
| OWASP shipped | held_out | 14 | 0/6 | 0/6 | 0/8 | 0 |
| OWASP patched | canonical | 7 | 1/3 | 0/3 | 3/4 | 0 |
| OWASP patched | held_out | 14 | 0/6 | 0/6 | 0/8 | 0 |

### realworld-merged

| tool | scope | n | strict FNR | lenient FNR | FPR | Off |
|---|---|---|---|---|---|---|
| NAT released | canonical | 5 | 1/2 | 0/2 | 1/3 | 0 |
| NAT released | held_out | 10 | 0/4 | 0/4 | 0/6 | 0 |
| NAT fixes | canonical | 5 | 0/2 | 0/2 | 1/3 | 0 |
| NAT fixes | held_out | 10 | 0/4 | 0/4 | 0/6 | 0 |
| OWASP shipped | canonical | 5 | 2/2 | 0/2 | 0/3 | 0 |
| OWASP shipped | held_out | 10 | 0/4 | 0/4 | 0/6 | 0 |
| OWASP patched | canonical | 5 | 1/2 | 0/2 | 2/3 | 0 |
| OWASP patched | held_out | 10 | 0/4 | 0/4 | 0/6 | 0 |
