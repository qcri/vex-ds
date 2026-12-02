# hand-made COMPARE.md for the fig12-versions unit test (layout of the OWASP run's COMPARE.md)

### synthetic-direct

| tool | scope | n | status acc | status+just | strict FNR | lenient FNR | FPR | Off | coverage | rule fallback |
|---|---|---|---|---|---|---|---|---|---|---|
| NAT released | canonical | 7 | 4/7 | 0/7 | 1/4 | 0/0 | 1/3 | 1 | 6/7 | - |
| NAT released | held_out | 9 | 1/9 | 1/9 | 1/2 | 0/1 | 1/7 | 0 | 9/9 | - |
| NAT fixes | canonical | 7 | 6/7 | 0/7 | 0/4 | 0/0 | 1/3 | 0 | 7/7 | - |
| NAT fixes | held_out | 9 | 1/9 | 1/9 | 1/2 | 0/1 | 1/7 | 0 | 9/9 | - |
| OWASP shipped | canonical | 7 | 3/7 | 0/7 | 2/4 | 0/0 | 1/3 | 1 | 6/7 | - |
| OWASP shipped | held_out | 9 | 1/9 | 1/9 | 1/2 | 0/1 | 1/7 | 0 | 9/9 | - |
| OWASP patched | canonical | 7 | 2/7 | 0/7 | 1/4 | 0/0 | 3/3 | 1 | 6/7 | - |
| OWASP patched | held_out | 9 | 1/9 | 1/9 | 1/2 | 0/1 | 1/7 | 0 | 9/9 | - |

| tool | pairs | flips | masking | false alarm |
|---|---|---|---|---|
| NAT released | 3 | 1/3 | 0 | 0 |

### transitive-merged

| tool | scope | n | status acc | status+just | strict FNR | lenient FNR | FPR | Off | coverage | rule fallback |
|---|---|---|---|---|---|---|---|---|---|---|
| NAT released | canonical | 6 | 3/6 | 0/6 | 2/4 | 0/0 | 0/2 | 0 | 6/6 | - |
| NAT released | held_out | 9 | 1/9 | 1/9 | 1/2 | 0/1 | 1/7 | 0 | 9/9 | - |
| NAT fixes | canonical | 6 | 5/6 | 0/6 | 1/4 | 0/0 | 0/2 | 1 | 5/6 | - |
| NAT fixes | held_out | 9 | 1/9 | 1/9 | 1/2 | 0/1 | 1/7 | 0 | 9/9 | - |
| OWASP shipped | canonical | 6 | 2/6 | 0/6 | 3/4 | 0/0 | 0/2 | 2 | 4/6 | - |
| OWASP shipped | held_out | 9 | 1/9 | 1/9 | 1/2 | 0/1 | 1/7 | 0 | 9/9 | - |
| OWASP patched | canonical | 6 | 3/6 | 0/6 | 1/4 | 0/0 | 1/2 | 0 | 6/6 | - |
| OWASP patched | held_out | 9 | 1/9 | 1/9 | 1/2 | 0/1 | 1/7 | 0 | 9/9 | - |

| tool | pairs | flips | masking | false alarm |
|---|---|---|---|---|
| NAT released | 3 | 1/3 | 0 | 0 |

### realworld-merged

| tool | scope | n | status acc | status+just | strict FNR | lenient FNR | FPR | Off | coverage | rule fallback |
|---|---|---|---|---|---|---|---|---|---|---|
| NAT released | canonical | 4 | 2/4 | 0/4 | 1/3 | 0/0 | 0/1 | 1 | 3/4 | - |
| NAT released | held_out | 9 | 1/9 | 1/9 | 1/2 | 0/1 | 1/7 | 0 | 9/9 | - |
| NAT fixes | canonical | 4 | 3/4 | 0/4 | 0/3 | 0/0 | 0/1 | 1 | 3/4 | - |
| NAT fixes | held_out | 9 | 1/9 | 1/9 | 1/2 | 0/1 | 1/7 | 0 | 9/9 | - |
| OWASP shipped | canonical | 4 | 1/4 | 0/4 | 2/3 | 0/0 | 0/1 | 2 | 2/4 | - |
| OWASP shipped | held_out | 9 | 1/9 | 1/9 | 1/2 | 0/1 | 1/7 | 0 | 9/9 | - |
| OWASP patched | canonical | 4 | 2/4 | 0/4 | 1/3 | 0/0 | 1/1 | 0 | 4/4 | - |
| OWASP patched | held_out | 9 | 1/9 | 1/9 | 1/2 | 0/1 | 1/7 | 0 | 9/9 | - |

| tool | pairs | flips | masking | false alarm |
|---|---|---|---|---|
| NAT released | 3 | 1/3 | 0 | 0 |
