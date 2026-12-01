# Hand-made excerpt of an OWASP-run COMPARE.md (fig14-robustness unit fixture): the flips table per part

### synthetic-direct

| tool | pairs | flips | masking | false alarm |
|---|---|---|---|---|
| NAT released | 6 | 4/6 | 1 | 1 |
| NAT fixes | 6 | 2/6 | 0 | 1 |
| OWASP shipped | 6 | 1/6 | 0 | 0 |
| OWASP patched | 6 | 0/6 | 0 | 0 |

### transitive-merged

| tool | pairs | flips | masking | false alarm |
|---|---|---|---|---|
| NAT released | 5 | 3/5 | 1 | 0 |
| NAT fixes | 5 | 2/5 | 1 | 0 |
| OWASP shipped | 5 | 0/5 | 0 | 0 |
| OWASP patched | 5 | 1/5 | 0 | 0 |

### realworld-merged

| tool | pairs | flips | masking | false alarm |
|---|---|---|---|---|
| NAT released | 3 | 2/3 | 1 | 0 |
| NAT fixes | 3 | 1/3 | 0 | 0 |
| OWASP shipped | 3 | 1/3 | 0 | 0 |
| OWASP patched | 3 | 0/3 | 0 | 0 |
