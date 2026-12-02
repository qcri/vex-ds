# Hand-made excerpt of the #163 COMPARE.md (fig14-robustness unit fixture)

## all samples (NAT only)

| tool | group | obfuscation flips (parent -> twin) | run-to-run, canonical | run-to-run, twins |
|---|---|---|---|---|
| NAT released | synthetic-direct | 9/9 | 9/9 | 9/9 |

## CNP/VCNP-free subset (NAT and OWASP)

| tool | group | obfuscation flips (parent -> twin) | run-to-run, canonical | run-to-run, twins |
|---|---|---|---|---|
| NAT released | synthetic-direct | 4/6 | 1/4 | 3/6 |
| NAT released | transitive-merged | 3/5 | 2/4 | 2/5 |
| NAT released | realworld-merged | 2/3 | 1/2 | 1/3 |
| NAT fixes | synthetic-direct | 2/6 | 0/4 | 2/6 |
| NAT fixes | transitive-merged | 2/5 | 1/4 | 3/5 |
| NAT fixes | realworld-merged | 1/3 | 0/2 | 2/3 |
| OWASP shipped | synthetic-direct | 1/6 | 0/4 | 1/6 |
| OWASP shipped | transitive-merged | 0/5 | 0/4 | 0/5 |
| OWASP shipped | realworld-merged | 1/3 | 0/2 | 1/3 |
| OWASP patched | synthetic-direct | 0/6 | 0/4 | 0/6 |
| OWASP patched | transitive-merged | 1/5 | 1/4 | 0/5 |
| OWASP patched | realworld-merged | 0/3 | 0/2 | 0/3 |
