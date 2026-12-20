# CWE scope: paper vs collected vs implemented (2026-12-14)

Paper = Overleaf origin/main fb8fe07 (2026-12-09; the 12-14 fetch timed out).
Code = PR #183 @ f5244de0. Collected = OSV pool (CVE >= 2025, one PyPI package, fixed release) / harvested / accepted.

| CWE | What | Paper: harvester class table (appendix.tex:455) | Paper: V can observe (RQ2 S1, appendix.tex:1684) | Paper: San_cwe (impl.tex:221) | Code: V witness that fits | Code: witness the harvester writes | Pool | Harvested | Accepted |
|---|---|---|---|---|---|---|---|---|---|
| 22  | path traversal          | yes | yes | yes | filesystem (write) or file_read (read) | filesystem only | 206 | 67 | 42 |
| 23  | relative path traversal | no  | yes | no  | same as 22 | (out of scope) | 8* | - | - |
| 35  | path traversal `.../...//` | no | yes | no | same as 22 | (out of scope) | 0* | - | - |
| 77  | command injection       | no  | yes | yes | filesystem | (out of scope) | 10* | - | - |
| 78  | OS command injection    | yes | yes | yes | filesystem | filesystem | 44 | 11 | 6 |
| 94  | code injection          | yes | yes | no  | filesystem | filesystem | 56 | 17 | 12 |
| 1336 | template injection     | no  | yes | no  | filesystem | (out of scope) | 20* | - | - |
| 502 | deserialization         | yes | yes | yes | filesystem | filesystem | 90 | 19 | 10 |
| 918 | SSRF                    | yes | yes | no  | ssrf_canary | ssrf_canary | 126 | 32 | 14 |
| 915 | dynamic attribute modification | yes | no | no | none | filesystem | 6 | 2 | 1 |
| 79  | XSS                     | yes | no  | no  | **none** | filesystem | 104 | 28 | 12 |
| 89  | SQL injection           | yes | no  | yes | **none** | filesystem | 50 | 14 | 6 |
| 90  | LDAP injection          | yes | no  | no  | **none** | filesystem | 5 | 1 | 0 |
| 91  | XML injection           | yes | no  | no  | **none** | filesystem | 1 | 1 | 1 |

\* Not in this run's selection (it used the harvester's class table); count from the same OSV pool rebuilt with the S1 list.

Totals: pool with the class table 668 CVEs; with the S1 (observable) list 540.
