# CVE-2025-56005 (ply `picklefile`): advisory records, fetched 2026-10-14

| File | What |
|---|---|
| `ghsa-qc6m-pwr3-g72p.json` | GitHub advisory, `type: unreviewed`, `vulnerabilities: []` (no package, range or fixed version) |
| `osv-cve-2025-56005.json` | OSV: package-less GIT range from NVD's CPE `dabeaz:ply:3.11`, introduced = last_affected = 3.11, no fix event |
| `redhat-csaf-vex-cve-2025-56005.excerpt.json` | Red Hat CSAF VEX, product ids dropped: "Important", "Will not fix", versions 3.2-3.11; flag counts per justification |
| `ply-CHANGES-3.2-picklefile.txt` | ply's CHANGES at tag 3.11: `picklefile` added in 3.2 |
| `oss-security-thread.txt` | the oss-security thread (2026-01-23 to 01-30): repo archived, feature removed in unreleased commit `1fac9fed`, "nothingburger" |

Upstream (checked through the GitHub API): `ply/yacc.py` at tags 3.9, 3.10, 3.11 has the `pickle.load`
code; `1fac9fed` (2020-02-22) and `master` (`src/ply/yacc.py`) have no `picklefile`. PyPI's latest is
3.11 (2018-02-15). dabeaz/ply archived 2025-12-21.
