# S3a material (issue 5, 2026-09-30 to 2026-10-01)

Compiled into `wiki/sources/2026-10-01-s3a-reachability-real-apps.md`. Copied unchanged from the
session scratchpad, except that `case-07-megatts3/S3a-VERDICT.md` and `verdict-extract.txt` were
written at the end and `S3A-SUMMARY.md` has the case 07 row closed.

| Path | What |
|---|---|
| `S3A-SUMMARY.md` | result table, corrections, py-reach defects |
| `STATUS.md`, `SUMMARY.md` | the S1/S2 discovery narrative. **Stale on one point**: they say criterion 4 was static-only; S3a settled it for cases 01, 04, 06, 07 |
| `LAB-GOTCHA-docker-in-guest.md` | Docker in the lab guest takes 172.17.0.0/16 and breaks host SSH |
| `case-0N-*/S3a-VERDICT.md` | per-case chain, provenance, audits (05 is `S3a-STATUS.md`, not completed) |
| `case-0N-*/evidence/` | driver scripts, sha256 before/after, pip freeze, run output, dump time and PID |
| `case-07-megatts3/pyreach-local-patch.diff` | the local guard for the py-reach crash (scratch copy only) |
| `case-07-megatts3/verdict-extract.txt` | audit, verdict and effect-gate sections of the run log |
| `cases/` | the selection write-ups (criteria 1-3, expected labels) and provenance of the 5 candidates |
| `discovery/` | the scripts and TSVs of the 24-CVE sweep and the CVE metadata check |

**Not committed** (size): the 4.3 GB QEMU dumps, the py-reach graphs (`*.json`, 5-40 MB), the
rendered `*.html`, full run logs, and the dumped source trees. The dumps live in the lab at
`manual_sbom_mem/lab/dumps/` (`vexds_c04_kapitan.elf`, `vexds_c06_nautobot.elf`,
`vexds_c07_megatts3.elf`; case 01 reuses `kmcp_mw.elf`). The lab credentials in
`case-06-nautobot/evidence/nb_env.sh` are throwaway values for a local guest.
Paths such as `/home/lab/...` are inside the lab guest.
