# Harvest scale test, 2026-12-13 to 2026-12-17: reports and figures

Copies of the reports written during the harvest scale test and the investigations that followed it. The
originals live outside the repo in `/home/user/Documents/Vex-DS/harvest-scale-2026-12-13/` on Jawed's machine.
Summary page: `../../sources/2026-12-13-harvest-scale-run.md`.

The run outputs (seeds, the three builds with every verdict and sample, logs) are not here. They are in the
tarball `harvest-scale-2026-12-13-builds.tar.gz`, attached to a draft GitHub release (see the source page).

| Folder | What | Written |
|---|---|---|
| `summary/` | Harvest time and cost (`HARVEST-SUMMARY.md`), CVE selection (`selection-LIST.md`), CWE scope, step-20 summary, the 2026-12-14 meeting note and its figures | 12-13 to 12-14 |
| `poc-investigation-2026-12-15/` | First investigation of the rejected PoCs (steps 20 + 50), 5 agent groups g1 to g5, and `REPORT.md` | 12-15 |
| `seed-sink-investigation-2026-12-16/` | Audit of 16 seeds against their fix commits (groups gA, gB); the ground truth for the root-cause work | 12-16 |
| `harvester-rethink-2026-12-16/` | How the harvester works, the `vulnerable-functions` tool evaluated on 20 seeds, two papers (arXiv 2608.03134, 2612.00291), reachability tools, V_dyn witnesses and probes, design history, and a literature survey of root-cause techniques | 12-16 to 12-17 |
| `pages/` | Offline copies of the three meeting pages (HTML + `fig/`): `harvest-scale-review.html` (the corrected results), `seed-anatomy.html`, `harvester-rethink.html` | 12-16 |
| `figures/` | SVG versions and the scripts that drew the figures (`make_meeting_figs.py` asserts the totals reconcile to 747 rejected attempts), `meeting-numbers.json` | 12-16 |

**Known errors in older files (do not quote them):**
- `poc-investigation-2026-12-15/REPORT.md` overstates the V false negatives (it puts 11 CVEs on V bugs) and says
  gdown was admitted at step 100. The corrected numbers are in `pages/harvest-scale-review.html`, section 06:
  V false negatives touched 4 CVEs and 19 attempts; step 100 admitted pypickle and sqlparse, not gdown.
- The figures are drawn by these scripts, not by `vexds report`; do not put their numbers in `paper/` as is.
