---
topic: Cathrine's open items at the start of her break (2026-12-03)
status: open
owner:
created: 2026-12-03
branch:
---

## Goal
One list of what Cathrine leaves open, so Jawed (or anyone) can pick up or park each item. It takes over from
`handoff/2026-10-14-cathrine-open-work.md` for anything after 2026-12-01.

## Current state / open items

**Real-world sets outside the paper**: see `handoff/2026-12-03-realworld-deep.md`.

**All her local PoCs** (1216 files, 574 distinct, live-app ones included, team only):
`/export/cyb-ai-research-data/cshalby/vexds-pocs-2026-12-03/` (tarball with original paths, `MANIFEST.sha256`, `README.md`).

**Paper (Overleaf)**
- Restructure for a ~20-page main text (text not rewritten, cut parts moved to the appendix): zip
  `vex-paper-restructured.zip` with a move map `RESTRUCTURE.md`, made from her 2026-12-03 13:41 export. Not compiled,
  so the page count is unknown (estimate 22-24). If over: candidates are the RQ answer boxes, the §3 "Rejection as an
  observable signal" math, the RQ3.1 OWASP paragraph, the intro.
- #180 (whole-paper review): batches 1-3 and a status list of her 75 findings are posted (15 done, 7 partly,
  2 no change, STR-06 waiting, the rest not started). Not done in §3: STR-03, STR-05, FIG-05, HYG-04,
  LANG-05/06/10/34 and the §3 parts of LANG-09/28/36; §4.1 LANG-28 "probe" -> "check" (impl.tex:274). Then
  limitations, related work, B-head.
- Waiting on Jawed: METH-12 (code vs text; code is `manifest_mentions` in `verify/vcnp.py`), Alg.1 line (METH-04),
  Table 6 / STR-06, the Gemma 4 cutoff for the RQ3-01 \tbd.
- RQ2 (eval_v2): the OSV floor sentence in tool selection can say: every sample is called affected, so it is right
  only on the affected ones (15/68 synthetic direct, 14/67 transitive, 10/23 real-world). Rerun of 2026-11-26:
  OSV-Scanner 2.4.0 on 161 samples, all called affected; the old commented-out block can go.
- eval_v2 "median of 3 PoC attempts" (real-world) was not rechecked against the 43 attempts.
- impl: "24 of the 32 seeds" vs our count of 23 (22 of 30 in rebuild-all, numexpr yes, PyYAML-2017 no); asked Jawed.
- RQ3 \tbd's (web search, lenient-FNR abstentions, 1,141 of 3,971, repeat parents) are Jawed's runs.
- Figure `fig:rq2-rejections`: the bar label from `report paper` CAUSES ("PoC causes the effect itself") still uses
  the old wording.

**PRs and branches**
- #159 (hers, `claude/osv-transitive-lock`): reviewed by Yazan, fixes pushed; waits on a decision from Jawed
  (overlaps his other-vex-tools recursive scan).
- OWASP Dependency-Check upstream PR: not opened; waits on Jawed's OK (no fork or push to OWASP before that).
- `claude/owasp-fallback-score`: its handoff needs a status update.
- #177, #178 (Jawed's, from the #176 review): not reviewed by her.
- Issue not opened yet: `vexds realism` PermissionError on read-only datasets (flagged on #161 and #174).

## Gotchas / do not repeat
- Live apps A-D: names and commits stay out of everything committed until disclosure is finished
  (one owner accepted the report, two have not answered, one repository is gone).
- Paper numbers come from `vexds` commands only.
