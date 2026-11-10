---
topic: open PRs (dlsym, older Python, v2 real apps) and the real transitive count
status: open
owner:
created: 2026-11-09
branch: claude/poc-dlsym, claude/harness-older-python, claude/v2-provided-apps, claude/realworld-datasets
---

## Goal
Cathrine's real-world transitive apps (#23) as v2 seeds on main, ready for the rebuild after #111; and the two
follow-ups (the #105 `ctypes.dlsym` point, the Python 3.8 harness) as PRs for Jawed.

## End of day 2026-11-10 (~17:30), RESUME HERE

Main = **351f91a** (#115 merged by us today; #113, #114, #116, #117 merged by Jawed). Nothing running.
Jawed's freeze list (Teams, 11-10) is done on our side; everything waits on him.

| PR | Branch (worktree, head) | State |
|---|---|---|
| **#107** real apps | `claude/realworld-datasets` (~/vexds-work/wt-107, 27257f8) | Jawed's review fixed: rebuilt on main + force-pushed (no archives, ATS key dummied, nltk_data trimmed, READMEs, .gitignore); main merged; titiler-multidim advisory text. Archives: `/export/cyb-ai-research-data/cshalby/vexds-realworld-archives/` (README, SHA256SUMS). Waits on his re-review. LegalAssistant/ATS included; no release until owners reply |
| **#120** the 10 other direct seeds | `claude/direct-seeds-v2` (~/vexds-work/wt-direct10, 03e5799) | his review 1-6 answered (comment 6769238228): linuxfabrik recipe hand-written (tool failed 4x) + no fixed_version; templated_dictionary no fixed_version; owlmixin + pyyaml 2017 on Python 3.9; v_stat engine left (codeql = semgrep since #103). 7-9 after the rebuild. Merge after #115 (done) |
| **#123** advisory text (#102 option A) | `claude/advisory-text` (~/vexds-work/wt-adv, 15bea26) | all 24 committed paper seeds; stacked on #120, merge after it. Clash: #119 (pyjwt seeds + PoC golden prompts) -> regenerate goldens |
| **#122** issue | - | harvester should choose python_version; recipe tool ignores python_version (always 3.11) and its check can't tell a form that tests the CVE (pyyaml SafeLoader, linuxfabrik whole-command) |
| #118 (Jawed) replay lock | - | Cathrine approved + 2 points (run_seed test; pip freeze --all minus pip). No reply yet |
| #119 (Jawed) file_read witness | - | approved + 3 points; he fixed all 3 in 3608170 (not re-checked; repro: `~/vexds-work/handoff-2026-11-09/copilot119-repro.py`) |
| #121 (Jawed) witness names V_spec | - | approved + 1 point: CNP obfuscations get no component_absent (no baseline in `_emit_obfs`), witness "violated" (checked on pyyaml 2017 build data) |

Next: watch Jawed on #107/#120/#123 and his #109; merge in order #120 -> #123 (+ #107), each a `wiki/log.md` union.
Then freeze + rebuild 24 seeds + real apps on main (dtale on main now that #113 is in; openml.org on 3.8 via #115).

Gotchas today: srv025's Docker disk is full (other users' SWE-bench images): run Docker via `sbatch -p cpu-all -w crimv3srv038`
(srv024 has ~4 GB Docker space, small tests only). Recipe tool: `vexds seed recipe` runs on 3.11 whatever the seed says.

## End of day 2026-11-09 (~15:15)

Main = **6a56c6f** (#112 merged by Cathrine, on cb7ed3f). Nothing running.

| PR | Branch (worktree, head) | State |
|---|---|---|
| **#112** | `claude/v2-provided-apps` | **MERGED** (6a56c6f). Jawed approved; his nit is #116 |
| **#107** | `claude/realworld-datasets` (~/VEXDS-rw, 3970bce) | mergeable, review requested from Jawed (comment 6738733388) |
| **#114** | `claude/poc-dlsym` (~/VEXDS-dlsym, e800ee0) | opened, Jawed reviewer; slow 1857 passed. Pointer posted on #105 |
| **#115** | `claude/harness-older-python` (~/VEXDS-pyver, 25cc3b2) | opened, Jawed reviewer; slow 1865 passed; openml.org result posted (6739986362) |
| **#116** | `claude/seed-dir-copy-test` (~/VEXDS-seeddir, 59d8993) | #112 nit: test that a copied SeedBundle keeps `seed_dir`; test only, unit 1803 passed |
| **#113** (Jawed) | `claude/guarded-import-l` | his fix for dtale (guarded imports skipped); slow 1856 passed (his). Copilot's 2 points still open (function defined inside the try inherits the guard; a used guarded import is dropped from requirements); Cathrine agreed with both on the PR (6738734086) |

All four of ours were 0 behind main at opening and merge cleanly after #112 (checked); none touches #113's files.

**openml.org on Python 3.8 (main + #112 + older-python, ~/vexds-work/wt-v2-py38 b7bcdb2): ADMITTED, 3 samples**
(program + rename_locals + alias_imports; fixed run clean; a third obfuscation renamed the package and died with
ModuleNotFoundError, expected). Rerun of 15 attempts, admitted on attempt 4 (index 3). Output
`/local/cshalby-vexds/queue-1109b/` (run.sh, openml.log, openml/). The first run (5 attempts, below) got none.
V_stat fails on every real-app attempt (Pysa times out on the whole closure, CodeQL 0 paths), also cirrocumulus's admitted
v2 samples: it is recorded, not part of admission, but the real apps will show V_stat false in tables.

**Transitive count:** LegalAssistant, ATS, openml.org pass #108's rule; dtale passes once #113 lands; featurebyte dropped
(Jawed agreed on #23). = 4.

**2026-11-10: dtale checked ahead of #113.** Main 6a56c6f + #113 (922b00b), local worktree `~/vexds-work/wt-dtale-113`
(29eab9f), fresh images, dtale's v2 seed, `--retry-poc 10`: **admitted on attempt 4, 1 sample**; fixed run clean,
baseline clean, V_spec through-M passes (wrapper calls in parquet_loader.py and views.py; L only through M). V_stat 0
paths (advisory). Output `/local/cshalby-vexds/dtale-113-1110/`. So all 4 transitive apps pass once #113 merges.

### Next steps (in order)
1. Watch Jawed on #107, #113-#116. Merge each once approved (`gh pr merge N --merge`); a second merge may need
   `logunion.py` on `wiki/log.md`.
2. When #113 merges: rerun dtale from its v2 seed on main (dtale is Python 3.11, so it
   does not need #115), fresh images, `--retry-poc 10`.
3. After #111 (Jawed's synthetic-transitive cleanup; issue, no PR yet) and #115: freeze, then the 24-seed + real-app
   rebuild on main, lineage layout, replace #107's archives.
4. Cathrine's own: LegalAssistant / ATS owners' replies, scout#1 nudge, #102 option A (`advisory_text`) after #111.

PR drafts (as posted) are in `~/vexds-work/handoff-2026-11-09/` (pr-dlsym.md, pr-pyver.md, pr-seeddir.md).

## Earlier today

### State at ~12:45 (superseded above)

**Merged today:** #100, #102, #104 (the stack, after Jawed's OK on the slow suite), on top of #108 (Jawed's M as a
dependency) merged overnight. Main = cb7ed3f, which is the exact tree that passed the slow suite.

**Open, pushed:**
| Branch / PR | What | State |
|---|---|---|
| **#112** `claude/v2-provided-apps` (~/VEXDS-v2app, 8506fbc) | the v2 adapter builds provided apps (real projects); `app.system_deps`; app paths relative to the seed folder | PR open, Jawed reviewer. Slow 1859. Decision page `wiki/decisions/2026-11-09-v2-provided-apps.md` |
| **#107** `claude/realworld-datasets` (~/VEXDS-rw, 3970bce) | + the 8 real apps as v2 seeds in `datasets/realworld-*/spec/seeds/<seed_id>/`, each with `app/` (staged files) | pushed; merge AFTER #112 (the seeds need its code) |
| `claude/poc-dlsym` (~/VEXDS-dlsym, e800ee0) | #105 follow-up: `ctypes.dlsym` outside the seed library's files is a violation | slow 1857 passed. **No PR yet**: draft `~/vexds-work/handoff-2026-11-09/pr-dlsym.md` (fill RESULT = 1857 passed, 5 skipped), show Cathrine, then open with Jawed as reviewer and tell him on #105 |
| `claude/harness-older-python` (~/VEXDS-pyver, 25cc3b2) | app on Python 3.8-3.10 keeps its interpreter; pipeline venv gets its own 3.11 | main merged (Dockerfile: kept #103 pyre + #95 cache; uv install now on the tooling cache, #95's test). Slow 1865 passed. **No PR yet**: draft `~/vexds-work/handoff-2026-11-09/pr-pyver.md` (fill both RESULTs) |

**Running at handoff:** `/local/cshalby-vexds/queue-1109/run.sh` (background). Both slow suites done; the last step
builds **openml.org** (Python 3.8) from its v2 seed on a local combination of #112 + older-python
(`~/vexds-work/wt-v2-py38`, b7bcdb2, local only). Results: `/local/cshalby-vexds/queue-1109/status`, `openml.log`.
At 12:30 attempts 0 and 1 were rejected: the app starts and runs on 3.8 (runnable, poc_delivered true), the PoC just did
not reach pyarrow (fs_region, library_reach false). openml.org needed 4 rounds originally. If all 5 attempts fail,
rerun with more `--retry-poc` before concluding anything; the 3.8 part is already shown to work.

**v2 end-to-end check (done):** cirrocumulus (direct) built from its v2 seed: admitted, 2 samples
(`/local/cshalby-vexds/v2-check-1109/`). dtale (transitive): every V_dyn probe passed, rejected by V_spec (below).

**The transitive count, #108's new rule** ("the app's own files never import L", Mohannad's #108 review):
- pass: LegalAssistant, ATS-Resume-Analyzer, openml.org (`~/vexds-work/handoff-2026-11-09/vspec_m.py <seeds dir>`).
- featurebyte: fails, rightly (declares `pyarrow = "^10"`, uses it everywhere). Cathrine drops it from the count; its
  seed and archive stay.
- dtale: fails on two `import pyarrow  # noqa` inside `try/except ImportError` (presence checks); dtale never declares
  pyarrow. Asked Jawed on #23 (comment 6735612424) to skip imports guarded by `except ImportError`. With that: 4.

**openml.org result (12:50): 0 samples, all 5 attempts rejected.** The app ran on Python 3.8 every time (runnable),
so the older-Python branch works. No PoC fired: attempts 0, 1 and 3 never reached pyarrow (fs_region, library_reach);
attempts 2 and 4 broke the PoC-client audit (poc_client). Not concluded yet: openml.org needed 4 rounds originally,
and this is main's code (the 8 s start wait, #108's checks), not the round-4 code. Next: compare with round 4's
admitted PoC (`~/vexds-work/realapps/openml.org-0961cb8/`) and rerun with `--retry-poc 10`. For the older-python PR,
report it as "the app builds and runs on 3.8; no PoC admitted in 5 attempts".

### Next steps at 12:45 (superseded)
1. Read the queue result; fill the two PR drafts; show Cathrine; open both PRs (Jawed reviewer).
2. Watch #112's review and Jawed's answer on #23 (dtale). If he narrows the rule, rerun dtale from its v2 seed.
3. After #112: merge #107. After #111 (Jawed, cleanup of the synthetic transitive seeds; he started 11-09) and the
   older-python PR: the freeze and the 24-seed + real-app rebuild on main, lineage layout, replace #107's archives.
4. plagiarism-detection: fix pushed to the advisory's private fork (`fix-pdfminer-cve-2025-64512`, 4b66ab4) and
   Cathrine opened the PR there. Nothing else to do unless the owner asks.
5. Still open: LegalAssistant / ATS owners' replies; scout#1 nudge; #102 option A (`advisory_text`), after #111.

## Gotchas / do not repeat
- Slow suites share one image tag: run them one at a time, `rmi` first and log it (`~/vexds-work/realapps/rmi-log.txt`).
  Script: `~/vexds-work/tools/slow5.sh` / `slow-v2app.sh`.
- New worktrees have no venv: `env PYTHONPATH=<wt>/src ~/VEXDS-native/.venv-host/bin/python -m pytest -o addopts=""`.
- Every merge to main gives a `wiki/log.md` clash to open branches: `~/vexds-work/tools/logunion.py HEAD MERGE_HEAD wiki/log.md`.
- Bandit is no longer used by any dataset seed; do not switch a test seed to it.
- ATS's own `ats/.gitattributes` has Git LFS rules; in our copy it is `.gitattributes.upstream` (git-lfs isn't
  installed, and we store the files as they are).
- Real-app conversion tool: `~/vexds-work/tools/realapp_to_v2.py` (one-off; not a repo entry point).
- Show Cathrine every post's draft first; post only her answer, without padding (working-style memory).

## Relevant wiki pages and files
- `wiki/decisions/2026-11-09-v2-provided-apps.md` (on #112), `wiki/decisions/2026-11-05-poc-native-lib.md`,
  `wiki/decisions/2026-11-04-older-app-python.md`.
- Earlier handoff: `handoff/2026-11-05-realapp-transitive-search.md` (same branch), "End of day 2026-11-08".
