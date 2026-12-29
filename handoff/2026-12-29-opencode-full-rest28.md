---
topic: OpenCode baseline, app + PoC, on the 28 RQ1 seeds that are left
status: in-progress
owner: Catherine (CathrineShalby), with Claude Code
created: 2026-12-29
branch: none needed (runs on main, eb34ee66)
---

## Goal

Finish one row of the RQ1 comparison: OpenCode with DeepSeek writes the app and the PoC from the seed alone, and V
judges them unchanged (`--flow full`, #193, #198, #200). 4 of the 32 RQ1 seeds are done, 28 are left.

Jawed wants the basic numbers only: admitted or rejected, tries, tokens and cost per seed. No study of what the
agent wrote.

| Run, RQ1, DeepSeek | Result |
|---|---|
| OpenCode, PoC only | 27 of 29 admitted |
| SYNTH, PoC only | 26 of 29 admitted |
| **OpenCode, app + PoC** | **4 of 4 admitted, 28 not run** |
| SYNTH, app + PoC (main build, 12-24) | 26 of 30 admitted |

## Current state (what is done, what is verified)

- #195 and #200 are merged. On 12-28 the slow Docker tests passed on main eb34ee66 with fresh images (53 passed,
  1 skipped). origin/main was still eb34ee66 on 12-29.
- Pilot, 12-28: pyyaml-cve-2020-14343, banks-cve-2026-44209, numexpr-cve-2023-39631 (direct) and
  copier-cve-2025-55214-transitive. Each was admitted on the first try, in 3 to 13 minutes.
- The 28 were never started, so there are no partial results to clean up. A person should start this run, not an agent.

## The 28 seeds

Seed folders: direct in `datasets/paper10-direct/spec/seeds`, transitive in `datasets/paper10/spec/seeds`.

| CVE | direct | transitive |
|---|---|---|
| banks-cve-2026-44209 | done (pilot) | to run, no lock |
| copier-cve-2025-55214 | to run | done (pilot) |
| dulwich-cve-2026-42563 | to run | to run |
| flask-reuploaded-cve-2026-27641 | to run | to run |
| linuxfabrik-lib-cve-2026-55426 | to run, no lock | to run, no lock |
| monai-cve-2025-58757 | to run | to run |
| owlmixin-cve-2017-16618 | to run | to run |
| pyjwt-cve-2026-48522 | to run | to run |
| pyyaml-cve-2017-18342 | to run | - |
| pyyaml-cve-2020-14343 | done (pilot) | to run |
| redshift-connector-cve-2026-8838 | to run | to run |
| snorkel-cve-2026-31223 | to run, no lock | to run, no lock |
| templated_dictionary-cve-2023-6395 | to run | to run |
| terminal-controller-cve-2025-61492 | to run | to run |
| transmute-core-cve-2023-47204 | to run | to run |
| utcp-cli-cve-2026-45369 | to run | to run |

A transitive seed id is the CVE id plus `-transitive`. numexpr-cve-2023-39631 has only a direct seed, done in the pilot.

## Next steps

1. Claim this file (`owner`, `status: in-progress`).
2. Download the archive (below). Get the model key and address from Jawed, privately.
3. Agree the token cap per session with Jawed. The pilot ran with 4,500,000.
4. Put the locks in place, then run the slow Docker tests on fresh images (AGENTS.md).
5. Run the 28 with the pilot's settings: `--flow full`, 15 tries (the default), one `--out` folder per seed. The options
   are in `vexds baseline --help`.
6. Fill in the results table below from each seed's `baseline-summary.json` (`status`, `tries`, `sessions`) and
   `rq1_metrics.json`. Send Jawed the table and the output folders.

## Results (to fill in)

| Seed | Status | Tries | Tokens | Cost (USD) |
|---|---|---|---|---|
| | | | | |

Total: _ of 28 admitted; with the pilot, _ of 32.

## Files: the draft release

Draft release `data-opencode-rq1-2026-12-29` on qcri/vex-ds (write access needed to see it), file
`opencode-rq1-handoff-2026-12-29-full.tar.gz`. Its README lists every folder. It holds:

- `seeds/direct` and `seeds/transitive`: the 32 seeds with the 26 package locks SYNTH's 12-24 run froze, monai
  transitive's included. Use these two as the seed folders, so both sides get the same package versions.
- `seeds/rest28.txt` and `seeds/pilot4.txt`: the seeds to run, and the ones done.
- `results/`: every earlier run in full (apps, PoCs, session transcripts, databases, scripts, logs), the pilot included.

The five seeds marked "no lock" have none, so their packages are resolved on the day.

## Gotchas / do not repeat

- Docker is required.
- Never put the model key in the repo, a handoff, an issue or a log.
- The agent has a shell and web access in its container. Run it only through `vexds baseline`, never OpenCode on the host.
- Do not show the agent V's checks, and do not change V: the comparison depends on both sides being judged the same way.
- linuxfabrik-lib (both kinds): in all the earlier DeepSeek runs the model service never answered for it. Record such a
  failure as an error, not as rejected.
- The denominators differ (29, 30, 32). Give the seeds behind each number when comparing.
- Do not commit the outputs or the locks.

## Relevant wiki pages and files

- Issues #193 (design) and #198 (full flow); PRs #195 and #200
- `src/vexds/cli/commands.py`, subcommand `baseline`
