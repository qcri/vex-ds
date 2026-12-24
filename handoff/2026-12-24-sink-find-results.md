---
topic: sink-find and chain-check results on the 105 harvested seeds (2026-12-23/24)
status: open
owner:
created: 2026-12-24
branch: claude/chain-check
---

## Goal

Find, for each harvested library seed, the sink its root cause reaches, and check the path
statically (entry point -> root cause -> sink). This page holds the results so far. The
per-seed table is [`2026-12-24-sink-find-105.csv`](2026-12-24-sink-find-105.csv), and the raw run
folders are in the draft release "Data: sink-find + chain-check runs, 2026-12-24".

## Current state (what is done, what is verified)

**sink-find** (`vexds seed sink-find`, LLM-written driver run in the sandbox on the affected and
the fixed release, effect read by the audit-hook tracer), on the 105 seeds whose harvest
disposition is `eligible` and that have a root cause:

| | pilot 20 | other 85 | all 105 |
|---|---|---|---|
| sink found, the marker is the program that runs | 2 | 8 | 10 |
| sink found, the marker is a value (a path, URL, code or data reaching the effect) | 13 | 34 | 47 |
| sink found, the command-argument kind, confirmed by the driver's marker-file check | - | 11 | 11 |
| sink found, **not confirmed** | - | 4 | 4 |
| not found after 3 rounds | 4 | 22 | 26 |
| setup failed (install or fixed run) | 1 | 6 | 7 |
| **found / with real evidence** | **15 / 15** | **57 / 53** | **72 / 68** |

- The sink is the re-pick (`sink-find --repick`, branch `claude/sink-marker`): the marker's role
  (program, value, folder) ranks the candidate effects. It changed gitpython-cve-2026-87817
  (sink now `run_commit_hook`) and dropped virtualenv-cve-2026-113722 (the marker was only in a
  folder name).
- Pilot overrides: justhtml-cve-2026-77088 is not found after the frameless-canary fix
  (`0ccc672f`), and curl_cffi-cve-2026-33752 is found with the opt-in fix mode (`76273425`).
- **Command-argument effects, checked one by one** (the marker only reached a command as an
  argument). The drivers test whether the marker file exists on the affected and on the fixed
  release, and the 11 "confirmed" seeds create it on the affected release only: gitpython
  110858, 42215, 44244, 67323, 67324, 73620, 73625 and 76218, intake-33310, pillow-55798, and
  vibe-trading-ai-114107. The 4 **not confirmed**:
  - gitpython-cve-2023-40267: the `--upload-pack` injection also works on the *fixed*
    release (wrong versions in the seed, or not the CVE's path);
  - gitpython-cve-2026-69097: the marker only reaches a harmless `git config --get`;
  - gitpython-cve-2026-78676: `hooksPath` is injected, but the hook never creates the marker;
  - yt-dlp-cve-2023-40581: the payload is inside single quotes, so the shell never runs it.
- Setup failures: mobsf 4.0.7 and powerline-gitstatus 1.3.2 are not on PyPI; lemur's pip build
  fails; mcp-contextforge-gateway's install timed out (15 min); torchgeo-2024-49048's and
  vllm-2025-6242's fixed runs timed out (120 s).

**chain-check, three engines** (ast, CodeQL, Pysa; a hop is found if any engine finds it): 48
of the 105 seeds ran on 12-23. The other 57 were skipped when /local had 7 GB free. Of the 48:
the full chain 5, entry -> root cause only 29, root cause -> sink only 1, nothing 13 (2 of these:
the entry is not in the release). CodeQL crashed 4 times on a full disk (JVM logs kept). It has
not yet been run on the 12-24 sinks.

## Next steps

1. Chain-check on the 72 found sinks, and on the 57 seeds skipped for disk. CodeQL and Pysa are
   installed on crimv3srv025 only (`/local/cshalby-vexds/tools`). Put the CodeQL scratch on a
   disk with room (`VEXDS_CHAINCHECK_TMP`).
2. Look at the 4 not-confirmed seeds' versions and drivers.
3. Running (12-24, crimv3srv024): sink-find on the 631 seeds with a root cause that the harvest
   rejected (`rejected_buildable`), and on the 3 new eligible seeds (clearml x2, babel).

## Gotchas / do not repeat

- Disk: a sink-find venv is about 2 GB, and /local filled up twice. Venvs go to
  `VEXDS_SINKRUN_VENVS`; the run scripts skip a seed when the disk is low (SKIP-disk lines).
- A run's progress line without a seed name is a crash (the driver's last line was an error):
  the rerun scripts treat it as "no result".
- Two harvest batches can hold the same seed id: dedupe a seed list before running it in lanes.

## Relevant wiki pages and files

- `handoff/2026-12-23-chain-check.md`, `src/vexds/harvest/sinkdriver.py`, `src/vexds/harvest/sinkrun.py`,
  `src/vexds/harvest/chaincheck.py`, PR #191 (sink-effects)
