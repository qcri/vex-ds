---
topic: a coding-agent baseline to compare SYNTH against (same model, DeepSeek too)
status: in-progress
owner: claude (vex-ds-v4-5a); code by a background agent
created: 2026-12-17
branch: vex-ds-v4-5a/opencode-baseline (on PR #189's branch vex-ds-v4-hs/vdyn-chain @ 216254c4)
---

## Goal

Build a **baseline**: a general coding agent that gets the same seed and produces an app + PoC, judged by the same
V, so the paper can compare SYNTH against it. It does **not** replace SYNTH (Jawed, 2026-12-17). Run it with the
same models as SYNTH, DeepSeek included (`handoff/2026-12-17-synth-deepseek-rerun.md`). **Jawed 2026-12-17: the
baseline is OpenCode with DeepSeek** (may change later).

## Current state (what is done, what is verified)

- Issue #91 "SYNTH as a coding agent" was closed 2026-11-08 ("dropped: SYNTH stays the two-call loop"). Its design
  proposal is on branch `claude/synth-coding-agent` (commit 5e4dba1f, a wiki suggestion: self-checks by the oracle
  principles, not by the verdict; the agent never sees V's checks). That was a replacement design; now the goal is
  a baseline.
- Session transcript `a9a09b05` (12-15/16) restarted the topic and drew a whiteboard for a redesign; the board is
  in another claude.ai organization, and one question on it is unanswered. Ask Jawed for the link.
- Nothing implemented.
- **2026-12-23 (Jawed): design agreed, issue #193** (https://github.com/qcri/vex-ds/issues/193, tags Cathrine and
  Mohannad). Board: https://claude.ai/artifact/RaEkdqLoEntxvM7xGh6KNu. Decisions: RQ1 seeds (32 synthetic, 17 CVEs);
  feedback after each rejection with files kept between tries (new session each try); open sandbox (web, installs,
  subagents; told in an AGENTS.md in /work); app/PoC may import only stdlib + the seed's lock (V builds from the
  lock), checked after each session; K = 15 V judgments (3 for the optional PoC-only flow, app given), 30 min per
  session, token cap from the pilot; SYNTH rerun on DeepSeek too; both via the QCRI LiteLLM proxy (OpenAI-compatible,
  Bearer token). Key file: `/home/user/Documents/Vex-DS/deepseek-litellm.env` (outside the repo; use as the
  worktree's `.env`; must not hold ANTHROPIC_FOUNDRY_*/AZURE_* or SYNTH picks those first).
- Branch: on top of PR #189 once vex-ds-v4-ba pushes its blame/feedback fixes (incl. showing SYNTH the previous
  rejected poc.py on a PoC retry); PR based on #189's branch.
- Proxy reachable over the QCRI VPN (SonicWall NetExtender 10.3.6, `nxcli connect`), **plain HTTP only**: base URL
  `http://litellm.services.ai.qcri.org/v1` (443 refuses; Jawed: no https). One model listed:
  `DeepSeek-V4.1-Flash--shared-eu-swedencentral`; smoke test OK (no `<think>` in content, 0 reasoning tokens).
  Both are set in the key file.
- 2026-12-23 (Jawed), scope of this round: code up to plan step 3, **no RQ1 run yet**. **PoC-only flow first, on
  every RQ1 seed** (app = the 11-25 rebuild's stored app, staged as `--reuse-app` does); full app+PoC flow may run
  later. A session that fails the post-session check (import outside the lock, pin changed) uses one of the K
  tries without going to V; the next session is told which import/file broke the rule.
- #189's fixes are pushed (head 216254c4: blame/feedback table, refusals stop the seed, last rejected poc.py on a
  PoC retry). Also on this branch: SYNTH's OpenAI path sends `max_tokens` and strips `<think>` (code part of
  `handoff/2026-12-17-synth-deepseek-rerun.md`; the rerun itself stays separate).
- OpenCode gotcha: run on the host, it loads `~/.claude/skills`; run only in a clean container, `skill` tool off.

## Next steps

1. Agree with Jawed on the baseline's rules. Points to settle:
   - **Harness:** OpenCode (open-source terminal coding agent) pointed at the DeepSeek deployment on Azure; check
     how OpenCode is configured for an Azure/OpenAI-compatible endpoint and pin its version.
   - **Inputs:** the same seed facts SYNTH gets (the SYNTH prompt's content), nothing more.
   - **Tools and sandbox:** a container with the affected library installed; may it run its app and PoC? (A real
     coding agent would.) V and its probes stay outside and unseen.
   - **Budget:** fixed per seed copy (tries, tokens or wall time) so cost compares with SYNTH's 15 tries.
2. Write a `vexds` subcommand (no loose scripts) that runs the agent on a seed and writes the app + PoC where V
   expects them, then V as usual.
3. Pilot on a few seeds from the harvest-scale run (some SYNTH admitted, some not), then the full comparison:
   admissions, attempts, rejection causes, cost, time; per model.

## Gotchas / do not repeat

- V must judge both the same way; never give the agent V's verdict or check list during its run.
- Keep the DeepSeek model swap of SYNTH a separate run.
- Docker through the shared lock; own image tag; show Jawed every PR/push.

## Relevant wiki pages and files

- `claude/synth-coding-agent` (wiki suggestion), issue #91, `src/vexds/build/synth.py`, `src/vexds/build/prompt.py`
- `wiki/raw/2026-12-13-harvest-scale/harvester-rethink-2026-12-16/out/paper-2612.00291.md` (their agent setup,
  on branch `vex-ds-v4-hs/catherine-handoffs`)
