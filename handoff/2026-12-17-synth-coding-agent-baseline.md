---
topic: a coding-agent baseline to compare SYNTH against (same model, DeepSeek too)
status: in-progress
owner: claude (vex-ds-v4-5a); code by a background agent
created: 2026-12-17
branch: vex-ds-v4-5a/opencode-baseline (on PR #189's branch vex-ds-v4-hs/vdyn-chain, merged up to e367ab8a)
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
- Implemented so far: only the SYNTH DeepSeek fix (step 2 below).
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
- #189's fixes are pushed (head e367ab8a, merged here: blame/feedback table, refusals stop the seed, last rejected poc.py on a
  PoC retry). Also on this branch: SYNTH's OpenAI path sends `max_tokens` and strips `<think>` (code part of
  `handoff/2026-12-17-synth-deepseek-rerun.md`; the rerun itself stays separate).
- OpenCode gotcha: run on the host, it loads `~/.claude/skills`; run only in a clean container, `skill` tool off.

## Next steps (the plan Jawed approved, 2026-12-23)

0. **Record the state** (handoff, board): done. The update comment on #193 is drafted, not posted (needs Jawed's OK).
1. **Branch** `vex-ds-v4-5a/opencode-baseline`, worktree `/home/user/Documents/Vex-DS/.wt-opencode-baseline`: done,
   local only, #189 merged up to e367ab8a. The PR targets `vex-ds-v4-hs/vdyn-chain`, not main.
2. **SYNTH on DeepSeek, small fix:** done (729b5e94): `max_tokens` on the OpenAI path, a leading `<think>` dropped.
3. **The baseline itself:** not written yet.
   - **Container image:** built on V's per-CVE image for the seed, which holds the seed's lock (#192) and the pinned
     library. On top: OpenCode 1.14.46 (pinned) and a non-root user with an empty HOME. V is never inside.
   - **OpenCode config:** the proxy and the DeepSeek model, from the key file. On: bash, read, edit, write, glob,
     grep, webfetch, task (subagents), todowrite. Off: `skill`, `question`. No permission prompts.
   - **Task prompt and AGENTS.md:** the prompt is built from the same facts as SYNTH's prompts, reusing `prompt.py`,
     with no V checks in it. One template for the full flow, one for PoC-only. AGENTS.md carries the rules: install
     what you want, use the web, import only the standard library and what the lock lists, don't touch the pin.
   - **`vexds baseline` subcommand**, PoC-only first. The agent gets the stored app, never the stored poc.py; a seed
     copy with no stored app is skipped and listed. Per seed copy, until V admits or the tries run out (K = 3
     PoC-only, 15 full):
     1. run one session, 30 min cap, plus a token cap flag (off until the pilot sets it);
     2. check the result: the pin and the given app are unchanged, every import is stdlib or in the lock. A failed
        check uses up the try without going to V, and the next session is told which import or file broke the rule;
     3. run V unchanged;
     4. if rejected, `blame` and `retry_feedback` as they are in #189, then a new session with the files kept.
     Output goes to the usual store, marked `baseline-opencode`, with tokens, time and cost per session.
   - **Stop rule (proposed by the agent, Jawed has not confirmed it):** in PoC-only, the seed stops if V blames the
     app or refuses the seed, since the given app cannot change.
   - **Tests:** unit tests for the prompt (no V check names), the import check, and the loop with a fake agent; one
     slow test of the container; then `make test-slow` with fresh images. At most one real-model session, on a
     `tests/fixtures/` seed.
4. **Pilot:** 4 RQ1 seeds, 2 that SYNTH admitted and 2 it did not. Read the session logs for host skills or config
   leaking in and anything leaving the sandbox. It sets the token cap. Not before Jawed says so.
5. **RQ1 runs:** PoC-only on every seed first; the full app + PoC flow may follow; the SYNTH DeepSeek rerun is a
   separate run.
6. **Compare with `vexds report`**, per seed and per model: samples admitted, V judgments used, rejection causes,
   tokens, cost, time.

## Gotchas / do not repeat

- V must judge both the same way; never give the agent V's verdict or check list during its run.
- Keep the DeepSeek model swap of SYNTH a separate run.
- Docker through the shared lock; own image tag; show Jawed every PR/push.

## Relevant wiki pages and files

- `claude/synth-coding-agent` (wiki suggestion), issue #91, `src/vexds/build/synth.py`, `src/vexds/build/prompt.py`
- `wiki/raw/2026-12-13-harvest-scale/harvester-rethink-2026-12-16/out/paper-2612.00291.md` (their agent setup,
  on branch `vex-ds-v4-hs/catherine-handoffs`)
