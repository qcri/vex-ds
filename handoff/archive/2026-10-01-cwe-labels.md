---
topic: exploit labels from MITRE CWE/CAPEC instead of hand-written kind/effect (issue #19)
status: done
owner: claude (for CathrineShalby)
created: 2026-10-01
branch: claude/cwe-labels
---

## Goal

Issue #19 (schema review feedback): seeds carried a hand-written `exploit.kind` and
`expected_effect` that nothing downstream acted on. Replace them with citable labels derived from
MITRE's CWE and CAPEC catalogues. Decided with Cathrine on 2026-09-30 after a first attempt (a
hand-written kind -> effect file, branch `claude/exploit-kinds`, kept but not used) turned out to
validate labels nothing reads.

## Current state (2026-10-01)

- **PR #26** into `claude/seed-harvester` (merge after #27), reviewer Jawed. Issue #19's
  description was rewritten to match (two tasks still open, below).
- Done: `vexds seed import-cwe` -> `resources/cwe_catalog.json` (CWE 4.20, CAPEC 3.9, 969
  weaknesses); samples carry `seed.cve.weaknesses` and `weakness_catalog`; `kind`/`expected_effect`
  dropped from the seed model, samples, harness.json and the run DB (current-format seed files still load, v2 seeds with `exploit:` do not; the
  DB column stays, NULL); the transitive SYNTH prompt names the weakness from MITRE (catch-all CWEs
  such as CWE-20 left out when a specific one is present); schema v2 drops `exploit`.
- Copilot's 2 findings on #26 fixed (README command, log entry type). Offline suite passes;
  `make test-slow` 175 passed on fresh images.

## Next steps

1. Merge after #27 and Jawed's review.
2. #19 open task: check the SYNTH prompt change on a real build (no build has used it yet). The
   template-injection seeds (banks, giskard-agents, ai-prompter) now get MITRE's broader
   "Code Injection" instead of SSTI, because they carry CWE-94 where the advisories list CWE-1336
   (#10). Jawed's temperature experiment (#22) is a natural place to compare.
3. #19 open task: decide whether to add the labels to the already-built `datasets/paper10*`
   (rebuild or migration).

## Gotchas

- `paper/latex/` is empty in this checkout; nothing in the code read `expected_effect`, but check
  the paper text before claiming it is unused there.
- Refresh the catalogue with `vexds seed import-cwe` (downloads MITRE's latest); commit the JSON.

## Relevant files

`src/vexds/spec/cwe.py`, `src/vexds/build/writer.py`, `src/vexds/build/synth_transitive.py`,
`tests/unit/test_cwe_labels.py`, wiki/log.md (2026-10-01 decision entry).

## Update, 2026-10-05

- PR #27 was merged. This branch is rebased onto `main` and force-pushed (was c07b6b4, now
  5bff327); PR #26 targets `main` and is mergeable. `make test-slow` on fresh images: 186
  passed. The pre-rebase state is kept locally as `backup/cwe-labels-before-rebase`.
- Jawed adopts this PR as is (P1 of the alignment review). It needs **one more rebase after his
  synth-targets PR**: that branch deletes `build/synth_transitive.py`, so the weakness line moves
  into his `build/prompt.py`, and the golden prompts are regenerated.
- The overview of every open branch and PR is in `handoff/2026-10-05-mutation-profiles.md` on `claude/mutation-profiles`.

## Update, 2026-10-11

- PR #33 was merged into `main` (016fb31). This branch is rebased onto it (backup of the previous
  state, local only: `backup/cwe-labels-before-rebase-2`).
- `build/synth_transitive.py` is gone; its weakness line now lives in `build/prompt.py`
  (`weakness_line`). In the new builder the hand-written class was only in the **PoC** prompt
  ("Vulnerability class: <kind> -> <effect>"), so "Weakness: <MITRE name>; attack patterns: <up to
  3 CAPEC>" replaces it there. The app prompt is unchanged (it already shows the CWE ids).
- Golden prompts regenerated: the 22 PoC snapshots change on that one line; no app snapshot
  changes. `tests/unit/test_prompt_builder.py`: the "effect class is a PoC concern only" test now
  checks the Weakness line.
- `build/writer.py` and `store/db.py`: kept #33's `poc.py` script record and dropped
  `expected_effect`, as before.

## Update, 2026-10-12: Jawed's review notes on #26 (`handoff/2026-10-11-review-cathrine-prs.md`)

- Blocking, done: unit tests for `weakness_line` (catch-all filter, 3-CAPEC cap, unknown and
  category CWEs, deprecated entries, id normalisation); the two contradictory `wiki/log.md`
  entries merged into one; a decision page (`wiki/decisions/2026-10-01-mitre-weakness-labels.md`);
  the PR description updated (2026-10-11).
- Should-fix, done: versioned MITRE URLs as defaults; CWE ids normalised; deprecated entries and
  categories skipped in the prompt; a catch-all CWE alone gets no attack patterns; a missing
  catalogue raises; `status` added to the sample's weakness entries.
- Not done: ranking CAPEC patterns by relevance; the catalogue size (432 KB) and up to 51 CAPECs
  per weakness in a sample.
- At merge: archive this handoff.

## Update, 2026-10-13: Jawed's review of #26

Rebased onto `main` after #31 (backup, local only: `backup/cwe-labels-before-rebase-3`).
- The decision page, log and this handoff now say: current-format seeds with `exploit` still load;
  v2 seeds with an `exploit:` block do not (v2 refuses unknown keys). The reference seed on #39 drops
  its block when both are merged: if #39 merges first, this PR's rebase removes it.
- Decision 12 in `wiki/decisions/2026-09-30-synth-targets.md` carries a superseded note pointing to
  `2026-10-01-mitre-weakness-labels`.
- `weakness_line([])` gives "" and the PoC prompt then has no Weakness line; the `import-cwe --help`
  text names the versioned defaults.

## Closed (2026-10-14)
PR #26 merged. What was still open moved to `handoff/2026-10-14-cathrine-open-work.md`.
