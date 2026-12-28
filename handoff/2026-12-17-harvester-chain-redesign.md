---
topic: rethink how the harvester finds the chain entry point -> root cause -> sink -> effect
status: in-progress
owner: Cathrine (with Claude)
created: 2026-12-17
branch: claude/root-cause-judge (code; based on #187), vex-ds-v4-hs/catherine-handoffs (docs)
---

For Catherine, from Jawed (written with Claude, session 9522fd35).

## Goal

The harvest scale test showed that harvested seeds usually point at the wrong code: of 32 checkable CVEs never
admitted, 27 had a wrong sink or witness in the seed (`wiki/sources/2026-12-13-harvest-scale-run.md`). We think
the harvester should find the vulnerable chain in the library link by link, starting from the fix:
**entry point → root cause → sink → effect**.

**Everything on the proposal page is our idea, not a decision.** We would like your own take: keep it, change it,
or replace it. Write your view on `wiki/suggestions/harvester-chain-redesign.md` (section "Disputed / another
take") or on a page of your own. Only the three points under "Decided by Jawed" on that page are settled.

## Current state (what is done, what is verified)

- **Findings (verified on 16 seeds against their fix commits):** the sink ranker (`harvest/capi.py`) favours
  public names found in advisory or patch text; the witness comes from the CWE number (`harvest/facts.py:125`);
  the root cause (`sink.vulnerable_functions`) and the sink (`sink.harmful_calls`) are [human] fields that the
  harvester never fills, empty in every harvested seed. Reports:
  `wiki/raw/2026-12-13-harvest-scale/seed-sink-investigation-2026-12-16/out/gA.md`, `gB.md`.
- **The root-cause tool exists:** `vexds seed vulnerable-functions` (`harvest/vulnfuncs.py`, #146/#149) gave the
  exact root cause for 11 of the 16 audited seeds; today's `fq_call` matched for 3. It prints only and
  `seed harvest` never calls it. Evaluation: `.../harvester-rethink-2026-12-16/out/vulnfuncs.md`.
- **Background reports** in `wiki/raw/2026-12-13-harvest-scale/harvester-rethink-2026-12-16/out/`:
  `harvester.md` (how the harvester works today), `design-history.md` (why the fields are what they are),
  `paper-2608.03134.md` (CLEAR), `paper-2612.00291.md` (PrismVul: AST diff + LLM labels each changed function
  root cause / supporting fix / incidental), `root-cause-techniques.md` (literature survey),
  `reachability-tools.md` (call-graph tools other than CodeQL; nothing was run), `vdyn-witnesses-probes.md`
  (new witnesses, and probes that are "recorded only").
- **Pictures:** `wiki/raw/2026-12-13-harvest-scale/pages/seed-anatomy.html` (the chain model, the bug flavours,
  the termux-sync case) and `pages/harvester-rethink.html` (harvester today vs proposed). Offline copies, open
  them in a browser. Jawed also has a whiteboard ("Root Cause Finder Board") and these pages as claude.ai
  artifacts; ask him to share them if you want the live versions.
- **Decided by Jawed:** a `chain` block with `entry_point`, `root_cause`, `sink`; affected version = newest
  release with the bug; an entry kind (call, HTTP route, gRPC, CLI, callback).

### 2026-12-20 (Cathrine with Claude): step 2, root-cause judge

- `vexds seed vulnerable-functions --judge` (`harvest/rootcause.py`, branch `claude/root-cause-judge`, aa65848a, not
  pushed): the model labels each changed function root_cause / supporting_fix / incidental from its own diff; a removed
  function is diffed against its most similar added successor. `packaging` declared in `pyproject.toml`.
- Answer key `tests/fixtures/harvest-audit/root-causes.yaml` (the 20 seeds of `vulnfuncs.md` §2). Judge 17 exact + 2
  correct empties + 1 miss (octoprint), rules 13 exact. Prompt tuned on these, so optimistic. Held out on the 16
  hand-listed dataset seeds: 10 of 14 same as the hand list (rules 9).
- Finding: the judge names the def with the added check (copier `_render_template`, pyjwt `PyJWKClient.__init__`); the
  hand lists (VCNP targets) name what that check guards. So `chain.root_cause` (judge) and the VCNP list (root cause
  plus its guarded defs, rule 4) are different fields. Run notes: `~/vexds-work/root-cause-2026-12-20/NOTES.md`.

## Next steps

1. Read the proposal page and the reports above; form your own view.
2. The field rename and the clean-up of unused seed fields are Jawed's part
   (`handoff/2026-12-14-seed-format-cleanup-185.md`). Not required from you: if you come across something
   to clean while you work, clean it.
3. Suggested experiments, cheapest first (yours to change):
   - Run `vexds seed vulnerable-functions --json` on the 16 audited seeds and compare with gA/gB (needs
     `packaging` installed, see Gotchas). Try the PrismVul-style labelling of the candidates.
   - Try the dynamic sink idea by hand on termux-sync (sink inside the root cause) and wsgidav (sink in a caller):
     audit hook + call tracer, affected vs fixed wheel, marker string in the input.
   - Walk up from the root cause with a call graph (PyCG 2.0 or the Pysa dump) on a few seeds.
4. Then a decision page in `wiki/decisions/` for the design, and code through PRs (Jawed sees each before it goes out).

## Gotchas / do not repeat

- `vexds seed vulnerable-functions` crashes as shipped: `packaging` is imported by `harvest/sources.py` but not
  listed in `pyproject.toml`. Install it into a side path, not the venv, until that is fixed.
- It needs a GitHub token (`gh auth token`) or the 60 calls/hour limit leaves fix commits unread.
- The 16 audited seeds are the only ground truth we have, and the tool's rules were tuned on 20 hand-listed seeds.
- "Entry point" and "sink" are reserved in `wiki/decisions/2026-11-24-paper-terminology.md` (item 7 and the term
  table); the rename amends it (see the #185 handoff).
- Never reject a seed only because a static call-graph tool finds no path.
- `wiki/raw/` is immutable. Docker only through the shared lock (`AGENTS.md`).

## Relevant wiki pages and files

- `wiki/suggestions/harvester-chain-redesign.md`, `wiki/sources/2026-12-13-harvest-scale-run.md`,
  `wiki/concepts/vulnerable-functions-from-fix.md`, `wiki/decisions/2026-10-25-vcnp-vulnerable-functions.md`,
  `wiki/decisions/2026-11-24-paper-terminology.md`
- `src/vexds/harvest/` (`capi.py`, `facts.py`, `judge.py`, `vulnfuncs.py`, `sources.py`), `src/vexds/spec/v2.py`
  (`Sink`), `src/vexds/build/mutate.py` (VCNP, VCCA), `src/vexds/build/context.py` (caller walk)
- `handoff/2026-12-17-harvest-scale-results.md`, `handoff/2026-12-14-vdyn-new-witnesses.md`, issue #184
