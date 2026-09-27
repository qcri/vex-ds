# AGENTS.md: working on VEX-DS with several agents

Read this before doing anything in the repo. It applies to every agent
(Claude Code, Codex, Cursor, subagents) and to humans working alongside them.

## Where things live

| Path | Purpose |
|---|---|
| `wiki/` | Shared knowledge base. Start at `wiki/index.md`; rules in `wiki/SCHEMA.md`. |
| `handoff/` | Work passed between agents or sessions. One file per open piece of work. |
| `paper/` | The methodology paper (LaTeX, figures, generated tables). |
| `wiki/raw/v3-docs/` | The old `docs/` folder (PIPELINE, HANDOFF, NOTE ...), kept as immutable wiki sources. Code comments still cite `docs/<file>`: look here. |
| `pipeline/vexds/` | The pipeline package. `experiments/` holds the RQ scripts. |
| `seeds/`, `apps/`, `examples/` | Inputs: CVE seeds, transitive fixtures, hand-crafted programs. |
| `datasets/`, `results/` | Outputs. Empty and git-ignored in this repo. |

## Session start checklist

1. Read `wiki/index.md` and the pages relevant to your task.
2. List `handoff/`. If a file there matches your task, read it and claim it (below).
3. Check `git status` and `git log -5` so you do not redo recent work.

## Handoffs

- File name: `handoff/YYYY-MM-DD-<short-topic>.md`.
- To **claim**, set `owner:` and `status: in-progress` in the front matter and commit that alone.
- When done, set `status: done`, file anything reusable into the wiki (and log it),
  then move the file to `handoff/archive/`.
- Suggested template:

```markdown
---
topic: <short topic>
status: open | in-progress | blocked | done
owner: <agent or person, empty if unclaimed>
created: YYYY-MM-DD
branch: <git branch, if any>
---

## Goal
## Current state (what is done, what is verified)
## Next steps
## Gotchas / do not repeat
## Relevant wiki pages and files
```

## Parallel work

- One agent, one branch (or one `git worktree`). Branch name `<agent-or-person>/<topic>`.
- Never edit the same file as another in-progress handoff. If you must, coordinate through that handoff file.
- Knowledge goes into `wiki/` following `wiki/SCHEMA.md`, not into chat or ad hoc notes.
- Commit small and often. Commit messages say what changed and why.

## Ground rules for this repo

- Do not commit datasets or run outputs. `datasets/` and `results/` are ignored on purpose.
- Numbers used in `paper/` must be produced by a script in `experiments/`.
- `wiki/raw/` is immutable: add files, never edit them.
- Restructuring proposals live in `wiki/suggestions/`. Do not move code without a decision page in `wiki/decisions/`.
