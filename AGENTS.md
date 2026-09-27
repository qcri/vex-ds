# AGENTS.md: working on VEX-DS with several agents

Read this before doing anything in the repo. It applies to every agent
(Claude Code, Codex, Cursor, subagents) and to humans working alongside them.

## Where things live

| Path | Purpose |
|---|---|
| `wiki/` | Shared knowledge base. Start at `wiki/index.md`; rules in `wiki/SCHEMA.md`. |
| `handoff/` | Work passed between agents or sessions. One file per open piece of work. |
| `paper/` | The methodology paper (LaTeX, figures, generated tables). |
| `wiki/raw/v3-docs/` | The old `docs/` folder (PIPELINE, HANDOFF, NOTE ...), kept as immutable wiki sources. Its paths predate the `src/` layout: see `wiki/decisions/2026-09-27-src-layout.md`. |
| `src/vexds/` | The framework package. One `vexds` CLI (`src/vexds/cli/`) is the only entry point. |
| `configs/` | Run settings: which VEX generators to score, NAT compose and env. |
| `tests/` | `unit/`, `integration/` (Docker, marked `slow`), `fixtures/` (the only seeds and apps shipped). |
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
- Numbers used in `paper/` must be produced by a `vexds report` (or other `vexds`) command.
- New entry points are `vexds` subcommands (`src/vexds/cli/commands.py`), not loose scripts.
- After changing framework code, run `make test-slow` with fresh images (`docker rmi` the `*-v<version>` tags), or the Docker tests run stale in-container code.
- `wiki/raw/` is immutable: add files, never edit them.
- Restructuring proposals live in `wiki/suggestions/`. Do not move code without a decision page in `wiki/decisions/`.
