# Wiki schema: how agents maintain this knowledge base

This is a persistent, LLM-maintained wiki in the style Andrej Karpathy described
("LLM wiki"): instead of re-reading raw documents on every question, agents
**compile** knowledge once into interlinked markdown pages and keep them current.
Humans curate sources and ask questions. Agents do the writing, cross-linking
and bookkeeping.

## Three layers

| Layer | Path | Who writes | Mutable? |
|---|---|---|---|
| Raw sources | `raw/` plus the repo itself (code, `datasets/*/spec/`, run outputs, `paper/`) | humans / upstream | **never edited by the wiki** |
| Wiki pages | `sources/`, `concepts/`, `entities/`, `decisions/`, `suggestions/` | agents | yes |
| Schema | this file | humans + agents by agreement | rarely |

`index.md` is the catalog of every page. `log.md` is the append-only history.

## Page types

| Folder | One page per... | Example |
|---|---|---|
| `sources/` | ingested raw source (a doc, paper, run report, CVE advisory) | `sources/2026-09-27-paper10-synth-rerun.md` |
| `concepts/` | idea, method or mechanism | `concepts/transitive-fixture-p-m-l.md`, `concepts/verifier-gate.md` |
| `entities/` | concrete thing: seed/CVE, library, tool, dataset run | `entities/cve-2020-14343-pyyaml.md`, `entities/codeql.md` |
| `decisions/` | a decision taken, with the reason and date (ADR style) | `decisions/2026-09-27-src-layout.md` |
| `suggestions/` | proposals not yet decided | `suggestions/repo-restructure.md` |

File names: lowercase kebab-case, `.md`. Decisions are prefixed with the ISO date.

## Page format

```markdown
---
title: Human readable title
type: source | concept | entity | decision | suggestion
status: draft | stable | superseded
sources: [../raw/v3-docs/PIPELINE.md, ../../datasets/paper10/build.log]   # what this page is compiled from
updated: 2026-09-27
updated_by: <agent or person name>
---

One-paragraph summary first. Then details.

## See also
- [[verifier-gate]]  - why it is related
```

- Link pages with `[[page-name]]` (file name without `.md`). Dangling links are allowed:
  they mark a page worth writing.
- Every non-obvious claim cites a source path (and line or section when useful).
- When a page is replaced, set `status: superseded` and link the replacement. Do not delete.

## Operations

**Ingest** (a new source arrives):
1. Put external files in `raw/` (PDFs, exports, notes). Repo files are cited in place.
2. Write or update `sources/<name>.md` with a summary and key facts.
3. Update every affected `concepts/`, `entities/`, `decisions/` page. One source often touches many pages.
4. Add new pages to `index.md`.
5. Append a line to `log.md`.

**Query** (someone asks a question):
1. Read `index.md`, then the relevant pages. Go to raw sources only to verify.
2. If the answer is reusable, file it back as a page (or a section of one) and log it.

**Lint** (periodic health check):
- Contradictions between pages, stale claims newer sources overturn, orphan pages
  missing from `index.md`, dangling `[[links]]` worth writing, pages without sources.
- Record the lint pass in `log.md`, fix what is safe, list the rest under "Open issues" in `index.md`.

## Multi-agent rules

Several agents may work on the wiki at once. To avoid clobbering:

1. **Pull before writing.** Re-read a page right before editing it.
2. **Small, page-scoped commits.** One ingest or one topic per commit, message `wiki: <op> <topic>`.
3. **`log.md` and `index.md` are append-mostly.** Add lines, do not reorder or rewrite others' lines.
   On a merge conflict in either file, keep both sides.
4. **Claim big edits.** Before restructuring a page or a folder, add a line to `index.md`
   under "In progress" (`- <page> - <agent> - <date>`), remove it when done.
5. **Disagreement goes on the page.** If you think a page is wrong, add a "Disputed" section
   with your evidence instead of silently overwriting another agent's claim.
6. Hand work over through `../handoff/`, not through the wiki (see `../AGENTS.md`).
