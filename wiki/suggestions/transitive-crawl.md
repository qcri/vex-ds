---
title: A systematic crawl for real transitive cases (advisories -> lockfiles -> dependency graph -> taint)
type: suggestion
status: draft
sources: [../raw/2026-10-20-advisory-crawl/README.md, transitive-discovery.md, ../sources/2026-10-15-transitive-pilot-torch.md, ../sources/2026-10-14-transitive-pilot-ply.md]
updated: 2026-10-20
updated_by: claude
---

Replaces hand-picking libraries ([[transitive-discovery]], four pilots) with a pipeline that finds
real apps P which reach a vulnerable library L only through another package M, and decides by
analysis, not by judgement, whether **a user of the app can supply the dangerous input**. Every
stage keeps its count, so the funnel itself ("this many apps lock a vulnerable L transitively, this
many reach it from user input") is a result. Agreed with Cathrine 2026-10-20; not built.

## The flow
1. **Advisories.** Every reviewed PyPI advisory with a CWE of `mutation_profiles.yaml`; per entry:
   L, affected range, first fixed version, the vulnerable function (from the fix diff, as
   `vexds seed harvest` does). Done once: `raw/2026-10-20-advisory-crawl/` (2,151 entries, 765
   packages; 581 with a CWE whose effect V_dyn can observe today, 289 of them in the top 15,000 by
   downloads).
2. **Apps whose dependency graph hides L behind M.** Two routes, compared:
   - *lockfile-first*: code search for lockfiles holding L at an affected version; the lock's edges
     say which package requires L; keep apps where L is required only by another package;
   - *code-first*: code search for calls to L's vulnerable function inside published packages (M),
     then apps that import M and never call L's function themselves.
3. **Versions at a commit.** The lockfile's git history gives when the path P -> M -> L first
   resolved L into the affected range, and when an upgrade cut it: the commit to analyse.
4. **User input reaches it.** Taint analysis (CodeQL, already V_stat's engine): sources = what a
   user controls (request parameters and bodies, uploaded files, form fields, chat messages, CLI
   arguments, via CodeQL's remote-flow sources for Flask, FastAPI, Django); sink = P's call into M.
   A path = candidate `affected`; no path = a candidate `not_affected` shape (guard, constant,
   never called), with the reason.
5. **Confirm by running.** Install the app as locked, check the installed graph (SBOM), then
   vex-ds: a PoC that fires = `affected`. Live, unpatched cases go to Mohannad first (#23).
6. **Count every stage.**

## Where the dependency graphs come from
The path P -> M -> L in a dependency graph is the transitive case; each stage reads one graph.

| Stage | Graph | Source |
|---|---|---|
| 2 | the app's graph, with edges | `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pdm.lock` |
| 2 | the app's graph rebuilt, when it has only `requirements.txt` / `pyproject.toml` | `uv pip compile --exclude-newer <commit date>` or `pip install --dry-run --report` in the sandbox |
| 2 | M's graph per version (which M versions pull which L versions) | deps.dev `:dependencies`, PyPI `requires_dist` |
| 2 | the declared graph, as a cheap first filter | GitHub dependency-graph SBOM API |
| 3 | the graph at each commit | the lockfile's git history |
| 5 | the installed graph (what is really there; catches vendored copies, extras) | Syft SBOM or `pipdeptree` on the installed environment |

A `pip freeze` has versions but no edges: it hides that L came through M (the ply pilot), so a
freeze is resolved again (row 2) and confirmed on the installed environment (stage 5).

## Limits
- GitHub code search: about 10 queries a minute, at most 1,000 results a query, default branches
  as they are now; batches and a cache.
- Resolving "as of a date" is reliable with uv's `--exclude-newer`; pip cannot.
- CodeQL needs each app's source, takes minutes a repo, and does not cover every framework; an app
  it cannot analyse is counted, not dropped.
- Taint paths can be infeasible (py-reach's lesson, [[real-app-method]]): stage 5 keeps a person
  and a PoC.

## Pilot
Stages 1-5 as a `vexds` subcommand, run on the 20 most-downloaded libraries with an observable-CWE
advisory; report the funnel and the cases, then decide whether to scale. About 2-3 days, most of it
stage 4.

## See also
- [[transitive-discovery]] - the hand-picked pilots this replaces
- [[2026-10-15-transitive-pilot-torch]] - where an `affected` case came from (a user picks the model)
- [[real-app-method]] - py-reach and the direct-dependency method (#5)
