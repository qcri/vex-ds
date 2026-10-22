# CodeQL taint on three real apps, alone and guided by py-reach's route (2026-10-21)

Question (Cathrine, #23, 2026-10-20): would CodeQL taint hold up for stage 4 of the transitive crawl
(`wiki/suggestions/transitive-crawl.md` on `claude/transitive-discovery`)? Tested on the three real
apps where py-reach and a live run gave the true route (S3a, `wiki/raw/py-reach/s3a-2026-09-30/`),
at the same commits. Static only: nothing was run but CodeQL 2.25.6 (the vexds harness image).

| App | Commit | Sink (known) | True route (S3a verdict) |
|---|---|---|---|
| kapitan | `9921d31253f763a70097e985af0dee4b996a3069` | `git.Repo.clone_from`, `kapitan/dependency_manager/base.py:141` | CLI -> inventory -> pool worker -> `fetch_git_dependency` -> `fetch_git_source` -> sink |
| kubectl-mcp-server | `0c7fb95d0e5670cd5a2fa8499639503c6bfaa4ef` | `subprocess.run(shell=True)`, `kubectl_mcp_tool/minimal_wrapper.py:138` | MCP request over stdio -> `process_natural_language` -> `run_kubectl_command` -> sink |
| nautobot | `13aff79f9a74b635d6db30c781409cb9cd993e10` | `git.Repo.clone_from`, `nautobot/utilities/git.py:65` | REST -> stored repo -> Celery task -> `ensure_git_repository` -> `GitRepo.__init__` -> sink |
| control | our banks parent app (`control/app.py`, `http.server`) | `banks.Prompt` | request body -> `Prompt(body)` |

Queries (`../`): `Remote.ql` (CodeQL's remote sources), `AnyInput.ql` (every threat model: CLI,
stdin, env, files, database), `Route.ql` (sources = parameters of the route's functions; plus a
flow step for `pool.<map>(partial(g, ...), items)`). Per app: `route.json` (from the S3a verdict),
`generated.qll` (`make_qll.py`), one CSV per query.

## Results
| App | Remote | Every threat model | Route-guided |
|---|---|---|---|
| control | found | found | (not run) |
| kapitan | 0 | 0 to the sink | worker half: `fetch_git_dependency(dep_mapping)` -> `fetch_git_source(source)` -> sink. The pool step matches; the data is lost before it, at `git_deps[source_uri].append(item)` (`base.py:68`) |
| kubectl-mcp-server | 0 | 8 hits on `subprocess.run` calls, all from `os.environ` / test files, none carrying the command | **full**: `process_natural_language(query)` -> `run_kubectl_command(command)` -> `minimal_wrapper.py:139` |
| nautobot | 0 | 0 | last hop: `GitRepo.__init__(url)` -> sink. Upstream the URL is a field of a DB record (`repository_record.remote_url`) read in the Celery task |

CodeQL alone found 0 of 3 true routes: process boundaries (pool worker, Celery), input channels it
does not model (MCP over stdio, a config file), data stored and read later. The route supplies the
entry CodeQL lacks (kubectl) and marks the cross-process hops; the breaks left are data ones
(collection appends, model fields) that need generic flow steps. A full path is not exploitable by
itself: nautobot validates the URL scheme before the call (S3a case 06). Cost: 20-80 s per app.

Rerun: `../run.sh` (see its header).
