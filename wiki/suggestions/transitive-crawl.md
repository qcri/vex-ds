---
title: A systematic crawl for real transitive cases (advisories -> lockfiles -> dependency graph -> taint)
type: suggestion
status: draft
sources: [../raw/2026-10-20-advisory-crawl/README.md, ../raw/2026-10-21-transitive-crawl-pilot/README.md, ../raw/2026-10-25-codefirst-reading/README.md, transitive-discovery.md, ../sources/2026-10-15-transitive-pilot-torch.md, ../sources/2026-10-14-transitive-pilot-ply.md]
updated: 2026-10-25
updated_by: claude
---

Replaces hand-picking libraries ([[transitive-discovery]], four pilots) with a pipeline that finds
real apps P which reach a vulnerable library L only through another package M, and decides by
analysis, not by judgement, whether **a user of the app can supply the dangerous input**. Every
stage keeps its count, so the funnel itself ("this many apps lock a vulnerable L transitively, this
many reach it from user input") is a result. Agreed with Cathrine 2026-10-20. Stages 1, 2 and 2b
are built (`vexds crawl locks`, `vexds crawl callers`, 2026-10-21); stage 4 is Jawed's (below).

"User input" means **attacker-controlled input**: a request, an upload, a URL the app fetches and
what it returns, a downloaded file or model. Every CWE of `mutation_profiles.yaml` is an injection
weakness, so whether an attacker controls the input is exactly the line between `affected` and
VCCA.

## The flow
1. **Advisories.** Every reviewed PyPI advisory with a CWE of `mutation_profiles.yaml`; per entry:
   L, affected range, first fixed version, the vulnerable function (from the fix diff, as
   `vexds seed harvest` does). Done once: `raw/2026-10-20-advisory-crawl/` (2,151 entries, 765
   packages; 581 with a CWE whose effect V_dyn can observe today, 289 of them in the top 15,000 by
   downloads).
1b. **Sort the advisories** (by a person, from the advisory and its fix), into:
   - *hunt `affected`*: attacker input can reach the bug in a running Linux app;
   - *hunt `not_affected`*: the bug is real but a normal app's input is its own (a pickle of the app's
     own model, a local-only attacker): VCCA or VCNIEP candidates;
   - *out*: Windows-only (our sandbox is Linux), install-time tools (pip, wheel, virtualenv: the
     attacker is a package, not the app's input).
   Of the 20 most downloaded libraries, the newest affected releases give 7 to hunt `affected`
   (pyarrow, pyyaml, jinja2, pyjwt, fsspec, python-multipart, aiohttp), 4 `not_affected` (numpy,
   scikit-learn, pydantic-settings, setuptools) and 9 out. A CWE that V_dyn can observe is not
   enough.
2. **Apps whose dependency graph hides L behind M.** Two routes, compared:
   - *lockfile-first* (`vexds crawl locks`): code search for lockfiles holding L at an affected
     version, one query per (lock kind, L, release) since a query returns at most 1,000 results; the
     lock's edges say which package requires L; keep apps where L is required only by another
     package. 2026-10-21, 7 libraries x 3 releases x poetry/uv/pdm, 100 locks a query: 4,935 locks,
     **2,948 transitive**, 809 direct, 1,161 where the version belonged to another package;
   - *code-first*: code search for calls to L's vulnerable function inside published packages (M),
     then apps that import M and never call L's function themselves.
2b. **M calls the bug** (`vexds crawl callers`): each parent M, at the version the lock pins, is
   downloaded from PyPI and searched for the advisory's vulnerable call (tests apart). A dependency
   edge alone says little: nearly everything requires setuptools without calling `PackageIndex`.
   Checked by hand: pandas calls pyarrow's readers, langchain-core uses Jinja2's sandbox, whispers
   calls only `safe_load` (as in the PyYAML pilot). The patterns match broadly (every `yaml.load(`,
   `Loader=SafeLoader` included; pyarrow's `dataset(`; fsspec's `"reference"`), so the "M calls the
   bug" counts are upper bounds (#65 review).
3. **Versions at a commit.** The lockfile's git history gives when the path P -> M -> L first
   resolved L into the affected range, and when an upgrade cut it: the commit to analyse.
4. **Attacker input reaches it: CodeQL over the whole closure (Jawed, #23, 2026-10-21).** Jawed's test
   on three apps whose route a live run had established (kapitan, kubectl-mcp-server, nautobot): with
   CodeQL's default sources and every threat model, 0 of 3 found; the misses were an MCP tool call over
   stdio (not a source), a `multiprocessing` pool and an append into a collection, and a URL stored in the
   database and read in a Celery task picked by name. On peddie-hacks, with abjad and ply in the database,
   CodeQL found `q` reaching `abjad.Voice` but not `ply.yacc.yacc(picklefile=...)`, whose data comes from
   a file: the VCCA found by hand. So:
   - build the database over the app **with M and L** and take **L's dangerous argument as the sink**, not
     P's call into M (V_stat already builds the closure for transitive seeds:
     `verify/stat.py` `_stage_transitive_source_root`);
   - run **all threat models** (CLI, stdin, env, files, database) plus reusable rules for what CodeQL does
     not model: MCP tool parameters as input, `multiprocessing` and Celery hand-offs, appends into
     collections;
   - a path is a lead; **no path is unknown**, never `not_affected`; the not_affected reason comes from
     reading the code (a guard, a constant); apps CodeQL cannot analyse are counted;
   - cost: 20-80 s an app alone, more with M and L. Jawed's queries: asked for on #23.
   (This replaces the layer-by-layer models-as-data idea of the same day: one database over the closure
   kept the VCCA answer on peddie-hacks.)
5. **Confirm by running.** Install the app as locked and check the installed graph (SBOM). First a
   harmless run: an ordinary request, tracing whether M's and L's functions are called (as for ply,
   LocalAI and WeasyPrint); this decides, CodeQL only orders the candidates. Then vex-ds: a PoC that
   fires = `affected`. Live, unpatched cases go to Mohannad first (#23).
6. **Count every stage.**

## First results (2026-10-21, `raw/2026-10-21-transitive-crawl-pilot/`)
- **Lockfile-first finds the library, not the attack.** For pyarrow: 220 transitive locks, 207 where
  pandas (or streamlit, datasets) calls pyarrow's readers, 156 repos; 10 apps call
  `read_parquet`/`read_feather` themselves, all on their own files: **0 on an upload** (VCCA and
  VCNIEP candidates).
- **Code-first finds the attack, then checks the version.** Code search for an upload and an Arrow
  reader in the same file, then an exact pyarrow pin < 14.0.1: 15 repos, 7 `affected` candidates (2
  transitive), 6 VCCA, 1 unknown, 1 not through pyarrow. So for `affected` cases code-first goes
  first; lockfile-first remains the source of not_affected shapes and of the funnel.
- Nothing run yet; the next test is the harmless run with a marker. Live projects: disclosure rule (#23).

## Maintained projects only (Mohannad, #23, 2026-10-21)
**The rule now (Mohannad, #65, 2026-11-02):** activity, not stars. A commit on the default branch within 183 days,
5+ commits in 12 months, bot commits (dependabot, renovate, github-actions, `[bot]` accounts) not counted, not
archived, not a fork; stars recorded so the report can say how widely each case is used. What follows is how the
rule got there.

"Discard anything that isn't maintained; filter through the number of stars." Proposed bar (pending): 50+ stars,
a commit in the last 12 months, not archived; checked with one API call per repo, before any analysis. Every
candidate of the first runs fails it (the 7 pyarrow apps have 0-2 stars, RWS and resume-analysis 0). Code search
mostly returns small projects, so code-first should start from popular apps (repositories above the bar that use
FastAPI, Flask, Streamlit) and search inside them for an input reaching the vulnerable call.

**First run with the bar (2026-10-22, `raw/2026-10-22-codefirst-maintained/`):** pyarrow, 1,580 repos with an
upload and an Arrow reader, 27 maintained, 0 vulnerable today. (Made by the stars version of the code, `be5177d`:
HEAD cannot re-run it, and `--refilter` refuses its funnel, which has no `deps_checked.rule`.) A two-year-old CVE is fixed in maintained projects;
those that get pyarrow through pandas were vulnerable at commits before the fix, so for older CVEs stage 3 (the
version at a commit, resolved as of the commit's date) is where maintained cases come from (asked on #23).

**Activity instead of stars, read by hand (2026-10-25, `raw/2026-10-25-codefirst-reading/`):** maintained means a
commit within 183 days and 5+ commits in a year (stars recorded only). pyjwt: 171 maintained repos with a vulnerable
pin; fsspec: 22, plus 50 from a search aimed at web routes. Read without running anything: **0 `affected`**,
7 VCCA-shaped (six fsspec apps that open references they made; os2mo's JWKS URL from its own settings), the rest
operator-only or not relevant. pyarrow under the same rule gave one, scout (`raw/2026-10-22-harmless-run-scout/`):
an `affected` candidate (steps 1-5 of [[real-world-labelling]] passed, step 6 open: no PoC has fired in vex-ds); its PoC hits the same `poc_client` blocker as Convolve (#5). A client-supplied reference does exist in
titiler-multidim (then titiler-xarray) before 2025-01-09: a maintained project at a past commit, so stage 3; also
an `affected` candidate, step 6 open (0 of 4 generated PoCs admitted, #63). A harmless marker run shows the data
flow, not that the exploit works.

**Corrected counts (2026-11-02, `raw/2026-11-02-codefirst-rerun/`, #65 review).** The 10-22 and 10-25 counts
above include hits in committed virtualenvs (`site-packages/`, the library's own code), miss pins in hashed
requirement files, and count bot commits as activity. Rerun from the same cache with all three fixed:
pyjwt 171 → **167** (−13 virtualenv-only, +6 hashed pins, +3 whose lookup failed on 10-25), fsspec 22 → **19**,
fsspec-services 50 and pyarrow 1 unchanged. The earlier funnel steps shrink more: pyjwt 2,415 → 1,275 repos found,
1,029 → 818 maintained; fsspec 1,496 → 278 and 238 → 127. The 10-25 reading (0 `affected`) stands: the 13 pyjwt
repos removed are the virtualenv `jku` hits it had already set aside.

**Lesson: code search finds who uses a library, rarely a place where a stranger controls the input.** The
feature behind a CVE is often used by people processing their own data (Kerchunk references: climate pipelines)
or fed from configuration (a JWKS URL). Such searches are a good source of VCCA shapes; `affected` cases need a
search that starts from the input (a route, an upload, a URL parameter) and a library feature built to take it.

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
  it cannot analyse is counted, not dropped. Large M (pandas, langchain) take minutes, once a version.
- Stage 2b skips distributions over 60 MB (ML frameworks), counted as such; the first run, which
  kept every download, filled 13 GB.
- Taint paths can be infeasible (py-reach's lesson, [[real-app-method]]): stage 5 keeps a person
  and a PoC.

## Pilot
Stages 1-5 as `vexds crawl` subcommands on the 20 most-downloaded libraries with an observable-CWE
advisory (7 kept after 1b); report the funnel and the cases, then decide whether to scale. Since only
7 of 20 survive 1b, scaling means going further down the download ranking. Split (2026-10-21):
Cathrine stages 1-3 and 5; stage 4 with Jawed's queries (#23).

## See also
- [[transitive-discovery]] - the hand-picked pilots this replaces
- [[2026-10-15-transitive-pilot-torch]] - where an `affected` case came from (a user picks the model)
- [[real-app-method]] - py-reach and the direct-dependency method (#5)
