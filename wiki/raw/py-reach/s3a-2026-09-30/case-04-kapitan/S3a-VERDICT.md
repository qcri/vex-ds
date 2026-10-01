# Case 04 — kapicorp/kapitan + GitPython 3.1.24 (CVE-2022-24439) — S3a result

**py-reach verdict: REACHABLE** — confirmed by manual verification of every unresolved hop.
**Status: S3a DONE.** (Step 3 / PoC not started, by instruction.)

## What was run

| Item | Value |
|---|---|
| App | kapicorp/kapitan @ `9921d31253f763a70097e985af0dee4b996a3069`, reclass submodule @ `5246e6af973df7b5375af2aa0765b7664d4e88d7` |
| Install | `pip install -e .` (setup.py reads kapitan's own `requirements.txt` lock) → **gitpython 3.1.24** |
| Integrity | 74 tracked .py files, sha256 identical before/after; `git status` clean (`evidence/`) |
| Interpreter | CPython 3.10.14 (`/opt/py310`) in lab guest `memsbom-vm2` |
| Drive | `evidence/drv_kapitan.py`: pip's generated `kapitan` console script, line for line, running `kapitan compile --fetch` on an inventory with one `type: git` dependency (upstream `tests/test_resources/.../nginx.yml` shape). Dependency = **harmless local bare repo**; no exploit payload. |
| Runtime proof | `evidence/run-driver.txt`: `Dependency /home/lab/kap_dep.git: fetching now` → `successfully fetched`; the dependency README landed in `components/dep`. Those log lines bracket `Repo.clone_from` in `fetch_git_source` (`base.py:139–142`). |
| Dump | `manual_sbom_mem/lab/dumps/vexds_c04_kapitan.elf` (4.3 GB), PID **48254** |
| py-reach | v0.2.0, `analyze --app kapitan --modules kapitan,git,__main__ --no-instances`, target `git.repo.base.Repo.clone_from` |
| Preflight | 1301 modules in sys.modules, 42 belonging to kapitan — warm dump |
| Audits | T1–T5 **PASS**; line numbers 2496/2503 plausible, **0 real errors**, 0 callee-not-near-line |

## The full chain (entry point → sink)

| # | Caller → callee | Where | Established by |
|---|---|---|---|
| 1 | `kapitan.cli.main` → `trigger_compile` | `cli.py:628` `args.func(args)` | **manual** — py-reach: unresolved (local-variable). Source: `cli.py:134` `compile_parser.set_defaults(func=trigger_compile, name="compile")`; argv is `compile`. |
| 2 | `trigger_compile` → `kapitan.targets.compile_targets` | `cli.py:75` | **manual** — py-reach: unresolved (unmodelled-stack, a many-keyword call). Source: direct call to the global imported at `cli.py:28` `from kapitan.targets import compile_targets`. |
| 3 | `compile_targets` → `fetch_dependencies` | `targets.py:131` (and `:150`) | **py-reach, static edge** |
| 4 | `fetch_dependencies` → `fetch_git_dependency` | `base.py:85` + `base.py:89` | **manual** — py-reach sees `functools.partial.__init__` at L85 and an unresolved `pool.imap_unordered` at L89. Source: L85 `git_worker = partial(fetch_git_dependency, save_dir=…, force=…)`; L89 `pool.imap_unordered(git_worker, git_deps.items())`. Runs in a **spawned pool worker**. |
| 5 | `fetch_git_dependency` → `fetch_git_source` | `base.py:104` | **py-reach, static edge** |
| 6 | `fetch_git_source` → `git.repo.base.Repo.clone_from` | `base.py:141` `Repo.clone_from(source, save_dir)` | **py-reach, static edge** — the sink |

Runtime corroboration for the whole chain: kapitan's own log lines from step 6 appeared.

Taint: `source` = `item["source"]` of a `dependencies:` entry in the inventory YAML
(`base.py:47–51`), passed through unchanged to step 6. Unlike case 06 there is **no scheme
allow-list**: any string, including `ext::…`, reaches `clone_from`.

## VERIFY QUEUE — worked

- **TIER 0 "probable chain closures": 30 items, all rejected as name collisions.** The
  backward set contains GitPython's own `Submodule.update` / `Submodule.add`, so every
  unresolved `x.update()` / `x.add()` was flagged.
  - 7 in kapitan: receivers are `sha256()` (`utils.py:358`), `**kwargs` dicts
    (`refs/base.py:85`, `refs/base64.py:67`), a dict / `yaml.load` result (`resources.py:320,333`),
    `set()` (`lint.py:105,148`). None can be a `Submodule`.
  - 23 inside GitPython / stdlib: builtins (`isinstance`, `TypeError`, `ValueError`),
    `os.environ.copy()`, sets, `_OMD`. Internal to the library; cannot add an application entry.
    `git/objects/util.py:452 visited.add` checked by hand: `visited` is a set in the enclosing
    traversal.
- The three hops that *do* matter (rows 1, 2, 4 above) were not in TIER 0; they were found by
  tracing the unresolved edges out of `kapitan.cli.main`, `trigger_compile` and
  `fetch_dependencies` in `results/kapitan.json`.

## Also on the backward route (not application code)

`git.Repo.create_submodule`, `Submodule.add`, `Submodule.update`, `Submodule._clone_repo`
reach `clone_from` inside GitPython. kapitan calls none of them.

## Files

    evidence/  git-head, sha256-before/after, pip-freeze, provenance, drv_kapitan.py,
               demo-target.yml, run-driver.txt, pid.txt, dump-time.txt
    results/   kapitan.json (graph), kapitan.html (render), kapitan.txt, kapitan.run.log
