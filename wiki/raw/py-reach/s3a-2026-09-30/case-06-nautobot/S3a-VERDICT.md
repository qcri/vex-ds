# Case 06 — nautobot/nautobot + GitPython 3.1.29 (CVE-2022-24439) — S3a result

**py-reach verdict: REACHABLE** (25 application functions reach `git.repo.base.Repo.clone_from`).
**Manual verification: REACHABLE confirmed — but the chain py-reach printed for the `sync`
endpoint is path-infeasible, and the route that actually executed goes through a Celery task
py-reach cannot see.** Details below.
**Status: S3a DONE.**

## What was run

| Item | Value |
|---|---|
| App | nautobot/nautobot @ `13aff79f9a74b635d6db30c781409cb9cd993e10` (1.5.8-beta.1) |
| Install | exact pins exported from nautobot's own `poetry.lock` (119 packages, main group) → **gitpython 3.1.29**, Django 3.2.16, Celery 5.2.7; then `pip install --no-deps -e .` |
| Integrity | 639 tracked .py files, sha256 identical before/after; `git status` clean |
| Services | PostgreSQL 12 + Redis in the lab guest; `nautobot-server runserver` (web) + `nautobot-server celery worker --pool solo` |
| Drive | REST API as an admin token: `POST /api/extras/git-repositories/` (remote_url = a **harmless local repo served over HTTP**), then `POST …/{id}/sync/`. No exploit payload. |
| Runtime proof | worker log: task `pull_git_repository_and_refresh_data[a702db8e…]` received 11:52:59.287, succeeded; `GIT_ROOT/lab-dep/` contains `.git` + the README; both JobResults `completed` (`evidence/run-driver.txt`) |
| Dump | `vexds_c06_nautobot.elf`, **worker PID 54575** (`--pool solo`: the task runs in the dumped process) |
| Preflight | 2670 modules, 279 belonging to nautobot — warm |
| Audits | line numbers: 8422 plausible, **0 real errors**. T2–T6 pass; **T1 FAIL for `ipc` edges only** (0/77 resolvable — see "py-reach defects") |

Deviation recorded: `--pool solo` instead of Celery's default prefork pool, so the task body
executes in the PID that was dumped. Code path is identical; only the process model differs.

## The route that actually executed (entry → sink)

| # | Caller → callee | Where | Established by |
|---|---|---|---|
| 1 | REST create → `GitRepository.save()` → `transaction.on_commit(on_commit_callback)` | `extras/models/datasources.py` | framework (Django/DRF) + runtime: task received 0.2 s after the create call |
| 2 | `on_commit_callback` → `enqueue_pull_git_repository_and_refresh_data` | `datasources.py:165` | **py-reach, dynamic edge** (function-local import at `:155`); source agrees |
| 2′ | (alternative entry) `GitRepositoryViewSet.sync` → same function | `extras/api/views.py:399` | **py-reach, static edge** |
| 3 | → `enqueue_git_repository_helper` → `JobResult.enqueue_job` | `git.py:79`, `git.py:60` | **py-reach, static edges** |
| 4 | web → Redis broker → worker → `pull_git_repository_and_refresh_data` | Celery | cross-process; **runtime** (worker log) |
| 5 | `pull_git_repository_and_refresh_data` → `ensure_git_repository` | `extras/datasources/git.py:149` | **manual** — py-reach has **no edges at all** out of this function (see defects). Source: a direct call to the module-level function defined at `git.py:262`. |
| 6 | `ensure_git_repository` → `GitRepo.__init__` | `git.py:278` `GitRepo(to_path, from_url)` | **py-reach, static edge** |
| 7 | `GitRepo.__init__` → `git.repo.base.Repo.clone_from` | `utilities/git.py:65` | **py-reach, static edge** — the sink |

## The chain py-reach printed — and why it is wrong for `sync`

py-reach's first chain was:

    GitRepositoryViewSet.sync → enqueue_pull… → enqueue_git_repository_helper → JobResult.enqueue_job
      --dynamic--> get_job (models/jobs.py:721) → get_jobs → _get_job_source_paths
      → ensure_git_repository (jobs.py:976) → GitRepo.__init__ → clone_from

`get_job` at `models/jobs.py:721` runs only inside
`if obj_type.app_label == "extras" and obj_type.model.lower() == "job":` (`:706`).
A Git sync passes the **GitRepository** content type (`datasources/git.py:59`), so that branch is
false: **the printed chain cannot execute for `sync`.** py-reach's graph is context-insensitive
and joined `sync → enqueue_job` with `enqueue_job → get_job`, which holds only when a Job is run.

That second half is still a **real, separate route**: running a Job (`JobViewSet.run`,
`JobView.post`, `_run_job`, …) → `get_job` → `_get_job_source_paths` clones every Git repository
whose `provided_contents` includes `extras.job` (`jobs.py:968–976`). It was not exercised in the
lab (the lab repository provides no Jobs).

## The 25 application functions py-reach reports

Entry-point-like ones: `GitRepositoryViewSet.sync`, `GitRepository.save.on_commit_callback`,
`JobViewSet.run`, `JobViewSet.run_deprecated`, `ScheduledJobViewSet.dry_run`, `_run_job`,
`JobView.post`, `JobApprovalRequestView.post/get_extra_context`,
`ScheduledJobView.get_extra_context`, signal handlers `_handle_changed_object`,
`_handle_deleted_object`, `refresh_job_models`, `enqueue_job_hooks`.
Missing from the list, although it is the function that executed the clone:
**`pull_git_repository_and_refresh_data`** (row 5).

## py-reach defects found in this run (worth filing against py-reach)

1. **Celery tasks are invisible.** `nautobot_task = shared_task` (`core/celery/__init__.py:118`)
   replaces the module-level function with a Celery `Task` object; py-reach never enumerates the
   wrapped function's code, so it has zero outgoing edges. Any app whose sink is reached from a
   Celery task will be under-reported (here it was masked only because other routes exist).
2. **T1 FAIL: `ipc` edges are systematically orphaned** — 0/77 have resolvable keys. The verdict
   uses no `ipc` edge, so the result is not inflated; cross-process routes (web → worker) are
   simply not represented.
3. **Context-insensitive chain printing** produced an infeasible chain for `sync` (above).
4. One module failed extraction ("Page Fault", address `0x7f68f8b1f990`). All modules on the
   route (`nautobot.extras.datasources.git`, `nautobot.utilities.git`,
   `nautobot.extras.models.datasources`, `git.repo.base`) are present in the graph.

## Related

`evidence/FINDING-url-scheme-mitigation.md` — recorded earlier; about the expected VEX label,
not about reachability, so it does not change this S3a result.

## Files

    evidence/  requirements.lock.txt (+sha256 in provenance), sha256-before/after, pip-freeze,
               provenance.txt, nb_env.sh, run-driver.txt, pid.txt, dump-time.txt
    results/   nautobot.json, nautobot.html, nautobot.txt, nautobot.run.log
