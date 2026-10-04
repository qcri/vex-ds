---
title: Real-app candidates, ranked by what blocks step 3
type: suggestion
status: draft
sources: [../sources/2026-10-01-s3a-reachability-real-apps.md, ../raw/py-reach/s3a-2026-09-30/STATUS.md, ../raw/py-reach/s3a-2026-09-30/cases/, ../../src/vexds/spec/models.py, ../../src/vexds/sandbox/docker.py, ../../docker/harness.Dockerfile]
updated: 2026-10-01
updated_by: claude
---

Four candidates passed S3a ([[2026-10-01-s3a-reachability-real-apps]]); the next step is the
issue 5 PoC step (a model writes the PoC against the provided app, V_dyn verifies it). This page
orders them by what each needs from the framework and from the app, so the first one is the one
that tests the most with the least new machinery. It is a proposal; nothing is decided.
**Everything that needs code waits for `claude/synth-targets`** (it owns `verify/dyn.py`,
`build/run.py`, `spec/models.py`); the PoC step is `synthesize(seed, "poc", given=app)` there.

## What the verifier can do today (checked in code)

| Capability | Fact | Where |
|---|---|---|
| Categories | `taint_style`, `deserialization` only | `spec/models.py` `VulnCategory`, `resources/cwe_categories.yaml` |
| Delivery | `http` (a client script after launch), or `stdin` / `argv` / `file` / `env` (a builder prints one payload before launch) | `spec/models.py` `PocSpec.transport`; `poc_role` on the synth branch |
| Witness | `filesystem` or `ssrf_canary` | `VDynSpec.witness` |
| App staging | `AppSpec.source` is a **directory** copied into the workdir; `lockfile` is a fully pinned closure installed verbatim; `library_pin`; `system_deps` (apt layer) | `spec/models.py` `AppSpec`, `sandbox/docker.py` |
| Launch | V_dyn runs `workdir/app.py` under its own coverage runner; the PoC never launches the app | `verify/dyn.py` (synth branch) |
| Reach evidence | `coverage.Coverage(branch=False, include=["*"], data_file=None)`: **in the app process only, no multiprocessing concurrency** | `verify/dyn.py:150` (synth branch) |
| Image | `git` is in the harness base image | `docker/harness.Dockerfile:27` |
| Interpreter | per-library `python_version` ("MAJOR.MINOR"), uv-provided | `spec/models.py` `Library` |

Not there yet: staging an app from `repo + ref` (today a directory), an `app.launch` field
([[poc-form]] section B), services (a database, a broker), a multi-message stdio protocol.

> **Outcome update 2026-10-04** (see [[2026-10-04-real-app-pipeline-run]]). The ranking below
> ordered by *pre-run* blockers; the actual run reordered things. **kapitan did NOT run first**:
> its 2021 closure is 3.10-era but vexds needs py3.11 (F03/F05), and its clone runs in a spawn
> worker invisible to coverage (F02) — parked. **MegaTTS3 was taken instead and ADMITTED
> end-to-end** (the only S3a-verified, 3.11-friendly, in-process candidate). The "switch to a
> leaner GitPython app" idea has no winner (F06: lean consumers don't reach the sink with tainted
> input). So the practical order became: **MegaTTS3 (done) → kapitan (needs interpreter decoupling
> or a relock) → kubectl (F04 transport)**.

## Ranking

| Order | Case | Why here | What it needs | Expected label |
|---|---|---|---|---|
| 1 | **04 kapitan** (GitPython 3.1.24) | No transport blocker; `file`/`argv` plus `filesystem` witness fit as they are; the pin is an exact `==` in the lock, so `library_pin: gitpython==3.1.24` is honest and the fix mutation is one token; `git` is already in the image; direct dependency, no wrapper layer. | (a) a launcher `app.py` that builds the minimal inventory project around the one payload file and runs `kapitan compile --fetch`: the taint is a field inside a YAML tree and the builder prints a single payload; (b) **check the coverage hole below**; (c) lockfile from the app's own `requirements.txt`; (d) a benign input (a local repository path). | `affected` |
| 2 | **01 kubectl-mcp-server** (first-party) | The only candidate that yields **both labels** from one app (`minimal_wrapper` affected, `mcp_server` not_affected), which is the strongest real-app evidence for the benchmark. | MCP over stdio (see below); a dummy kubeconfig in `app.source` (otherwise the not_affected run passes for the wrong reason: `execute_command` returns early without one); two entry-point launchers. | `affected` and `not_affected` |
| 3 | **07 MegaTTS3** (torch 2.3.0) | Fits `deserialization` + `filesystem` + `file`, but needs the caveat decision first, and the app is heavy. | **Decision on the CVE-mechanism caveat** (re-anchor to general unsafe deserialization, or swap the app); the app reads a hard-coded `./checkpoints/...` path, so the payload must land there (a launcher copies the payload over the checkpoint; argv/env cannot do it); a benign baseline needs the vendor's real 256 MB checkpoint in the image; CPU torch wheel; Python 3.10; the lock must come from a freeze (the app pins only direct deps). | `affected` (for the old unsafe path, not for the CVE's own mechanism) |
| 4 | **06 nautobot** (GitPython 3.1.29) | Heaviest stack, and the label is probably `not_affected`, so it is a candidate *not_affected* sample rather than a first PoC target. | Django + PostgreSQL + Redis + a Celery worker (the sink runs in the worker, not the web process); no service provisioning exists in `AppSpec`; an http client with an admin token; the URL validator makes the vulnerable input unreachable through the API (`FINDING-url-scheme-mitigation.md`). | `not_affected`, `inline_mitigations_already_exist` (pending the ORM-bypass question) |
| - | **05 home-assistant/supervisor** | Needs a Docker socket and an HA-OS environment; the S3a attempt already broke the lab network. Recommendation: drop it from the pool and record "not completed". The user decides. | - | - |

## Open points that change the order

1. **Coverage does not follow child processes (case 04).** The S3a chain for kapitan passes
   through a spawned pool worker (`fetch_dependencies` → `pool.imap_unordered` →
   `fetch_git_dependency`). V_dyn's trace is taken in the app process only, so
   `library_function_reached` could read false for a clone that did run, and the sample would be
   rejected as "library not reached". Not tested. Either kapitan can fetch in-process (a
   parallelism setting, unchecked), or the runner needs child-process tracing, which is a
   change to `verify/dyn.py`.
2. **Whether the sandbox's stock `git` lets the CVE's URL form through (cases 04, 05, 06).** Not
   checked: an attempt to test it on the host was stopped before it ran. If git itself refuses
   the transport by default, the `affected` label depends on a sandbox git setting, and the
   seed has to state that condition. Decide how to test it inside the sandbox during step 3.
3. **MCP over stdio (case 01) may need no new transport.** A `stdin` builder could print the
   whole JSON-RPC exchange (`initialize`, `notifications/initialized`, `tools/call`) as the
   payload. Untested; the risk is that an stdio server exits on EOF before it finishes the
   call (py-reach handoff trap 5). Try this before adding a transport to `PocSpec`.
4. **Tree-shaped inputs (cases 04, 07).** Both need a payload in a fixed place inside a project
   layout. Today `file` hands the app a path; it cannot place a file in a tree. A launcher
   `app.py` per case is the stopgap; `app.launch` ([[poc-form]]) is the real fix, and it should
   be designed with these two cases in view.
5. **Is a launcher "consumer synthesis"?** Issue 5 says to skip consumer synthesis and write
   only the PoC. A hand-written launcher that only starts the real app and places the payload
   keeps the app real (the vulnerable path is the app's own code), but a reader could ask. The
   writeup should say what the launcher does and does not do.

## Framework work this implies (all after the synth branch merges)

- App source from `repo + ref` with a sha256 check and a git-ignored cache (`AppSpec.source` is
  a directory today).
- Seed schema v2 (`consumer: provided`, `app.source/commit/lockfile/library_pin`, `reach_via`);
  field names follow the colleague's seed-file split, so no seed YAML is written from here.
- Lockfiles for 04, 01, 07 (06 if kept) from the apps' own pins.

## See also
- [[2026-10-01-s3a-reachability-real-apps]] - the reachability evidence
- [[poc-form]], [[synth-targets]] - the PoC script form and the app/poc targets this builds on
- [[vdyn-flow]] - how V_dyn launches and judges
