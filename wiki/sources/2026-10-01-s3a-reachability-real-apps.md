---
title: S3a - live-process reachability (py-reach) for the issue 5 real-app candidates
type: source
status: draft
sources: [../raw/py-reach/s3a-2026-09-30/S3A-SUMMARY.md, ../raw/py-reach/s3a-2026-09-30/STATUS.md, ../raw/py-reach/s3a-2026-09-30/case-01-kubectl/S3a-VERDICT.md, ../raw/py-reach/s3a-2026-09-30/case-04-kapitan/S3a-VERDICT.md, ../raw/py-reach/s3a-2026-09-30/case-06-nautobot/S3a-VERDICT.md, ../raw/py-reach/s3a-2026-09-30/case-07-megatts3/S3a-VERDICT.md, ../raw/py-reach/s3a-2026-09-30/case-05-supervisor/S3a-STATUS.md]
updated: 2026-10-01
updated_by: claude
---

Issue 5 (qcri/vex-ds, "Run real-world applications through the pipeline, with verified
LLM-written PoCs") selects an app only if four criteria hold. Criterion 4 is "py-reach finds the
vulnerable function". The discovery pass (24 CVEs, 78 (app, CVE) pairs, 44 apps cloned at their
pre-bump refs, 5 candidates) met criteria 1-3 and met criterion 4 only with *static* evidence.
Stage S3a replaced that with a **live-process py-reach run plus hand verification of every
unresolved hop**, on four of the five candidates. **All four are REACHABLE.** The fifth (case 05)
was paused before a dump was taken. No PoC was written or run, by instruction.

## Result

| # | App @ ref | CVE / sink | py-reach | After manual verification | Notes |
|---|---|---|---|---|---|
| 01 | rohitg00/kubectl-mcp-server @ `0c7fb95` (v1.1.1) | CVE-2025-65719 / `subprocess.run(shell=True)` at `minimal_wrapper.py:138` | REACHABLE with `--app __main__` | REACHABLE: `process_natural_language` → `run_kubectl_command` (`:596`) | re-judged an existing 2026-09-23 dump; no new dump |
| 04 | kapicorp/kapitan @ `9921d31` | CVE-2022-24439 / `git.Repo.clone_from` at `base.py:141` | REACHABLE (2 app functions) | REACHABLE: CLI → `trigger_compile` → `compile_targets` → `fetch_dependencies` → [pool worker] → `fetch_git_dependency` → `fetch_git_source` → sink | 3 unresolved hops closed from source; 30 TIER-0 queue items rejected as name collisions |
| 06 | nautobot/nautobot @ `13aff79` | CVE-2022-24439 / `Repo.clone_from` at `utilities/git.py:65` | REACHABLE (25 app functions) | REACHABLE, but py-reach's printed chain for `sync` cannot execute; the executed route goes through a Celery task py-reach cannot see | route closed from source and runtime |
| 07 | bytedance/MegaTTS3 @ `8d4831e` | CVE-2025-32434 / `torch.load` at `ckpt_utils.py:50` | first run crashed; re-run with a local guard: REACHABLE (5 app functions), effect gate EFFECTIVE, T1-T6 PASS | REACHABLE: `MegaTTS3DiTInfer.__init__` → `build_model` → `load_ckpt` → `torch_load_dist` → `torch.load` | CVE-mechanism caveat below |
| 05 | home-assistant/supervisor @ `83265c4` | CVE-2022-24439 / `Repo.clone_from` at `store/git.py:100` | not run | not completed | needs a Docker socket and an HA-OS environment; the attempt broke the lab network |

Method, common to 04, 06, 07: lab guest `memsbom-vm2` (CPython 3.10.14), py-reach 0.2.0; the app
cloned at the exact ref with a sha256 of every tracked `.py` before and after (identical); the
dependencies from the app's own lock (`gitpython` 3.1.24 / 3.1.29, `torch` 2.3.0); the real entry
point driven with **harmless inputs** (local git repositories, the vendor's own checkpoint);
runtime evidence that the sink ran; a QEMU memory dump; `pyreach analyze`, `check`, `verify`;
every unresolved hop on the route read against the source.

## Corrections to earlier pages

1. **Case 01 was not "py-reach checked" on the affected route.** The REACHABLE result cited in
   [[2026-09-28-real-app-triage]] was for the `mcp_server` entry point (the one that is probably
   not attacker-controllable). The only run on the affected `minimal_wrapper` route printed
   NOT REACHED because it was judged with the wrong `--app`; the server runs as
   `python -m ...minimal_wrapper`, so its code lives in `__main__`. Re-judged with
   `--app __main__` it is REACHABLE. The dump analysed exactly the ref we record (the file hash
   py-reach stamped matches `0c7fb95` and no other commit).
2. **Case 06's expected label may not be `affected`.** `remote_url` is validated to http/https
   (`datasources.py:35-40`), so the API rejects the URL form the CVE needs. See
   `../raw/py-reach/s3a-2026-09-30/case-06-nautobot/evidence/FINDING-url-scheme-mitigation.md`.
   Reachability is unchanged; the label question is open (a candidate `not_affected` sample).

## Case 07: reachable, but not by the CVE's own mechanism

CVE-2025-32434 is the finding that `torch.load(..., weights_only=True)` can still execute code.
MegaTTS3 never passes `weights_only` (the clone has no occurrence), so on torch 2.3.0 it takes
the pre-2.6 default `weights_only=False`, which was unsafe by design. S3a shows the app reaches
`torch.load` in a vulnerable version; a PoC would fire through the old unsafe path, so a sample
would be admitted for a reason other than the CVE's mechanism. Either re-anchor the seed to the
general unsafe-deserialization claim or pick an app that passes `weights_only=True`. **Decision
still open.** Also: py-reach crashed on this dump, so the result carries a local guard
(15 edges downgraded, all inside torch internals, none on the route; it can only remove edges).

## py-reach defects found (worth filing upstream)

| # | Defect | Seen in | Effect |
|---|---|---|---|
| 1 | Celery `shared_task` functions are invisible (no edges out of the task body) | 06 | under-reports; the executed route was missing |
| 2 | `ipc` edges orphaned (T1 fail, 0 of 77 resolvable) | 06 | cross-process routes not represented |
| 3 | Context-insensitive chain printing yields infeasible chains | 06 | the printed route for `sync` cannot execute |
| 4 | Crash in G4 `prune_unconstructed`: non-string `callee_func` (`'dict' object has no attribute 'endswith'`) | 07 | no result at all without a guard |
| 5 | `co_lnotab` reconstruction errors on a CPython 3.10 dump (the field does not exist; 595 repeated warnings) | 07 | some code objects not reconstructed |
| - | A wrong `--app` silently gives NOT REACHED for `python -m` launches | 01 | known README trap; it hid a real result |

## What this does and does not settle

- **Settled:** criterion 4 for cases 01, 04, 06 and 07, with live-process evidence and checked
  hops. The pool for step 3 is those four.
- **Not settled:** exploitability and the label. Reachable is not exploitable (case 01's
  `mcp_server` route, case 06's URL validator). Those are step 3 questions.
- **Not done:** any PoC, any `vexds build`, any lockfile; case 05.

## Where the material is

Committed under `../raw/py-reach/s3a-2026-09-30/` (README there): the per-case verdicts, drivers,
integrity hashes, the local py-reach patch, the discovery scripts. **Not committed:** the 4.3 GB
memory dumps (`manual_sbom_mem/lab/dumps/vexds_c04_kapitan.elf`, `vexds_c06_nautobot.elf`,
`vexds_c07_megatts3.elf`; case 01 reuses `kmcp_mw.elf`), the graph JSONs (5-40 MB) and the dumped
sources. The verdicts can be re-run from the dumps.

## See also
- [[2026-09-28-real-app-triage]] - the earlier triage this corrects
- [[real-app-order]] - which candidate to take through step 3 first, by blocker
- [[vdyn-flow]] - how V_dyn launches an app and delivers a payload
