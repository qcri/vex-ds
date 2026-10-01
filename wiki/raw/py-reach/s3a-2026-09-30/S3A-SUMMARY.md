# S3a (py-reach + manual verification) — summary for the five issue #5 candidates

**Dates** 2026-09-30 → 2026-10-01 (case 07 closed 2026-10-01) · **Scope** stage S3a only: does the application's code reach the
CVE's vulnerable function in a live process, with every unresolved hop checked by hand.
No PoC was written or run (step 3 proper), by instruction.

## Result

| # | Application | CVE / sink | py-reach | After manual verification | Status |
|---|---|---|---|---|---|
| 01 | rohitg00/kubectl-mcp-server @ v1.1.1 | CVE-2025-65719 / `run_kubectl_command` → `subprocess.run(shell=True)` | NOT REACHED (as originally judged) → **REACHABLE** with the correct `--app __main__` | **REACHABLE** — static edge `process_natural_language → run_kubectl_command` at `minimal_wrapper.py:596`; framework-registration entry verified | **done** |
| 04 | kapicorp/kapitan @ 9921d31 | CVE-2022-24439 / `git.Repo.clone_from` (gitpython 3.1.24) | **REACHABLE** (2 app functions) | **REACHABLE** — CLI → `trigger_compile` → `compile_targets` → `fetch_dependencies` → [pool] → `fetch_git_dependency` → `fetch_git_source` → `clone_from`; 3 unresolved hops closed from source; 30 TIER-0 queue items rejected as name collisions | **done** |
| 06 | nautobot/nautobot @ 13aff79 | CVE-2022-24439 / `git.Repo.clone_from` (gitpython 3.1.29) | **REACHABLE** (25 app functions) | **REACHABLE** — but py-reach's printed chain for `sync` is infeasible, and the executed route runs through a Celery task py-reach cannot see; route closed from source + runtime | **done** |
| 07 | bytedance/MegaTTS3 @ 8d4831e | CVE-2025-32434 / `torch.serialization.load` (torch 2.3.0) | first run **crashed** (py-reach bug); re-run with a conservative local guard (15 torch-internal edges downgraded): **REACHABLE** (5 app functions), effect gate EFFECTIVE, T1–T6 PASS | **REACHABLE** — `MegaTTS3DiTInfer.__init__` → `build_model` → `load_ckpt` → `torch_load_dist` → `torch.load` (`ckpt_utils.py:50`); every hop checked from source; runtime log line proves the first load ran. **Caveat:** the app never passes `weights_only`, so the CVE's own mechanism is not what a PoC would exercise (STATUS.md §4) | **done** |
| 05 | home-assistant/supervisor @ 83265c4 | CVE-2022-24439 / `git.Repo.clone_from` (gitpython 3.1.29) | — | — | **not completed** — paused before a dump; decision left to the user |

## Corrections to earlier reports (STATUS.md / SUMMARY.md)

1. **Case 01 was not "py-reach ✔".** The REACHABLE result in the wiki triage was for `mcp_server`
   (the route believed not attacker-controllable). The only run on the affected `minimal_wrapper`
   route said NOT REACHED, because it was judged with the wrong `--app`. Re-judged, it is REACHABLE.
2. **Case 06's expected label** may not be `affected` — see
   `case-06-nautobot/evidence/FINDING-url-scheme-mitigation.md` (a label question, not a
   reachability one; it does not change S3a).

## How each case was run (common method)

- Lab guest `memsbom-vm2` (Ubuntu 20.04, CPython 3.10.14), py-reach 0.2.0 (`doctor` healthy).
- App cloned at the exact ref; sha256 of every tracked `.py` taken before and after; `git status`
  clean (case 07: only untracked `__pycache__/`). Dependencies from **the app's own lockfile**.
- The **real entry point** driven with **harmless inputs** (local git repos, the vendor's own
  checkpoint); runtime evidence captured that the sink actually executed.
- QEMU `dump-guest-memory` → preflight (warm dump) → `pyreach analyze` → `check` / `verify` audits
  → every unresolved hop on the route checked against source.

Per-case detail: `case-0N-*/S3a-VERDICT.md` (05: `S3a-STATUS.md`).

## py-reach defects found (worth filing upstream)

| # | Defect | Seen in | Effect |
|---|---|---|---|
| 1 | Celery `shared_task` functions are invisible (no edges out of the task body) | 06 | under-reports; the executed route was missing |
| 2 | `ipc` edges systematically orphaned (T1 FAIL, 0/77) | 06 | cross-process routes not represented |
| 3 | Context-insensitive chain printing yields infeasible chains | 06 | printed route for `sync` cannot execute |
| 4 | Crash in G4 `prune_unconstructed`: `'dict' object has no attribute 'endswith'` (non-string `callee_func`) | 07 | no result at all without a local guard |
| 5 | `co_lnotab` reconstruction errors on a 3.10 dump (595+ repeats) | 07 | some code objects not reconstructed |
| — | Wrong `--app` silently gives NOT REACHED for `python -m` launches (`__main__`) | 01 | known README trap; it caught a real result |

## Lab notes

- `LAB-GOTCHA-docker-in-guest.md`: Docker inside the guest takes 172.17.0.0/16 and breaks host SSH;
  fixed by moving the guest bridge to 10.199.0.0/24. The VM was reset once (user-approved).
- Dumps: `manual_sbom_mem/lab/dumps/vexds_c04_kapitan.elf`, `vexds_c06_nautobot.elf`,
  `vexds_c07_megatts3.elf` (4.3 GB each). Case 01 reuses `kmcp_mw.elf` (2026-09-23).
