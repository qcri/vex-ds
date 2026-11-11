---
topic: vexds seed transitive + transitive seeds for the 10 direct-only CVEs (#37 harvester part)
status: in-progress
owner: claude (vex-ds-v4-07)
created: 2026-11-11
branch: vex-ds-v4-07/seed-transitive
---

## Goal
Add `vexds seed transitive <direct seed>`. The build names the wrapper M with SYNTH and checks the name against
PyPI before the app is generated. Generate the 10 transitive folders, and build 8 apart from the freeze. Design:
`wiki/decisions/2026-11-11-seed-transitive-command.md` (approved by Jawed, 11-11).

## Current state
- Plan approved; branch made from origin/main cef90099 (#124 and #125 merged; freeze tag freeze-2026-11-11 on cef9009).
- Coded (f74403b6): harvest/transitive.py, `seed transitive`, `harvest --transitive`, the name loop
  (prompt.wrapper_name_messages, synth.choose_wrapper_name), validator, prompt, run_seed, gate edits.
- Seeds (cb423217): 8 folders + 16 golden prompts. Offline unit suite: 2177 passed, 4 skipped.
- Live name-loop check (no Docker, 3 seeds): each named on the first try, ~300 tokens a call.
- `make test-slow` (fresh images, 15:12): 2244 passed, 5 skipped.
- Build of 8 (15:17-16:34, exit 0) in ~/Documents/Vex-DS/freeze-test/transitive10/run1 (README there): 6 admitted,
  82 samples, 1 disagreement (copier VCCA, mkdtemp args, #126 item 8), SYNTH $0.42, naming $0.011. 8/8 named, one
  PyPI collision caught (command_runner). linuxfabrik and redshift crashed after admission in `uv lock`:
  manifests.py:158 requires-python ==3.11.* vs soupsieve 4.1 >=3.11.5 (main code). Fix and rerun: Jawed's call.

## Next steps
1. `harvest/transitive.py` + the `seed transitive` command + `harvest --transitive`.
2. The name step (prompt, loop) + validator, prompt fallback, run_seed and gate edits.
3. Unit tests, then `make test-slow` on fresh images (flock and docker-fresh.sh).
4. Generate the 10 folders; build 8 into ~/Documents/Vex-DS/freeze-test/transitive10/run1 under the lock.
5. Report, a source page, then the PR after the freeze tag (text shown to Jawed first; Copilot first).

## Gotchas / do not repeat
- Nothing merges before the freeze tag; the PR opens after it (43 says when).
- Docker only under `flock /run/user/1000/vexds-docker.lock` with `docker-fresh.sh`; 8f's real-app run first.
- Unit runs with `-m "not slow" -o addopts=""` (a plain run builds images outside the lock).
- Leave out pyyaml-2017 and numexpr from the build (known direct-seed issues, not bugs of this command).

## Relevant wiki pages and files
- wiki/decisions/2026-11-11-seed-transitive-command.md, 2026-11-09-transitive-seeds-no-app-block.md
- src/vexds/spec/v2.py, spec/adapt.py, spec/models.py, build/prompt.py, build/run.py, build/manifests.py, verify/gate.py
