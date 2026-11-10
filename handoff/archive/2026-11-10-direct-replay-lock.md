---
topic: direct samples get a frozen lock for replay (requirements.txt unchanged)
status: done
owner: Jawed (Claude, session vex-ds-v4-8f)
created: 2026-11-10
branch: claude/direct-replay-lock (on main dfe072f)
---

## Goal
A direct sample's replay installs the same dependency versions the sample was admitted with. Today
`store/progstore.py:_direct_dockerfile` runs `pip install -r requirements.txt` (the library pin plus
`extra_reqs`), so a replay months later resolves newer dependencies. Decided by Jawed on 2026-11-10,
before the freeze: **a lock for replay only**.

- At build time, freeze the per-CVE image (`sandbox/docker.py:freeze_cve_image`, added by #111 on
  this branch's base) and keep the result as the sample's `shared/requirements.lock`, as the
  transitive seeds already do (`build/run.py:_freeze_dependencies`, `write_shared`).
- Replay (`_direct_dockerfile`) installs from that lock with `--no-deps`, then coverage, in the same
  order as `ensure_cve_image`. A sample with no lock (built before this change) keeps today's line.
- **`requirements.txt` stays as it is** (library + `extra_reqs`): VEX tools read it
  (`build/manifests.py`, `program_requirements`). Its text must not change, byte for byte.
- Mutants: CNP's replay uninstalls the library after the install (`_uninstall_line`), so it works the
  same on a lock. Check VCNP (the dummy library is installed over the pin) and that `extra_reqs`
  are in the freeze.

## Current state
Done 2026-11-10 (vex-ds-v4-8f). All commits are local on claude/direct-replay-lock, over base 4d4c3c1 (#117's head):
- 1a5fbff: the code and tests. `run_seed` freezes a direct seed into `shared/requirements.lock`
  after `write_shared`; `assemble_context` / `_direct_dockerfile` install it with `--no-deps` from
  `_vexds_lock/` (the folder leaves /app); `tests/unit/test_direct_replay_lock.py`; a slow test in
  `tests/integration/test_frozen_lock_docker.py`.
- 2213b45: the wiki. Decision `wiki/decisions/2026-11-10-direct-replay-lock.md`, source
  `wiki/sources/2026-11-10-direct-replay-lock-run.md`, the Open item done, the index and the log.
- Verified:
  - unit suite green;
  - `make test-slow` on fresh images: 1809 passed, 5 skipped;
  - real pyyaml build: 14 samples;
  - replays of the parent, VCNP and CNP: all admitted;
  - replay image `pip freeze` == the lock;
  - requirements.txt byte-identical.
- The PR text is in `.claude/pr-direct-replay-lock.md` of the worktree (not committed).
- Decisions: in the main checkout's `.claude/FREEZE-DECISIONS.md`, under "vex-ds-v4-8f".

Rebased onto main dfe072f (#117 and #113 merged) on 2026-11-10: clean, unit suite 1756 passed, 4 skipped.
Still to go out (Jawed's OK): push, open the PR.

## Next steps
1. Read `build/run.py` around `_freeze_dependencies` / `write_shared` and `store/progstore.py`
   (`_direct_dockerfile`, `_transitive_dockerfile`, the header comment of the file layout).
2. Freeze once per seed and version (the per-CVE image is shared by every program of the seed), not
   per attempt.
3. Unit tests (Docker stubbed, like `tests/unit/test_transitive_frozen_lock.py`): the lock is written
   for a direct sample; replay's Dockerfile installs it with `--no-deps`; an old sample with no lock
   gets today's Dockerfile; requirements.txt is unchanged.
4. Slow: extend or add one integration test that builds a direct replay image from the lock. Then
   `make test-slow` on fresh images (under the Docker lock, below).
5. One real check: `vexds build --synthesize` on one direct seed (pyyaml-cve-2020-14343), then
   `vexds replay` of the parent; record both in a wiki source page.
6. Wiki: decision page `wiki/decisions/2026-11-10-direct-replay-lock.md`, a line in
   `wiki/decisions/2026-11-09-transitive-seeds-no-app-block.md`'s Open list saying it is done, the
   index and the log.
7. PR text in `.claude/pr-direct-replay-lock.md` of this worktree (not pushed; see the rules).

## Rules for this work (Jawed, 2026-11-10)
- Unclear point or decision: take the recommended option and append it to
  `/home/user/Documents/Vex-DS/vex-ds-v4/.claude/FREEZE-DECISIONS.md` (format at its top).
- Nothing goes out without Jawed's OK: no push, PR, GitHub comment or merge. Commit locally, and add
  "push claude/direct-replay-lock + open PR" to the "Waiting to go out" list in that file.
- Docker: every Docker use runs under `flock /run/user/1000/vexds-docker.lock <command>`, starting
  with `docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '[-_]v0-2-0$' | xargs -r docker rmi`
  (keep `vexds-harness:pysa-check-py3.11`).
- LLM credentials for a build: `set -a; . /home/user/Documents/Vex-DS/.wt-m-dependency/.env; set +a`.
  Never print or copy that file. Outputs outside the repo, e.g. `~/Documents/Vex-DS/freeze-test/direct-lock/`.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Coordinator: session vex-ds-v4-43. Tell it when you finish or are blocked (SendMessage).

## Gotchas
- Other in-progress work: `#109` (claude/realapp-mutants, session vex-ds-v4-f5) touches
  `build/mutate.py`, `verify/gate.py`, `build/run.py`; `#99` (claude/witness-check-99) touches
  `build/writer.py`; `#98` (claude/file-read-witness) touches `verify/dyn.py` and `verify/probes/`.
  If you must edit one of those files, say so to vex-ds-v4-43 first.
- `wiki/log.md` and `wiki/index.md` conflict on every merge: keep both sides, check each block.

## Relevant wiki pages and files
- `wiki/decisions/2026-11-09-transitive-seeds-no-app-block.md` (the freeze for transitive seeds; Open list)
- `src/vexds/sandbox/docker.py` (`freeze_cve_image`, `ensure_cve_image`), `src/vexds/store/progstore.py`,
  `src/vexds/build/run.py`, `src/vexds/build/manifests.py`
