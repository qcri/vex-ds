---
title: Direct samples keep a frozen lock for replay; requirements.txt unchanged
type: decision
status: draft
sources: [../../src/vexds/build/run.py, ../../src/vexds/store/progstore.py, ../../src/vexds/sandbox/docker.py, ../../tests/unit/test_direct_replay_lock.py, ../../tests/integration/test_frozen_lock_docker.py, ../../handoff/2026-11-10-direct-replay-lock.md]
updated: 2026-12-23
updated_by: claude (session fec4c9dd, for Jawed)
---

A direct sample's replay now installs the dependency versions the sample was admitted with. The
build freezes the per-CVE image the parent was verified in into the seed's
`shared/requirements.lock`, and replay installs that lock with `--no-deps`. The `requirements.txt`
a VEX tool reads (the library pin and `extra_reqs`) is unchanged, byte for byte. Decided by Jawed
on 2026-11-10, before the freeze: "a lock for replay only". It closes the second Open item of
[[2026-11-09-transitive-seeds-no-app-block]].

## Why
Before this change, `store/progstore.py:_direct_dockerfile` ran `pip install -r requirements.txt`.
That file holds `<library>==<version>` and the seed's `extra_reqs`; nothing else is pinned. A
replay months after the build would resolve newer versions of the other dependencies than V saw
at admission. Synthetic transitive seeds already had a frozen lock (#111), but freezing the direct
seeds' manifest would change the `requirements.txt` that VEX tools read
(`build_manifest`, `program_requirements`, `nat inputs`). So the lock is kept for replay only.

## What was decided
1. **When the freeze happens.** It happens once per seed build, after the parent is admitted and
   passes the fixed run, next to `progstore.write_shared` (`build/run.py:run_seed`). It reuses
   `_freeze_dependencies` and `sandbox/docker.py:freeze_cve_image`: a `pip freeze --all` of the
   app's Python in the per-CVE image (`ensure_cve_image`, already built, so it is only read),
   without coverage and with `extra_reqs`. `--all` (#118 review) keeps pip, setuptools and wheel,
   which a plain freeze leaves out on Python <= 3.11: an extra pinning one (`setuptools<81`) would
   otherwise be lost on replay. The transitive locks (#111) share the function, so they pin those
   three too; `ensure_app_image` installs them with `--no-deps` like any pin. They are the versions the
   per-CVE image had, so a lock adds no conflict of its own; a wheel/packaging conflict already in
   an image no longer refuses CNP since #109 (`pip_check`). Only `name==version` lines are accepted; anything else fails the
   seed's build, as for a transitive seed. `--reuse-app` freezes this run's image, the one the
   reused parent is re-verified in.
2. **How replay installs it.** When `shared/requirements.lock` exists, `assemble_context` puts it
   in the context at `_vexds_lock/requirements.lock` (`REPLAY_LOCK_CONTEXT_DIR`), and
   `_direct_dockerfile` installs it from `/tmp` with `--no-deps` plus `coverage>=7.4`. The
   folder is then removed from `/app` before the chown. Two readers would otherwise pick up a
   `requirements.lock` in `/app` or at the context root before `requirements.txt`: the in-container
   verifier (`build_manifest`) and the realism metric (`_dep_closure`). The pip cache key is the
   lock's text.
3. **Mutants.** CNP's uninstall and `pip check` run after the lock install (`_uninstall_line`).
   VCNP copies its files over the installed library after it (`_VCNP_INSTALL`). The library is the
   same version, so the hash check of the replaced file holds.
4. **Samples built before this change** have no lock and get the old Dockerfile line, unchanged.
5. **Not changed.** `requirements.txt`, `program_requirements`, `build_manifest`, `nat inputs`,
   the DB's `pinned_deps`, and ~~the build-time images (the build still verifies in
   `ensure_cve_image`'s image; the lock is a record of it)~~ (superseded by
   [[2026-12-23-seed-lock]]: a seed keeps its lock beside seed.yaml and the per-CVE image
   installs it). `vexds run` (the one-seed command in `cli/__init__.py`) does not freeze.

Choices taken with the recommended option are listed for Jawed in `.claude/FREEZE-DECISIONS.md`
(main checkout, entries "vex-ds-v4-8f · direct replay lock").

## Checked
- Unit: `tests/unit/test_direct_replay_lock.py` (Docker stubbed) covers eight things:
  - the lock is written for a direct seed;
  - `requirements.txt` keeps its text;
  - the Dockerfile installs the lock with `--no-deps`;
  - a sample with no lock gets the old Dockerfile;
  - CNP's uninstall comes after the lock install;
  - VCNP's library install comes after it too;
  - `run_seed` itself writes the lock, after the fixed run and before the parent is archived
    (#118 review: the tests above call the freeze themselves);
  - a failed freeze stops the build before any program or sample is recorded.
- Slow: `tests/integration/test_frozen_lock_docker.py::test_a_direct_replay_image_installs_the_frozen_lock`
  makes a real freeze, then builds the replay image (plain and CNP). It checks that `pip freeze` in
  the image equals the lock (without PyYAML for CNP), that `/app` holds no `_vexds_lock`, and that
  its `requirements.txt` is the manifest's. `test_an_extra_pinning_setuptools_survives_the_lock`
  (#118 review) pins `setuptools==69.5.1` as an extra: it is in the lock and in the replay image.
- `make test-slow` on fresh images: 1809 passed, 5 skipped.
- One real build of pyyaml-cve-2020-14343 (14 samples), then replays of the parent, VCNP and CNP:
  all admitted. The replay image's `pip freeze` equals the lock, and `requirements.txt` is
  byte-identical ([[2026-11-10-direct-replay-lock-run]]). That run's lock was frozen before `--all`.

## See also
- [[2026-12-23-seed-lock]] - the build-time image installs the seed's own lock (supersedes point 5's build-time images)
- [[2026-11-09-transitive-seeds-no-app-block]] - the freeze for synthetic transitive seeds, reused here
- [[2026-09-28-dataset-layout]] - `shared/` and the replay context
