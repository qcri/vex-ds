---
title: Direct replay lock, the real check on pyyaml-cve-2020-14343 (build, replay, export)
type: source
status: stable
sources: [~/Documents/Vex-DS/freeze-test/direct-lock/build.log, ~/Documents/Vex-DS/freeze-test/direct-lock/replay.log, ~/Documents/Vex-DS/freeze-test/direct-lock/make-test-slow.log, ../../src/vexds/store/progstore.py, ../../src/vexds/build/run.py]
updated: 2026-11-10
updated_by: claude (session vex-ds-v4-8f, for Jawed)
---

This page records the real check of [[2026-11-10-direct-replay-lock]] on branch
`claude/direct-replay-lock` (commit 1a5fbff, on #117's head). The check was one `vexds build
--synthesize` of the direct seed `datasets/paper10-direct/spec/seeds/pyyaml-cve-2020-14343`, on
fresh `-v0-2-0` images, followed by `vexds replay` of the parent and of two mutants, and a `vexds
export` of the parent. The results:
- the build wrote `shared/requirements.lock`;
- every replay admitted its program;
- the replay image holds exactly the lock's pins;
- `requirements.txt` kept its text.

The outputs are outside the repo, in `~/Documents/Vex-DS/freeze-test/direct-lock/` (`ds/`,
`build.log`, `replay.log`, `export-synth/`).

## Build (2026-11-10 12:44-12:55)
- SYNTH: attempt 0.0 was rejected and 0.1 admitted. The fixed run was clean.
- Samples: 14. There was 1 affected and 4 not_affected, one from each mutant (VCNP
  `vcnp_dummy_function`, VCNIEP `vcniep_dead_guard`, VCCA `vccnbca_constant_arg`, CNP
  `cnp_uninstall_from_image`, all admitted), plus 9 obfuscations held out. Disagreements: 0.
  SYNTH cost $0.063.
- `shared/` holds `poc.py` and `requirements.lock`:

  ```
  # pip freeze of pyyaml==5.3.1
  packaging==26.3
  PyYAML==5.3.1
  ```
  `packaging` is in the app's Python of the per-CVE image; the freeze is of that whole
  interpreter, as for the transitive seeds.

## Replay
`vexds replay` results, from `harness_runs` in `ds/vexds.db`:

| program | lineage | V_spec | V_stat | V_dyn | admitted |
|---|---|---|---|---|---|
| prog-14af0310a8 | synth (affected; side effect observed) | ok | ok | ok | yes |
| prog-4bcbe7fcec | mut-vcnp_dummy_function | ok | ok | ok | yes |
| prog-a0b894e747 | mut-cnp_uninstall_from_image | ok | ok | ok | yes |

The CNP replay installs the lock, then uninstalls PyYAML, and `pip check` passes. The VCNP replay
copies its dummy files over the lock-installed PyYAML 5.3.1; the hash check of the replaced files
passes.

## Export of the parent
`vexds export` wrote this Dockerfile:

```
FROM vexds-harness:base-py3.11-v0-2-0
WORKDIR /app
COPY _vexds_lock/requirements.lock /tmp/requirements.lock
RUN --mount=type=cache,... pip install --disable-pip-version-check --no-deps -r /tmp/requirements.lock 'coverage>=7.4' && rm /tmp/requirements.lock
COPY . .
RUN rm -rf /app/_vexds_lock && chown -R 65534:65534 /app
CMD ["/opt/vexds-venv/bin/python", "run_harness.py"]
```

- `requirements.txt` in the context is `pyyaml==5.3.1\n` (14 bytes). This is the same text as
  before the change: `_direct_requirements` is unchanged.
- The image built from that context gave `pip freeze --exclude coverage` = `packaging==26.3`,
  `PyYAML==5.3.1`, exactly the lock.
- `/app` holds `Dockerfile`, `app.py`, `harness.json`, `poc.py`, `requirements.txt`,
  `run_harness.py` and `seed.json`, with no `_vexds_lock` and no `requirements.lock`.

## Suites
- Unit suite green, including `tests/unit/test_direct_replay_lock.py` (6 tests).
- `make test-slow` on fresh images: 1809 passed, 5 skipped (2026-11-10).

## See also
- [[2026-11-10-direct-replay-lock]] - the decision this checks
- [[2026-11-09-transitive-cleanup-rebuild]] - the same freeze on the transitive seeds
