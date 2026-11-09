# One-seed test: pyyaml with the wrapper M installed as a dependency (2026-11-08)

Handoff: `handoff/2026-11-05-m-as-dependency-pyyaml-test.md`. Branch `claude/transitive-m-dependency`,
code at f1f4cb8 for the build (ca603e5 adds the staged-app manifests, written here by hand with the
same function). Issue #106.

Setup (`<test-dir>` = a folder on the home disk):
- `app/`: the fixture `tests/fixtures/apps/transitive/pyyaml-cve-2020-14343/` without `config_ingest/`
  (app.py, poc.py, requirements.lock);
- `deps/config-ingest/`: `config_ingest/__init__.py` (the fixture's M, unchanged) + a pyproject.toml
  (`config-ingest` 1.0, `dependencies = ["pyyaml==5.3.1"]`);
- `seed.yaml`: `datasets/paper10/spec/seeds/pyyaml_cve_2020_14343_transitive.yaml` at bdcde42 (4
  mutations, CNP included), `app.source`/`lockfile` pointed at `app/`, `app.deps: deps/`.

Run: `vexds build --out <test-dir>/out --seeds-dir <test-dir>/seeds --no-db` after `docker rmi` of
every `-v0-2-0` image (fresh harness with the branch's code).

Files: `build.log`, `metrics.json` (per mutant), `programs.json` (every program's label, verdict,
verifiers, V_stat count, V_spec detail, VCCA values), `shared/` (requirements.txt, pyproject.toml,
uv.lock), `sbom/` (Syft 1.54.1 on the source tree app.py + shared/ files + deps/; cyclonedx-py
7.5.0 `environment` on the parent's image; the image's Syft dependency edges; the full image JSON is
12 MB and not kept).

Three runs:
1. f1f4cb8~2 (before ff461e5): the parent is refused by V_stat, CodeQL 0 paths over the whole closure.
   A control run, same code, same seed, with M next to app.py (no `app.deps`): admitted. The source
   root symlinks site-packages entries, M included.
2. ff461e5 (installed M copied into CodeQL's source root): parent admitted; VCNP skipped by the
   mutator ("the app has no call to 'yaml.load'").
3. f1f4cb8 (the mutator counts the wrapper call): the results below.

Hashes of M (`cat config_ingest/*.py | sha256sum`): deps/ 8518578da2256850; the same in the parent's
image (`..._m1cd286c2c57c_py3_11_v0-2-0`), the CNP image (`..._no_pyyaml_...`) and the VCNP image
(`..._vcnp_4350cf05e5_...`).
