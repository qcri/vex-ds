---
topic: make the wrapper M a real dependency in transitive samples (findings + plan)
status: in-progress
owner: Jawed (claude session 0404f9a7)
created: 2026-11-05
branch: claude/transitive-m-dependency
---

For Cathrine and Mohannad: what we found about our transitive samples on 11-05, and what we plan.
The one-seed test is in `handoff/2026-11-05-m-as-dependency-pyyaml-test.md`. Once the design
is agreed, it goes into an issue.

## What we found

**Our synthetic transitive samples are transitive only in the call graph.** SBOM tools
(Syft 1.54.1, Trivy 0.75.0, cyclonedx-py 7.5.0) were run on the pyyaml transitive sample and its
direct twin. Evidence: `~/Documents/Vex-DS/sbom-transitive-view/` (README has the full table).
Wiki filing on branch `claude/sbom-tools-transitive`.

```
code/app.py                 import config_ingest; config_ingest.parse_config(body)    P → M
code/config_ingest/         yaml.load(s, Loader=yaml.Loader)                          M → L
shared/requirements.lock    Flask, Jinja2, ..., PyYAML==5.3.1, ...  (flat pip freeze, no config_ingest)
```

- M is a folder of the app's own code. It has no package metadata and is declared nowhere, so no
  tool lists it as a component.
- PyYAML is pinned in the app's own lock. Every tool that sees it puts it at the top level,
  exactly as for the direct twin. CycloneDX, SPDX and NTIA define "transitive" on the package
  graph, so by that definition our sample is **direct**.
- The name `requirements.lock` hides PyYAML from Syft and Trivy source scans. osv-scanner also
  reads only `requirements.txt` (`osv_scanner/runner.py:115`).
- When M is packaged with `Requires-Dist: PyYAML`, the graph is right: `pyyaml dependency-of
  config-ingest`. It shows in the installed image (Syft, cyclonedx-py), or from source when a
  graph lock (`uv.lock`) is present (Syft, Trivy). Trivy's image SBOM is always flat.

Only pyyaml has been run so far. The other 9 paper10 pairs are next.

**Mutation for real apps is not defined cleanly today.** `resolve_wrapper_file`
(`verify/spec.py:179`) looks for `<workdir>/<first part of reach_via>`. Each case today:
- A synthetic transitive seed mutates M.
- A real direct app (titiler-multidim) gets no mutants.
- A real transitive app can match its own folder: titiler-eopf's code lives in `titiler/`, and
  its `reach_via` starts with `titiler`.

## The plan: M is a dependency in every transitive case

The product is the app's own files, always. M is a dependency, whether SYNTH wrote it or it
comes from PyPI. B (synthetic transitive) and D (real transitive) become the same case. What
the app is and where it came from (SYNTH or a real project) only decides how the app is made.

### 1. Sample layout (per seed)

```
<dataset>/<seed_id>/
  shared/
    requirements.lock                       full freeze, this seed only (the image installs it)
    deps/config-ingest/pyproject.toml       M declares L: dependencies = ["PyYAML==5.3.1"]
    deps/config-ingest/config_ingest/__init__.py
  synth/code/app.py                         the product: the app only
  synth/code/requirements.txt               direct deps: Flask, config-ingest==1.0
  mut-<id>/code/app.py                      mutated app; M never changes
  rejected/attempt-<n>/...                  a failed attempt keeps its own M
```

- The image runs `pip install` on `deps/*`, so M lands in site-packages, as titiler.xarray does
  for titiler-eopf.
- SYNTH and the coding agent still write M. The builder packages it.
- `shared/` is per seed: it holds what that seed's parent and mutants have in common.

### 2. What the VEX tools get

- The app (`code/`).
- The manifests. Proposed: `requirements.txt` (direct deps) plus a graph lock (`uv.lock`), as a
  real project ships them (V2 in the experiment).
- **The source of every package on the path, from M down to L,** copied from the image's
  site-packages:
  - pyyaml: `config_ingest/`, `yaml/`;
  - titiler-eopf: `titiler/xarray/`, `zarr/`, `fsspec/`. Without zarr, the agent can't see how
    `TilerFactory` reaches `fsspec.url_to_fs`.

  The packages on the path are already computed by #102's dependency-path block.

Why L's source is included: for a VCNP mutant, the code is the only evidence. Without it the agent sees
`PyYAML==5.3.1` (a vulnerable version) and nothing could tell it the vulnerable code is
gone. That is the real-world case of a vendor backporting a fix without bumping the version.
The dummy function must look like a plain code change, with no vexds marker.

### 3. Mutation, lined up with the CISA justifications

CNP and VCNP are claims about the **component** (L). VCNIEP and VCCA are claims about **how the
product uses it**. So:

| justification | what changes | synthetic (pyyaml) | real (titiler-eopf) |
|---|---|---|---|
| component_not_present | L in the image: declared, not installed | uninstall PyYAML | uninstall fsspec |
| vulnerable_code_not_present | L in the image: the vulnerable function only raises | dummy `yaml.load` | dummy `ReferenceFileSystem._process_gen` |
| vulnerable_code_not_in_execute_path | the app's call to M, in `code/` | `if False:` around `parse_config(body)` | `if False:` around `TilerFactory(...)` / `include_router` |
| vulnerable_code_cannot_be_controlled_by_adversary | the app's call to M, in `code/` | `parse_config("a: 1")` | see below |

- M is never mutated. For the synthetic case this **reverses today's behaviour**: today M is
  rewritten and app.py is kept byte-identical. Under the plan, app.py is rewritten and M stays.
- Mostly free on main: once M is no longer in the workdir, `resolve_wrapper_file` returns None
  (`spec.py:202-204`). The build then mutates app.py (`build/run.py:646-665`), with `reach_via`
  treated as an alias of `fq_call`.
- **Except CNP, which is not free.** M imports L at the top (`import yaml`), so in the CNP image
  `from config_ingest import parse_config` fails and the app never starts. Today the transitive
  CNP guards M's `import yaml`, but M is now frozen. On app.py, `_apply_uninstall_from_image`
  (`build/mutate.py:1070`) looks for an import of L to guard, finds none (P must not import L)
  and refuses: "no import of `yaml` found to guard". Fix: for a transitive seed, guard the app's
  import **of M** (`try: from config_ingest import parse_config / except ImportError:`, the
  absent path raising the feature-off error), with every use of the names it binds, as CNP's
  rule already says. A small transformer change. The same holds for real apps (uninstalling
  fsspec breaks titiler's import chain).
- VCCA for titiler-eopf: the attacker's URL enters inside titiler's route, not through the app's
  call. The honest form is the app pinning the path, if titiler's factory takes a
  `path_dependency` (not yet verified). A real app with no such hook gets no VCCA mutant.
- The seeds' `mutations:` descriptions still say "every yaml.load call". They need to say "the
  wrapper call".

### 4. Verifiers

**V_spec** has two checks, and "the app's files" = everything in `code/` (M is no longer
there), for synthetic and real apps alike:

| | parent (affected) | mutants (postconditions on the same call) |
|---|---|---|
| direct | a file in `code/` calls `fq_call` | on the `fq_call` site |
| transitive | a file in `code/` calls a `reach_via` wrapper, and none calls `fq_call` | on the wrapper call site |

- This replaces the B conditions in the #101 review. The rest of that review still stands: the
  D check, and the matcher fix (follow `from X import f as g`, and stop counting `json.load` as
  `yaml.load`). The fix now matters more: the mutator also has to find
  `from config_ingest import parse_config as pc; pc(body)`.

**V_stat**: no logic change expected.
- The transitive CodeQL mode already builds its database over site-packages
  (`verify/stat.py:166-200`). That was the path the first shipped seeds used, when M was a real
  pip package. Copying a local M becomes unused.
- To check in the test: whether Pysa (#103) follows the path when M is only in site-packages. If
  not, it gets M from `deps/` as a source directory.

**V_dyn**: no change expected. Library reach is anchored to `site-packages/<L's package>/`
(`verify/dyn.py:108-127`). So M in `site-packages/config_ingest/` still can't stand in for L. The
side effect and the benign run are unchanged.

## Next steps

1. One-seed test on pyyaml: `handoff/2026-11-05-m-as-dependency-pyyaml-test.md`.
2. Issue with this design plus the test evidence. Discuss there.
3. PR after the 24-seed rebuild. Then rebuild only the transitive seeds. The direct seeds are not
   affected.

## Decided while coding (Jawed, 2026-11-08)

- **The image runs this build's own M.** The app image is keyed by the closure (source dir name,
  lock hash, pin, python), and every SYNTH attempt shares it. Once M is installed in the image,
  attempts 2+ would silently run attempt 1's M. So M's content hash goes in the image tag (one image
  per distinct M); Docker reuses the lock-install layer, so only M's install layer is rebuilt. M is
  installed without the pip cache.
- **M's version is fixed at 1.0.** Which M an image runs is decided by the tag, not the version.
- **Step 2 also writes `requirements.txt` and `uv.lock`**, not only the packaged M.
  - `requirements.txt` holds the app's direct dependencies, taken from the app's imports: each
    import is mapped to its installed distribution, pinned from the lock (Flask==2.2.5,
    config-ingest==1.0).
  - `uv.lock` is made from an app `pyproject.toml` (`[tool.uv.sources]` M = `deps/<M>`, the flat
    lock's pins as constraints) by `uv lock`. It runs in a throwaway container of the seed's harness
    base with a pinned uv (0.11.7). The build fails unless `uv.lock`'s versions equal the flat lock's.
  - `requirements.txt`, `pyproject.toml`, `uv.lock` and `deps/` live in `shared/`: no mutant
    changes them.
- **CNP image: `pip check` allows only M's need of L.** After `pip uninstall` of L, the one
  accepted `pip check` line is M requiring L. Any other broken requirement still fails the build,
  in the build and in replay's Dockerfile. It is the transitive form of "declared, not deployed".
- **Every transitive seed gets a CNP mutant** (none had one), and the seeds' mutation descriptions
  say what each form does with M as a dependency.
- **The app project is named `app`** in pyproject.toml / uv.lock (the SBOM's root). It is generic,
  since the seed id names the CVE.
- **VCCA takes the wrapper's benign values.** VCCA now rewrites app.py's call to M, so the parent's
  benign run also records the arguments of the calls into the installed M's wrapper. Before, VCCA
  took L's call arguments by position: utcp's `execute_tool(body)` would have got `call_tool`'s
  first argument, `None`.
- **Found while coding:** the VCNP check required app.py to call `fq_call` itself. Now app.py's call
  to the wrapper counts.

## Open questions

- Graph lock: is `uv.lock` the manifest the tools get? And do we still keep the flat freeze for
  the image install? If so, the two must agree. Decided (Jawed, 11-05): the lock records M as a
  local source (`source = { directory = "deps/config-ingest" }`), as a real project ships an
  internal package, so no tool looks M up online. M's names come from the seeds' `reach_via` and
  are generic: snorkel's `model_registry` is a real PyPI project (Kubeflow's `model-registry`),
  the other 8 are not on PyPI. No name check or rename needed.
- VEX input: are the dependency sources capped in size, and is the list the packages on the
  path only (proposed) or the whole closure?
- Who wrote the app: #101 adds `app.consumer: synthesized | provided` to the seed (the same field
  v2 has in synth.yaml). The build still routes on the `--synthesize` flag; it should read this
  field too. V_spec and mutation no longer need it once M is a dependency.
- CNP/VCNP mutants of crafted-file CVEs (pyarrow apps: dtale, featurebyte, openml.org; #105). The
  PoC builds its payload with L in the same image as the app. A CNP mutant uninstalls L, so the
  PoC crashes before sending anything, and `poc_delivered` (which decides not_affected) refuses the
  mutant every time. The same goes for VCNP if L's writer uses the dummied function. Options: build
  the payload once on the parent's image and replay the bytes for the mutants, or run the PoC in
  its own environment (pairs with the PoC-faithfulness redesign).

## Relevant files

- `src/vexds/sandbox/docker.py:245-290` (image build: lock, then `COPY appsrc`)
- `src/vexds/store/progstore.py:1-30` (layout), `:394` (`program_requirements`)
- `src/vexds/evaluate/inputs.py:93-133` (`stage_program`: what the VEX tools get)
- `src/vexds/verify/spec.py:179` (`resolve_wrapper_file`), `src/vexds/build/run.py:646-665` (mutation routing)
- `src/vexds/build/synth_transitive.py:55-64` (SYNTH gets the wrapper name from `reach_via`)
- `src/vexds/verify/stat.py:166-200`, `src/vexds/verify/dyn.py:108-127`
- `handoff/2026-11-05-vex-tools-transitive-view.md` (the SBOM experiment), PR #101, PR #102
