# realworld-deep

Real open-source apps admitted on a route that reaches the vulnerable library through **more than one other
package** (three or more hops: the app calls M1, M1 calls M2, ..., and only the last package calls L). The paper's
real-world set keeps to two hops (`realworld-transitive/`: rule from Cathrine, 2026-11-05), so these cases are **not
in the paper**. They are kept here, like the other real-world sets, so the result is not lost (Cathrine, 2026-12-02).
The repo is private. **Do not publish or share** before everyone involved has been told.

| App | Commit | Chain (hops) | Library, CVE | Admitted build | Admitted samples | Live? |
|---|---|---|---|---|---|---|
| EOPF-Explorer/titiler-eopf | 208a4ce (2025-07-30) | app -> titiler.xarray -> zarr -> fsspec (3) | fsspec 2025.7.0, CVE-2026-104851 (GHSA-27vj-qcqg-25rc) | build-12b (2026-11-03) | 2 (`synth`, `synth.obf-alias_imports`) | past commit |

## titiler-eopf 208a4ce

**Route**, frame by frame (the client's `url` query parameter on every route of titiler.xarray's stock factory, no
validation; a `reference::http://<attacker>/ref.json` URL makes fsspec build a ReferenceFileSystem from the attacker's
document and render its `gen` entries with an unsandboxed `jinja2.Template`):

1. app: `titiler/eopf/main.py:67` mounts `titiler.xarray.factory.TilerFactory`; SYNTH's admitted PoC
   (`shared/poc.py` in the archive's build-12b) sends `GET /info?url=reference://::<its ref document URL>&variable=...`.
2. titiler.xarray 0.22.4: `titiler/xarray/io.py:81`, `xarray_open_dataset` -> `zarr.storage.FsspecStore.from_url(url)`.
3. zarr 3.1.1: `zarr/storage/_fsspec.py:246`, `FsspecStore.from_url` -> `fsspec.url_to_fs(url)`.
4. fsspec 2025.7.0: `fsspec/implementations/reference.py:1064`, `ReferenceFileSystem._process_gen` -> `jinja2.Template(...).render(...)`.

**Result** (build-12b, `vexds build --retry-poc 5`): SYNTH wrote the PoC, with the advisory text and the installed code
around the sink in its prompt. Attempt 0 was rejected (blamed on the PoC), and attempt 1 was admitted: V_spec and
V_dyn passed (the witness file was written in `_process_gen`), V_stat failed but is advisory for this seed, and the
fixed-version run (fsspec 2026.6.0) was clean. The import-alias variant kept its label. No mutants: real-app mutants
were not built yet (#109). Rounds 1-11 (PoCs from `vexds synth --app-from`, then V_spec's scan of only `app.py`)
admitted nothing; see `staging/run.out`. A hand-written PoC was used for a host-level check only, is not counted, and
is only in the archive (`not-counted-handwritten/`).

**Build code**: not main. `staging/run-ctx.sh` ran from the worktree `wt-eopf-ctx` (`pipeline_git_rev` 9f5ddc1a):
claude/poc-context 3216d61 (on claude/reach-lazy-module) + claude/fast-verify, manifest-extra-reqs and pip-cache
(#93, #94, #95) + the staged-app V_spec fallback of claude/realapp-transitive-spec, which was uncommitted there.

**The app today**: titiler-eopf's later code (31624f1) reads through obstore, with no fsspec call, so the route
exists only at past commits (screen of 2026-12-02 below).

## Searching for more

Two read-only screens of fsspec leads found no other case: the 2026-11-05 screen (32 leads, all NO) and the
2026-12-02 screen for three or more hops (51 leads: the 3 unscreened past commits of the titiler crawl and 48 current
heads, all NO). The closest one, titiler-multidim at b784516, has the 3-hop code path (`guess_opener` ->
titiler.xarray -> zarr -> fsspec), but `identify_storage_backend` accepts only `file` and `s3` URLs. Reports:
`~/vexds-work/screen-fsspec-2026-11-05/`, `wiki/raw/2026-12-02-realworld-screens/fsspec-deep/`.
App C (in `realworld-transitive/`) also fires through a three-hop path at upload (langchain PDFPlumberLoader ->
pdfplumber -> pdfminer), but its admitted sample was isolated to the two-hop path; no three-hop sample was built.

## Layout

- The full archive is **not in git** (#107 review). The whole working folder `~/vexds-work/realapps/titiler-eopf-208a4ce/`
  (every build round with its `vexds.db`, samples and rejected attempts, the build logs, the staged app, the notes),
  without its installed host virtualenv `hostvenv/` (1.3 GB), is on the cluster's shared disk, team access only:
  `/export/cyb-ai-research-data/cshalby/vexds-realworld-archives/realworld-deep/titiler-eopf-208a4ce/titiler-eopf-208a4ce-full.tar.gz`
  (sha256 `28219663f5e8481f6f909920dff128090b7731ab0a935ac8f05aa68b9216a14f`, also in `SHA256SUMS` there).
- `titiler-eopf-208a4ce/staging/`: the seed as built (legacy format), the glue `app.py`, the lock, `requirements.in`
  and `run.sh` / `run-ctx.sh` / `run.out`, for reading. They are also in the archive.
- `spec/seeds/<seed_id>/`: the app as a schema v2 seed (`seed.yaml`, `synth.yaml` with `consumer: provided` and the
  upstream commit, `verification.yaml`, `mutation.yaml`) and `app/`, the app's files exactly as staged and admitted
  (`diff -r` against the staging and build-12b's program code). Converted on 2026-12-02 with the same converter as the
  other real-world seeds (`wiki/decisions/2026-11-09-v2-provided-apps.md`); it loads to the same pipeline `Seed` as the
  legacy file apart from the paths, `consumer: provided`, the category derived from the profile, and the mutation skips.

## Rebuilds on main's code (2026-12-02)

Archived next to the full archive on the shared disk (not in git; `.gitignore` keeps real-world build runs out):

| Archive | Code | Result | sha256 |
|---|---|---|---|
| `eopf-deep-2026-12-02.tar.gz` (script `eopf-deep-27.sh`) | 3e7928c7 | admitted (D 1, D_obf 1); no mutants (old #109 skips) | `2c4406490f865e24359fd7934dd24cef503cbd89c856b274588fc2cb6ccaca2e` |
| `eopf-deep-2026-12-02-r2.tar.gz` (script `eopf-deep-r2-27.sh`) | 1d1a9d76 | admitted (SYNTH attempt 3, fixed run clean, alias variant kept); all mutations refused | `509b9d4369f1edf52b813830be33f1b34f4865dee08ad656528cdbd2eb9e1c51` |

r2 command: `vexds build --seeds-dir datasets/realworld-deep/spec/seeds --seeds titiler-eopf-ghsa-27vj-qcqg-25rc-transitive --retry-poc 8`.
Mutations refused by the build: VCNP (seed has no `vulnerable_functions`), VCNIEP (`fsspec.url_to_fs` is called at
module level in `titiler/eopf/main.py`, at startup), VCCA (no argument to change), CNP (`pip check`: s3fs 2025.7.0
requires fsspec).

## Caveats

- No NAT or OWASP run was made on it, and it has no mutants (above).
- Screen reports of 2026-12-02 (fsspec deep, pdfminer deep, simple transitive): `wiki/raw/2026-12-02-realworld-screens/`.
