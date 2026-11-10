---
title: "Real-app mutants (#109): paper10 regression check, titiler-multidim and dtale"
type: source
status: stable
sources: [../raw/2026-11-10-realapp-mutants-check/README.md, ../../src/vexds/build/run.py, ../../src/vexds/build/mutate.py, ../../src/vexds/verify/spec.py, ../decisions/2026-11-10-realapp-mutants.md]
updated: 2026-11-10
updated_by: claude (session vex-ds-v4-f5, for Jawed)
---

Runs behind [[2026-11-10-realapp-mutants]]. Each seed's `metrics.json` is copied to
`wiki/raw/2026-11-10-realapp-mutants-check/` (`<run>--<seed>.json`, with a README naming each run's commit). The
build logs, samples and databases stay outside the repo. Every run used fresh images, under the shared Docker
lock.

## 1. Synthetic seeds: no regression

Baseline: main at `07507d9`, in a separate worktree. Branch: `claude/realapp-mutants` at `8ce3bde`, which is
`07507d9` merged plus #109. The branch runs reuse the baseline's admitted apps and PoCs (`--reuse-app`), so the
two sides judge the same parents. The transitive seed is built with `--synthesize` (#117).

| seed | main `07507d9` (paper10-main5 / main5t) | branch `8ce3bde` (paper10-branch6 / branch6t) |
|---|---|---|
| pyyaml-cve-2020-14343 | VCNP, VCNIEP, VCCA, CNP admitted (4/4); obfuscations 9/9 | 4/4; obfuscations 9/9 |
| utcp-cli-cve-2026-45369 | 4/4; obfuscations 10/10 | 4/4; obfuscations 10/10 |
| utcp-cli-cve-2026-45369-transitive | 4/4; obfuscations 10/10 | 4/4; obfuscations 10/10 |

The only difference is new: the branch's `metrics.json` also lists the forms the seed refuses, with the reason
(`skip_inline_mitigations_already_exist`):
- pyyaml: the unsafe_parser profile's `none` reason (no sound input filter exists for an unsafe parser);
- utcp-cli, both settings: the seed's `skip:` ("IMAE is open until #68 decides whether a sound check exists
  per profile").

On utcp-cli-transitive, VCNIEP and CNP are admitted, so `library_not_reached` does not reject them there. That
seed has no `library_reach_file`, so the probe only records its reading (pre-review point 1).

Two more synthetic seeds, run on #109's code outside this comparison:
- ply-cve-2025-56005 (tests/fixtures/seeds_v2, built by SYNTH on `bd8986e`, run by vex-ds-v4-07): VCNP, VCNIEP,
  VCCA and CNP admitted, obfuscations 10/10. VCCA's `sink_args_constant` decides and is triggered. This parent
  calls `yacc.yacc` only in the handler, so it does not exercise the startup filter; that stays covered by a
  unit test.
- pyjwt-cve-2026-48522-transitive (the freeze-integration rehearsal `3842de2`, #109 at `bba6866`, before the
  pre-review fixes): 4/4 admitted, obfuscations 9/9.

Decision 7's condition ("the paper10 rerun shows no regression") is checked on these 5 seeds only.
`library_not_reached` now decides VCNIEP and CNP on 13 synthetic seeds, and the VCCA check changed after these
runs (`c3d17d2`, `ef83ccf`: hash comparison, cap of 50 with dropped calls unmeasured, call-only mode "some"). The
full check is the synthetic freeze run on `e837df6` (#124 merged with main `0c008f7`), which builds all of paper10
and paper10-direct.

An earlier pair, main `dfe072f` (paper10-main4, main4t) against the branch at `85b14f3` (paper10-branch5),
gave the same counts on pyyaml and utcp-cli.

## 2. Real apps

The two seeds are copies of #107's bundles (origin/claude/realworld-datasets, private) in
`freeze-test/realapp-mutants/seeds/`, with these #109 additions:
- titiler-multidim: `vulnerable_functions` from the fsspec 2026.6.0 fix (`ReferenceFileSystem._process_references1`,
  `_process_templates`, `_process_gen`);
- dtale: `skip: vulnerable_code_not_present` (pyarrow's vulnerable code is compiled);
- both: `app/poc.py`, the PoC admitted in an earlier run (titiler-run3, dtale-run4), so later runs synthesize no
  PoC. Without it, dtale's PoC synthesis failed 9 times over runs 5 and 6.

"Files" is the `files` field of the mutant's metrics entry: the app files the form rewrote.

### titiler-multidim (direct, fsspec 2024.9.0)

| form | run3 (branch at `2206a44`, before the pre-review fixes) | run4 (`8ce3bde`) |
|---|---|---|
| VCNP | **admitted**: dummies the three `ReferenceFileSystem` methods in the installed fsspec; no app file changed | **admitted** |
| VCNIEP | **admitted**: dead guard over both `fsspec.filesystem` calls in `titiler/xarray/reader.py` | **admitted** |
| VCCA | applied (`reader.py`, the `reference_args` dict literal behind `**reference_args`), **rejected by V_dyn**: the PoC still wrote its file (`fs_region` triggered). The constant `fo` is the benign run's value, `http://127.0.0.1:9777/reference.json`: the PoC's own server, so the PoC still serves the payload there. | applied, **rejected by V_dyn** again: `fs_region` triggered, the same constant |
| CNP | **refused**: `pip check: s3fs 2024.9.0 requires fsspec, which is not installed` (decision 1) | **refused**, same reason. The recorded text also quoted the RUN step (its awk filter has pip check's phrases); fixed at `6cfa86e`, checked offline |
| obfuscations | 3/3 preserved (alias_imports on the parent, VCNP and VCNIEP) | 3/3 preserved |

Run4 also lists the IMAE refusal (the unsafe_parser profile's reason). The VCCA rejection is the intended outcome: the mutant was not not_affected, and V_dyn caught it.
Follow-up (not done): refuse at mutation time a constant that is a loopback URL, since it points at the PoC's
own server.

### dtale (transitive: dtale → pandas → pyarrow 14.0.0)

| form | run4 (branch at `2206a44`) | run7 (`8ce3bde`, log `dtale-run7b.log`) |
|---|---|---|
| VCNP | not tried (the seed's `skip:`), but not yet listed in `metrics.json`: the per-seed refusals are recorded from `65b196d` on | **refused** by the seed's `skip:`, listed in `metrics.json`: pyarrow's vulnerable code is compiled (decision 3) |
| VCNIEP | **admitted**: dead guards in `dtale/views.py` **and** `dtale/cli/loaders/parquet_loader.py`, all or nothing | **admitted**, same two files |
| VCCA | **refused** at mutation time: `parquet_loader.py`: the benign value of argument 0 is not a plain literal (`<FileStorage: 'data.parquet' ...>`). The value is the first recorded `read_parquet` call's, made by `views.py`'s upload; the message names the file being rewritten when it stopped. The refusal is right either way. | **refused**, same reason |
| CNP | **refused**: the image without pyarrow failed `pip check` on a conflict it already had (`wheel 0.46.3 has requirement packaging>=24.0`). Fixed at `fa99459`: pip check now ignores version conflicts and fails only on a missing requirement. | applied in call-only mode (pandas imports without pyarrow; both `read_parquet` calls in the feature-off guard), **rejected** twice. V_spec: dtale's own `try: from pandas._testing import ...` made the gate take the import-guard rules; fixed at `6cfa86e` (the mode is read from the calls). V_dyn: `feature_off_reached` not triggered, because the PoC imports pyarrow to write its parquet file and crashes before uploading in the image without pyarrow. Follow-up: build the payload where L is installed. |
| obfuscations | none tried | none tried |

dtale gets no obfuscations because the obfuscators rewrite `app.py` only (`build/run.py` `_emit_obfs`). dtale's
`app.py` is glue that neither obfuscator changes, so both are skipped as no-ops. This predates #109 and is
unchanged by it.

dtale-run8 on `6cfa86e` (log `dtale-run8.log`) gives the same forms as run7. CNP's V_spec now passes ("2 call(s) of `pandas.read_parquet` in 2 app file(s) ... every file satisfies the postcondition"); V_dyn still rejects it for the PoC reason (`feature_off_reached` not triggered, `library_not_reached` triggered).

## 3. `make test-slow`

- `cf80df1` (code as `8ce3bde`), fresh images: **1922 passed, 5 skipped, 0 failed** (`test-slow.log`).
- `6cfa86e` (the two CNP fixes), fresh images: **1924 passed, 5 skipped, 0 failed** (`test-slow2.log`).

## See also
- [[2026-11-10-realapp-mutants]] - the decision these runs check
- [[2026-11-09-v2-provided-apps]] - provided apps as v2 seeds
