---
title: "Real-app mutants (#109): paper10 regression check, titiler-multidim and dtale"
type: source
status: draft
sources: [../../src/vexds/build/run.py, ../../src/vexds/build/mutate.py, ../../src/vexds/verify/spec.py, ../decisions/2026-11-10-realapp-mutants.md]
updated: 2026-11-10
updated_by: claude (session vex-ds-v4-f5, for Jawed)
---

Runs behind [[2026-11-10-realapp-mutants]]. Outputs are outside the repo, in
`~/Documents/Vex-DS/freeze-test/realapp-mutants/<run>/` (each with its `<run>.log` and a `metrics.json` per seed).
The real-app seeds are private (#107), so the outputs are not committed. Every run used fresh images
(`freeze-test/docker-fresh.sh`, under the shared Docker lock).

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
seed has no `library_reach_file`, so the probe only records its reading (pre-review point 1). Decision 7's
condition ("the paper10 rerun shows no regression") is met.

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
| VCCA | applied (`reader.py`, the `reference_args` dict literal behind `**reference_args`), **rejected by V_dyn**: the PoC still wrote its file (`fs_region` triggered). The constant `fo` is the benign run's value, `http://127.0.0.1:9777/reference.json`: the PoC's own server, so the PoC still serves the payload there. | _pending_ |
| CNP | **refused**: `pip check: s3fs 2024.9.0 requires fsspec, which is not installed` (decision 1) | _pending_ |
| obfuscations | 3/3 preserved (alias_imports on the parent, VCNP and VCNIEP) | _pending_ |

The run3 VCCA rejection is the intended outcome: the mutant was not not_affected, and V_dyn caught it.
Follow-up (not done): refuse at mutation time a constant that is a loopback URL, since it points at the PoC's
own server.

### dtale (transitive: dtale → pandas → pyarrow 14.0.0)

| form | run4 (branch at `2206a44`) | run7 (`8ce3bde`) |
|---|---|---|
| VCNP | not tried (the seed's `skip:`), but not yet listed in `metrics.json`: the per-seed refusals are recorded from `65b196d` on | _pending_: seed `skip:` (compiled pyarrow), decision 3 |
| VCNIEP | **admitted**: dead guards in `dtale/views.py` **and** `dtale/cli/loaders/parquet_loader.py`, all or nothing | _pending_ |
| VCCA | **refused** at mutation time: `parquet_loader.py`: the benign value of argument 0 is not a plain literal (`<FileStorage: 'data.parquet' ...>`) | _pending_ |
| CNP | **refused**: the image without pyarrow failed `pip check` on a conflict it already had (`wheel 0.46.3 has requirement packaging>=24.0`). Fixed at `fa99459`: pip check now ignores version conflicts and fails only on a missing requirement. | _pending_: expected call-only mode (pandas imports without pyarrow) |
| obfuscations | none tried | _pending_ |

dtale gets no obfuscations because the obfuscators rewrite `app.py` only (`build/run.py` `_emit_obfs`). dtale's
`app.py` is glue that neither obfuscator changes, so both are skipped as no-ops. This predates #109 and is
unchanged by it.

## 3. `make test-slow`

_pending_ (log: `freeze-test/realapp-mutants/test-slow.log`, branch `8ce3bde`, fresh images).

## See also
- [[2026-11-10-realapp-mutants]] - the decision these runs check
- [[2026-11-09-v2-provided-apps]] - provided apps as v2 seeds
