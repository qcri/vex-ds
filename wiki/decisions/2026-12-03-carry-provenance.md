---
title: "A reused consumer or PoC carries the generating build's record unchanged; `vexds dataset carry-provenance`"
type: decision
status: draft
sources: [../../src/vexds/build/synth.py, ../../src/vexds/build/run.py, ../../src/vexds/build/writer.py, ../../src/vexds/store/carry_provenance.py, ../../src/vexds/store/migrate_stores.py, ../../src/vexds/evaluate/metrics/rejections.py, ../../tests/unit/test_carry_provenance.py, ../../tests/unit/test_reuse_app.py, 2026-09-30-synth-targets.md]
updated: 2026-12-03
updated_by: claude (subagent, vex-ds-v4-0b/carry-provenance, for Jawed)
---

The paper (impl.tex §4.2.1) says every generated file records, in its sample's provenance, the
prompt id and version, the model, the sampling temperature and a digest of the prompt. The data of
record (`rebuild-2026-11-25/all-repack-35c01bab`, 420 samples) was built with `--reuse-app`, which by
decision 6 of [[2026-09-30-synth-targets]] wrote a marker
(`{"prompt_id": "reused", "model": null, "from": <part>}`) for every reused target: 418 of 420
samples have no record, and the 6 canonical samples of real-world transitive seeds (RW4-RW9) say
`origin: llm` for a provided app (M7 of the 2026-12-03 paper review, issue #180:
`paper-review-2026-12-03/M7-provenance.md`, outside git). The original records still exist locally for
374 samples. Jawed chose option (b): carry the records forward in the code, and patch a copy of the
release from the original builds, with no rebuild. Real-world seeds are written RW1-RW10 as in M7.

## Decisions

1. **A reused program's record is the generating build's record, unchanged.** This replaces decision 6
   of [[2026-09-30-synth-targets]] for reused targets ("a `--reuse-app` closure is a reused marker
   naming its origin"). `provenance.synth.app` and `.poc` hold exactly what the build that generated
   the file wrote, in the shape a fresh build writes for a model call:

   ```json
   {"prompt_id": "rho_app_v1", "model": "claude-opus-4-6", "version": 3,
    "prompt_sha": "8ec350aafe0d9c51", "temperature": null}
   ```

   Nothing is added: no marker, no field naming the earlier dataset. A reused program's record cannot be
   told from the original build's. (Jawed, 2026-12-03, replacing a first version of this page that
   tagged the record with `reused_from`.)
   **Why:** the record says which template and model produced the file, which is what the paper
   promises and what a reader needs to check it. That the file was copied between builds is build
   history; it is kept where the build history already lives (decision 5), not in the sample.
2. **A field no build recorded is null.** A reused target whose generating build kept no record (it
   crashed before writing a sample, or the record is on another host) gets the same five keys, all
   null. No extra marker field. Values that can only be inferred (a sibling seed's model, the prompt
   version of the run's commit) are not written; they are in this page and in M7. `temperature: null`
   is also what a fresh build writes for "not sent"; the two cases differ only in the other fields.
3. **A provided app is `staged`, its origin `fixture`**, as a fresh build writes it
   (`stage_affected`: `{"prompt_id": "staged", "model": null}`; so does every synth sample of a provided app in the freeze).
   `writer.make_sample` derives `fixture` from `is_provided_app(seed)` as well as from a `staged` app
   entry, so a real project is never `llm`. `_stage_frozen_closure` (the transitive `--reuse-app` path
   that real-world transitive seeds take) records a provided app as `staged`.
4. **Future builds need no patch.** `--reuse-app` (`_stage_frozen_closure`, `reuse_affected`,
   `stage_affected`) reads the source's synth `sample.json` and carries each target's record unchanged
   (`TargetProvenance.reused(entry)`, `generation_record`). A `staged` entry stays `staged`. A source with
   no sample, or with the old `reused` marker, gives the all-null record (decision 2). `runs.synth_model`
   gets the carried model (the app's, else the PoC's, as before); `synth_backend` stays `reused`: the
   run row, not the sample, says how this run got the code.
5. **Build history stays outside the sample.** In a build, the attempt record in `metrics.json` keeps
   `reused_from` (the code's path in the source dataset) and, for a reused PoC, `reused_sha256`, as
   before. The patch writes it to `CARRY-PROVENANCE.json` and `RUN-prov.txt` next to the patched dataset.
6. **`origin.json` holds no host path.** `copied_from` of a D_rej attempt that `migrate-stores`
   copied is written relative to the attempt's own folder; `migrate_stores.copied_from` and
   `report rejections` read both forms. A relative path resolves only from the dataset's own place
   relative to the source build, as an absolute one resolves only on its host.

## `vexds dataset carry-provenance`

```
vexds dataset carry-provenance --dataset <built> --out <copy> \
    --from <build that generated the code> [--from ...] [--known-from <build>]
```

It copies `--dataset` to `--out` (built next to it and moved in at the end; `--out` must be empty and
outside `--dataset`) and rewrites in the copy only:

- **`provenance.synth`** of every sample.json of a seed with a target that is not already a record or
  `staged` (D, D_obf, D_rej; mutants and twins share the parent's map, and a seed whose samples
  disagree is refused). A `--from` build matches a seed when it holds a folder of the same seed id whose
  `shared/poc.py` has the same sha256 and, when the app target needs a record, the same consumer: the
  synth program's `code/` and the `.py` files of `shared/deps/` (the wrapper M), equal byte for byte or
  as ASTs with docstrings dropped (`comments_stripped`: the record describes the text before comments
  were stripped). Two matching `--from` builds stop the run before anything is written (ambiguous). The
  matched build's record is written unchanged (decision 1); a matched build with no record gives the
  all-null record (**incomplete**); no matching build also gives the all-null record (**unmatched**,
  listed on stdout).
- **`provenance.synth.app`** of a provided app becomes `staged`, and `provenance.origin` `llm`
  becomes `fixture`.
- **`runs.synth_model`** where NULL, from the carried records.
- **`copied_from`** in `D_rej/*/origin.json`: absolute becomes relative (decision 6).

Each rewritten JSON file must already be in `json.dumps(indent=2)` form, so no other byte changes.
`<out>/CARRY-PROVENANCE.json` holds the history: per seed and target the status, the old and new entry,
the source (dataset, sample, generated file, sha256, match), the `--from` folders refused and why, and
`known`: what the matched build's `metrics.json` kept, or, for an unmatched seed, what a `--known-from`
build's `metrics.json` of the same seed id kept (checked on the seed id only). It also lists every
changed file and field and the run rows changed. FROZEN.json is not touched:
`vexds report rq1 --dataset <out>` rewrites it. No Docker, no model call.

## The patched release (2026-12-03)

`rebuild-2026-11-25/all-repack-35c01bab-prov` (outside git; commands and checks in
`rebuild-2026-11-25/RUN-prov.txt`), from the freeze builds `freeze-2026-11/{synthetic-direct,
synthetic-transitive, realworld-direct, realworld-transitive}` and `v4-transitive10/run1`, with
`rq2-v2-inputs-copy-2026-11-30/p150-old` as `--known-from`:

| part | outcome | D | D_obf | D_rej | samples | seeds |
|---|---|---|---|---|---|---|
| synthetic-direct | complete | 68 | 109 | 1 | 178 | 15 |
| synthetic-transitive | complete | 28 | 52 | 1 | 81 | 6 |
| transitive10 | complete | 29 | 52 | 1 | 82 | 6 |
| transitive10 | incomplete | 10 | 18 | 0 | 28 | 2 |
| realworld-direct (RW1-RW3) | complete | 8 | 12 | 1 | 21 | 3 |
| realworld-transitive (RW4-RW6) | complete | 5 | 4 | 1 | 10 | 3 |
| realworld-p150 (RW7-RW9) | unmatched | 9 | 9 | 0 | 18 | 3 |
| fb-direct (RW10, already complete) | complete | 1 | 1 | 0 | 2 | 1 |
| **total** | | **158** | **257** | **5** | **420** | **39** |

473 files change: 418 sample.json (6 of them also `origin` llm -> fixture, RW4-RW9's canonical
samples), 54 origin.json, and vexds.db (`synth_model` on 33 runs). Over the 420 samples, the app entry
is `rho_app_v1` v3 / `claude-opus-4-6` with its `prompt_sha` in 341, `staged` in 51 (the provided apps),
all null in 28; the PoC entry is `rho_poc_v1` v7 / `claude-opus-4-6` in 374, all null in 46. Every
complete record has `temperature: null` (not sent). 16 consumers matched as `comments_stripped`:
7 synthetic-direct `app.py` (as M7 found) and the wrapper M of 9 transitive seeds, whose docstrings the
build stripped (M7 compared `app.py` only).

Not complete:

- **linuxfabrik-lib-T, redshift-connector-T (28 samples, incomplete).** Code matched in
  `v4-transitive10/run1` (PoC exact, consumer equal modulo stripped docstrings), but that build crashed
  after admission and kept neither sample.json nor metrics.json. M7: the generating commit ad160338
  has prompt versions 3/7 and the same run's other 6 seeds used `claude-opus-4-6`; not written
  (decision 2).
- **RW7-RW9 (18 samples, unmatched).** Their PoCs were generated on a remote host; no local build holds
  the code. The freeze's realworld-transitive folder for RW7 has no `shared/poc.py`, so it is refused.
  The manifest's `known` holds p150-old's PoC calls, tokens and cost (RW7 3 calls / $0.62,
  RW8 9 / $1.43, RW9 6 / $0.96), matched on the seed id only.

Checks (RUN-prov.txt): every file outside the 473 is byte-identical; in each changed JSON file only the
listed fields differ; every vexds.db table equals the original row for row apart from
`runs.synth_model`. The sample-id digest (`8d80367e...`, as in the release's FROZEN.json) and a digest of
every sample's label fields are equal. `vexds report rq1` prints the same table; its FROZEN.json differs
only in `synth_prompt_ids` (`["reused", "rho_poc_v1", "staged"]` -> `["rho_app_v1", "rho_poc_v1",
"staged"]`). `vexds report rq3` for `nat3-cisa-gemma4-26b-a4b` and `nat3-cisa-gemma4-26b-a4b-pretriage3`
gives the same JSON apart from the dataset path, and so does `vexds report rejections` on the two folders.

## What stays open

- RW7-RW9's original records are on the contributor's remote build. With that build (code and samples)
  as a `--from`, the command fills them.
- Whether to write the inferable fields of the 2 crashed transitive10 seeds (prompt ids and versions
  from the commit, model from the run) is Jawed's call; today they are null.
- The patched copy's FROZEN.json and MERGE.json still hold absolute host paths (as the release's do), and
  `generator_verdicts.raw_output.run_dir` / `samples.json_path` point into the original folders.
- Copies of the release's sample.json already handed to NAT, OWASP, replicate and tavily runs keep the old
  bytes. No reader found so far hashes sample.json; not checked exhaustively (M7).
- Which folder is the data of record from now on, and the paper text (impl.tex, schema.tex, App. E/H),
  is Jawed's call.

## See also
- [[2026-09-30-synth-targets]] - decision 6, replaced here for reused targets
- [[2026-11-25-dataset-merge]] - the merge that built the release; same copy-then-move rules
- [[2026-11-25-separate-stores]] - the D / D_obf / D_rej layout and origin.json
