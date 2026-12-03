---
title: "A reused consumer or PoC keeps the record of the build that generated it; `vexds dataset carry-provenance`"
type: decision
status: draft
sources: [../../src/vexds/build/synth.py, ../../src/vexds/build/run.py, ../../src/vexds/build/writer.py, ../../src/vexds/store/carry_provenance.py, ../../src/vexds/store/migrate_stores.py, ../../src/vexds/evaluate/metrics/rejections.py, ../../tests/unit/test_carry_provenance.py, ../../tests/unit/test_reuse_app.py, 2026-09-30-synth-targets.md]
updated: 2026-12-03
updated_by: claude (subagent, vex-ds-v4-0b/carry-provenance, for Jawed)
---

The paper (impl.tex §4.2.1) says every generated file records, in its sample's provenance, the
prompt id and version, the model, the sampling temperature and a digest of the prompt. The data of
record (`rebuild-2026-11-25/all-repack-35c01bab`, 420 samples) was built with `--reuse-app`, which by
decision 6 of [[2026-09-30-synth-targets]] wrote a bare marker
(`{"prompt_id": "reused", "model": null, "from": <part>}`) for every reused target: 418 of 420
samples have no record, and the 6 canonical samples of real-world transitive seeds (RW4-RW9) say
`origin: llm` for a provided app (M7 of the 2026-12-03 paper review, issue #180:
`paper-review-2026-12-03/M7-provenance.md`, outside git). The original records still exist locally for
374 samples. Jawed chose option (b): carry the records forward in the code, and patch a copy of the
release from the original builds, with no rebuild. Real-world seeds are written RW1-RW10 as in M7.

## Decisions

1. **A reused target keeps the record of the build that generated it.** This amends decision 6 of
   [[2026-09-30-synth-targets]] ("a `--reuse-app` closure is a reused marker naming its origin"). The
   entry is the generating build's own entry, unchanged (`prompt_id`, `model`, `version`,
   `prompt_sha`, `temperature`), plus one key:

   ```json
   "reused_from": {"dataset": "freeze-2026-11/synthetic-direct",
                   "record": "banks-cve-2026-44209/synth/sample.json",
                   "file": "banks-cve-2026-44209/synth/code/app.py",
                   "sha256": "<sha256 of that file in that dataset>",
                   "match": "exact"}
   ```

   `dataset` names the dataset folder (in a build: `_recorded_path`, never a host path; in the patch:
   the folder's last two parts). `record` is the sample that holds the record, `file` the generated
   file it describes, both relative to `dataset`. `match` is `exact`, or `comments_stripped` when the
   consumer was found equal only once comments and docstrings are ignored: the record describes the
   text before the strip. The marker's `from` is dropped from a carried entry; `reused_from.dataset`
   replaces it.
   **Why:** the record is what lets a reader tell which template and model produced the file; the
   marker said only that this run made no call. `reused_from` keeps that second fact, so the old
   concern of decision 6 (a reused file must not look like a call of this run) still holds: a reader
   tells a carried entry from a fresh call by `reused_from`. The runs row keeps `synth_backend:
   reused`.
2. **A carried entry is carried on as is.** Reusing a dataset that itself reused gives the entry of the
   build that generated the code, not of the last hop (`carry_record`: an entry with `reused_from` or
   `incomplete` is copied unchanged). A source entry that is `staged` stays `staged`.
3. **A provided app is `staged` and its origin `fixture`.** `writer.make_sample` derives `fixture` from
   `is_provided_app(seed)` as well as from a `staged` app entry, so a real project is never `llm`.
   `_stage_frozen_closure` (the transitive `--reuse-app` path that real-world transitive seeds take)
   records a provided app as `staged`.
4. **No record, no invented one.** In a build, a source with no sample, or with only a marker, still
   gives the plain `reused` marker. The patch (below) adds an explicit `incomplete` block when it knows
   part of the story:

   ```json
   {"prompt_id": "reused", "model": null, "from": "realworld-p150",
    "reused_from": {... only when the code was checked against the generating build ...},
    "incomplete": {"missing": ["prompt_id", "version", "model", "prompt_sha", "temperature"],
                   "reason": "...", "known": {"calls": 3, "prompt_tokens": ..., ...}}}
   ```

   Inferred values (the model of a crashed seed's sibling seeds, the prompt version of the commit) are
   left out of the entry: they stay in this page and in M7.
5. **`runs.synth_model` gets the carried model** (the app's, else the PoC's, as `SynthResult.model`
   always chose). `synth_backend` stays `reused` / `staged`: it says how this run got the code.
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

- **`provenance.synth`** of every sample.json of a seed with a reused target (D, D_obf, D_rej; mutants
  and twins share the parent's map, and a seed whose samples disagree is refused). A `--from` build
  matches a seed when it holds a folder of the same seed id whose `shared/poc.py` has the same sha256,
  and, when the app target is reused, the same consumer: the synth program's `code/` and the `.py`
  files of `shared/deps/` (the wrapper M), equal byte for byte or as ASTs with docstrings dropped.
  Two matching `--from` builds stop the run before anything is written (ambiguous). A matched build
  with no `sample.json` gives an `incomplete` entry with `reused_from` (`record: null`) and what its
  `metrics.json` kept. With no match, a `--known-from` build with a folder of the same seed id gives an
  `incomplete` entry whose `known` holds its `metrics.json` token counts, checked on the seed id only.
  Otherwise the seed is unmatched, left as it was and listed.
- **`provenance.synth.app`** of a provided app becomes `staged`, and `provenance.origin` `llm`
  becomes `fixture`.
- **`runs.synth_model`** where NULL, from the carried records.
- **`copied_from`** in `D_rej/*/origin.json`: absolute becomes relative (decision 6).

Each rewritten JSON file must already be in `json.dumps(indent=2)` form, so no other byte changes.
`<out>/CARRY-PROVENANCE.json` lists every changed file and field, each seed's old and new entry per
target, the `--from` folders refused for it and why, the samples per outcome and store, and the run
rows changed. FROZEN.json is not touched: `vexds report rq1 --dataset <out>` rewrites it. No Docker, no
model call.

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
| realworld-p150 (RW7-RW9) | incomplete | 9 | 9 | 0 | 18 | 3 |
| fb-direct (RW10, already complete) | complete | 1 | 1 | 0 | 2 | 1 |
| **total** | | **158** | **257** | **5** | **420** | **39** |

No sample is unmatched. 473 files change: 418 sample.json (6 of them also `origin` llm -> fixture,
RW4-RW9's canonical samples), 54 origin.json, and vexds.db (`synth_model` on 33 runs). Every complete
record is `rho_app_v1` v3 / `rho_poc_v1` v7, `claude-opus-4-6`, temperature null (not sent), with its
`prompt_sha`. 16 consumers match as `comments_stripped`: 7 synthetic-direct `app.py` (as M7 found) and
the wrapper M of 9 transitive seeds, whose docstrings the build stripped (M7 compared `app.py` only).

The incomplete ones:

- **linuxfabrik-lib-T, redshift-connector-T (28 samples).** Code matched in `v4-transitive10/run1`
  (PoC exact, consumer equal modulo stripped docstrings), but that build crashed after admission and
  kept neither sample.json nor metrics.json. M7: the generating commit ad160338 has prompt versions
  3/7 and the same run's other 6 seeds used `claude-opus-4-6`; neither is written into the entry.
- **RW7-RW9 (18 samples).** Their PoCs were generated on a remote host; no local build holds the code.
  The freeze's realworld-transitive folder for RW7 has no `shared/poc.py`, so it is refused. `known`
  holds p150-old's PoC calls, tokens and cost (RW7 3 calls / $0.62, RW8 9 / $1.43, RW9 6 / $0.96),
  matched on the seed id only.

Checks (RUN-prov.txt): every file outside the 473 is byte-identical; in each changed JSON file only the
listed fields differ; every vexds.db table equals the original row for row apart from
`runs.synth_model`. The sample-id digest (`8d80367e...`, as in the release's FROZEN.json) and a digest of
every sample's label fields are equal. `vexds report rq1` prints the same table; its FROZEN.json differs
only in `synth_prompt_ids` (`rho_app_v1` added). `vexds report rq3` for `nat3-cisa-gemma4-26b-a4b` and
`nat3-cisa-gemma4-26b-a4b-pretriage3` gives the same JSON apart from the dataset path, and so does
`vexds report rejections` on the two folders.

## What stays open

- RW7-RW9's original records are on the contributor's remote build. With them, rerun the command with
  that build as a `--from`; the entries become complete.
- The patched copy's FROZEN.json and MERGE.json still hold absolute host paths (as the release's do), and
  `generator_verdicts.raw_output.run_dir` / `samples.json_path` point into the original folders.
- Copies of the release's sample.json already handed to NAT, OWASP, replicate and tavily runs keep the old
  bytes. No reader found so far hashes sample.json; not checked exhaustively (M7).
- Which folder is the data of record from now on, and the paper text (impl.tex, schema.tex, App. E/H),
  is Jawed's call.

## See also
- [[2026-09-30-synth-targets]] - decision 6, amended here
- [[2026-11-25-dataset-merge]] - the merge that built the release; same copy-then-move rules
- [[2026-11-25-separate-stores]] - the D / D_obf / D_rej layout and origin.json
