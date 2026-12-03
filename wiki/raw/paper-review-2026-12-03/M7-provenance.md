# M7: generation provenance of the released samples

Investigation only. Nothing in code, data or paper was changed. No Docker, no model call.
Data of record: `rebuild-2026-11-25/all-repack-35c01bab/` (420 sample.json, `vexds.db`, opened read-only).
Scratch scripts: `paper-review-2026-12-03/scratch-m7/` (`s1.py` tabulates the release, `catalog.py` +
`trace2.py` trace back; the raw catalogue was deleted because it held real-world folder names).

Real-world seeds are numbered here, never named (library, version, CVE from the release db `seeds` table):

| id | part in the build | library | CVE |
|---|---|---|---|
| RW1 | realworld-direct | pyarrow 13.0.0 | CVE-2023-47248 |
| RW2 | realworld-direct | pdfminer.six 20221105 | CVE-2025-64512 |
| RW3 | realworld-direct | fsspec 2024.9.0 | CVE-2026-104851 |
| RW4 | realworld-transitive | pyarrow 13.0.0 | CVE-2023-47248 |
| RW5 | realworld-transitive | pdfminer.six 20231228 | CVE-2025-64512 |
| RW6 | realworld-transitive | pyarrow 8.0.0 | CVE-2023-47248 |
| RW7 | realworld-p150 | pdfminer.six 20250506 | CVE-2025-64512 |
| RW8 | realworld-p150 | pdfminer.six 20240706 | CVE-2025-64512 |
| RW9 | realworld-p150 | pdfminer.six 20231228 | CVE-2025-64512 |
| RW10 | fb-direct | pyarrow 10.0.1 | CVE-2023-47248 |

## Summary

- **The release records the original generation for 2 of 420 samples, and for the PoC only.** Those two are RW10's
  canonical sample and its twin. The other 418 carry `{"prompt_id": "reused" | "staged", "model": null}`. None of the
  418 has a prompt version, prompt digest or temperature, and no field says where the reused code came from beyond a
  bare part name (`"from": "synthetic-direct"`).
- **This is by design.** The code (`TargetProvenance.reused/staged`) writes a marker whenever this run made no model
  call. Wiki decision 6 of `wiki/decisions/2026-09-30-synth-targets.md` (lines 116-120) chose this on purpose, replacing
  an older `--reuse-app` that carried the frozen model and prompt forward.
- **The original records still exist locally for 374 of 420 samples (372 traced, plus the 2 already complete).** The
  synthetic consumers and PoCs, and the real-world PoCs, all come from the freeze builds of 2026-11-10/11
  (`local-paper-freeze-dataset/`). Their `synth/sample.json` records `rho_app_v1` v3 / `rho_poc_v1` v7,
  `claude-opus-4-6`, `temperature: null` and a `prompt_sha`. Hash checks confirm the match: PoC sha256 equal for 35 of
  35 seeds, consumer equal or equal apart from stripped comments for 35 of 35.
- **46 samples have only part of a record (18 + 28).**
  - The 18 samples of RW7-RW9 have PoCs that were generated on a remote host. Locally only token counts and costs of
    those calls survive, with no prompt id, version, model or digest.
  - The 28 samples of 2 transitive10 seeds (linuxfabrik-lib-T, redshift-connector-T) come from a seed that crashed
    after admission, so no sample.json was ever written. The code matches byte for byte, but the model and digest were
    never recorded.
- **The release can be patched without rerunning anything** for those 374 samples. The 46 need either the remote
  records (RW7-RW9) or an explicit "reconstructed" marker.
- **A side error in the release:** the 6 canonical real-world transitive samples (RW4-RW9) say `origin: "llm"`, but
  their consumer is a provided application. The original freeze records say `fixture`.

## 1. What the released records contain

### Fields and values

`provenance.synth` has one entry per target (`app`, `poc`). The release holds 4 distinct (app, poc) shapes:

| pattern | `synth.app` | `synth.poc` | samples |
|---|---|---|---|
| P1 synthetic | `{"prompt_id":"reused","model":null,"from":"<part>"}` | same | 369 |
| P2 real-world direct | `{"prompt_id":"staged","model":null}` | `{"prompt_id":"reused","model":null,"from":"realworld-direct"}` | 21 |
| P3 real-world transitive | `{"prompt_id":"reused","model":null,"from":"realworld-transitive" or "realworld-p150"}` | same | 28 |
| P4 RW10 | `{"prompt_id":"staged","model":null}` | `{"prompt_id":"rho_poc_v1","model":"claude-opus-4-6","version":7,"prompt_sha":"bcf61450887e1ee7","temperature":null}` | 2 |

`from` is only the folder name of the build that was reused (rebuild-2026-11-22/<part>), not the build that generated
the code. `synth_seed` is `null` everywhere.

### Counts per part and store

`origin` is split as llm / mutation / fixture / obfuscation.

| part (build folder) | pattern | D | D_OBF | D_rej (sample.json) | total |
|---|---|---|---|---|---|
| synthetic direct (`synthetic-direct`) | P1 | 68 (15 llm, 53 mutation) | 109 | 1 (mutation) | 178 |
| synthetic transitive (`synthetic-transitive`) | P1 | 28 (6 llm, 22 mutation) | 52 | 1 | 81 |
| synthetic transitive, 8 seeds built apart (`transitive10`) | P1 | 39 (8 llm, 31 mutation) | 70 | 1 | 110 |
| real-world direct (`realworld-direct`, RW1-3) | P2 | 8 (3 fixture, 5 mutation) | 12 | 1 | 21 |
| real-world transitive (`realworld-transitive`, RW4-6) | P3 | 5 (**3 llm**, 2 mutation) | 4 | 1 | 10 |
| real-world transitive (`realworld-p150`, RW7-9) | P3 | 9 (**3 llm**, 6 mutation) | 9 | 0 | 18 |
| real-world direct (`fb-direct`, RW10) | P4 | 1 (fixture) | 1 | 0 | 2 |
| **total** | | 158 | 257 | 5 | 420 |

- Synthetic total: 369 (all P1). Real-world total: 51 (21 P2, 28 P3, 2 P4).
- D_rej also holds 61 rejected SYNTH attempts (`D_rej/synth.attempt-*`). These have no sample.json and no
  `provenance.synth`.
  - 54 of them carry an `origin.json` whose `copied_from` is an absolute host path (with the user name, and for 27 of
    them a real-world seed folder).
  - The other 7 have no origin.json: the 6 RW10 attempts and 1 synthetic transitive attempt.
- Per-attempt prompt ids and models are not recorded for any attempt. The freeze `metrics.json` keeps token counts only.
- The release's `metrics.json` for a reused seed has one attempt: `prompt_tokens: 0` plus `reused_from`, which points
  one hop back. The original attempts are not in it. The paper's attempt and cost figures come from the earlier builds
  through `report paper --synth-from` (eval_v2.tex:110 comment).
- Mutants and OBF variants copy their parent's `synth` map, so all samples of one seed have the same synth provenance.

### Example excerpts (one per pattern; `provenance` keys only)

P1, `pyjwt-cve-2026-48522/D/synth/sample.json`:
```json
"origin": "llm",
"synth": {"app": {"prompt_id": "reused", "model": null, "from": "synthetic-direct"},
          "poc": {"prompt_id": "reused", "model": null, "from": "synthetic-direct"}},
"synth_seed": null
```
P2, `<RW1>/D/synth/sample.json`:
```json
"origin": "fixture",
"synth": {"app": {"prompt_id": "staged", "model": null},
          "poc": {"prompt_id": "reused", "model": null, "from": "realworld-direct"}}
```
P3, `<RW4>/D/synth/sample.json` (note `origin: "llm"` on a provided application):
```json
"origin": "llm",
"synth": {"app": {"prompt_id": "reused", "model": null, "from": "realworld-transitive"},
          "poc": {"prompt_id": "reused", "model": null, "from": "realworld-transitive"}}
```
P4, `<RW10>/D/synth/sample.json`:
```json
"origin": "fixture",
"synth": {"app": {"prompt_id": "staged", "model": null},
          "poc": {"prompt_id": "rho_poc_v1", "model": "claude-opus-4-6", "version": 7,
                  "prompt_sha": "bcf61450887e1ee7", "temperature": null}}
```

### `vexds.db` `runs` (43 rows)

| part | runs with samples | `synth_model` | `synth_backend` | `pipeline_git_rev` |
|---|---|---|---|---|
| synthetic-direct | 15 | NULL | `reused` | ac1562cf (build branch) |
| synthetic-transitive | 6 | NULL | `reused` | ac1562cf |
| transitive10 | 8 | NULL | `reused` | ac1562cf |
| realworld-direct (RW1-3) | 3 | NULL | `staged` | 7f59a1d8 (rwd-clean-glue rebuild) |
| realworld-transitive (RW4-6) | 3 | NULL | `reused` | ac1562cf |
| realworld-p150 (RW7-9) | 3 | NULL | `reused` | ac1562cf |
| fb-direct (RW10) | 1 | `claude-opus-4-6` | `staged` | 204797b4 (claude/featurebyte-direct) |
| no sample (rejected seeds) | 4 | NULL | NULL | NULL (3, migrate-stores), ac1562cf (1) |

- The 4 rejected seeds are numexpr, pyyaml CVE-2017-18342, snorkel-T and RW10's transitive form.
- `FROZEN.json` of the release records `synth_models: ["claude-opus-4-6"]` and
  `synth_prompt_ids: ["reused","rho_poc_v1","staged"]`. The only model it knows of is RW10's PoC.

## 2. Why: the code path

The same code is on today's main (`.wt-review-main`, 1fd07cb0, identical line numbers at 35c01bab), on the build
commit ac1562cf (now on `vex-ds-v4-2c/full-runs-vstat-rule-pre-c990`), and on the branch tip
`vex-ds-v4-2c/full-runs-vstat-rule` (890a439b).

- `src/vexds/build/synth.py:231-275` `TargetProvenance`. Lines 255-256 hold `staged()`, which returns
  `prompt_id="staged", model=None`. Lines 259-260 hold `reused(origin)`, which returns `prompt_id="reused", model=None`.
  `to_sample()` (262-275) writes version, prompt_sha and temperature only when `version` is set, and `version` is set
  only for a model call (synth.py:486-489). The line numbers are the same at ac1562cf, 7f59a1d8 and 890a439b.
- `src/vexds/build/run.py`:
  - **Dispatch** (main 1540-1582; ac1562cf 1552-1593; 890a439b 1575-1616). A transitive seed with `--reuse-app`
    always goes to `_stage_frozen_closure`, including real-world transitive seeds that have an `app:` block. That is
    why RW4-RW9 get `app: reused`. A direct seed with an `app:` block goes to `stage_affected`. Any other direct seed
    goes to `reuse_affected`.
  - **`_stage_frozen_closure`** (main 1329, markers at 1362-1363; ac1562cf 1330, 1363-1364). It writes both targets
    as `TargetProvenance.reused(origin)`. The docstring says: "Nothing was generated in this run, so both targets are
    recorded as `reused` ... not as the frozen run's model."
  - **`reuse_affected`** (main 1398, markers 1423-1424; ac1562cf 1397, 1422-1423). It does the same for synthetic
    direct seeds.
  - **`stage_affected`** (main 208, lines 227/238/247; ac1562cf 206, 225/236/245). The app is `staged()` and the PoC
    is `reused(...)` under `--reuse-app` (P2). Only RW10, built fresh with `--retry-poc`, reaches `staged_poc_loop`,
    which records a real model call (P4).
  - The record ends up in sample.json through `synth=synth.provenance()` (run.py 1072/1679/1827). The DB run row is
    filled by `recorder.start_run(seed, synth_model=synth.model, synth_backend=synth.backend)` (run.py 1666-1667).
    `model` and `backend` are the app target's values, else the PoC's (synth.py:314-321). That gives
    `NULL`/`reused` or `NULL`/`staged`.
- `src/vexds/build/writer.py:276`, the same at ac1562cf, 7f59a1d8 and 890a439b:
  `origin = "fixture" if synth.get("app", {}).get("prompt_id") == "staged" else "llm"`. A `reused` app becomes `llm`
  even when it is a provided real-world consumer (the RW4-RW9 error).
- `src/vexds/store/migrate.py:82` (`_origin`, from `runs.synth_backend`) and `store/migrate_stores.py:117`
  (`start_run(..., synth_model=None, synth_backend=None)` for rejected seeds) leave `provenance.synth` unchanged.
- The rule behind it is in `wiki/decisions/2026-09-30-synth-targets.md` §6, lines 116-120: "When a target was not
  generated in this run, its entry is a plain marker ... a `--reuse-app` closure is a reused marker naming its origin.
  This replaces today's `--reuse-app` behaviour of carrying the frozen dataset's original model/prompt id forward as
  if it were this run's." The `Provenance` model comment (spec/models.py:657-664) documents the same.

## 3. Where the original provenance still exists

### Build chain (from RUN files, run scripts and `metrics.json` `reused_from`)

```
release all-repack-35c01bab  <- merge of stores-35c01bab/* + stores-repack-35c01bab/{realworld-p150,fb-direct}
  <- migrate-stores of rebuild-2026-11-25/<part>               (build ac1562cf, --reuse-app, RUN.txt;
                                                                realworld-direct: 7f59a1d8, RUN-rwd-clean.txt)
  <- rebuild-2026-11-22/<part>                                 (synthetic: 2d6b3e7f, RUN-synthetic.txt;
                                                                real: 5c42460d, RUN-realworld.txt)
  <- rebuild-2026-11-19/reuse-src/<part>  (synthetic)          = byte-identical copy (checked: no file differs)
     rebuild-2026-11-22/reuse-src/<part>  (real, glue app.py replaced by the comment-free seed glue)
  <- ORIGINAL GENERATION:
     synthetic-direct/-transitive, RW1-RW6: local-paper-freeze-dataset/v4-freeze/freeze-2026-11/<part>
         (synthetic built at e837df62 on 2026-11-10/11, real at the freeze tag cef90099 on 2026-11-11)
     transitive10: local-paper-freeze-dataset/v4-transitive10/run1 (= freeze-test/transitive10/run1, ad160338, 2026-11-11)
     RW7-RW9: remote host build ("p150-glueclean-src", the contributor's admitted builds), reused at 87cf4071 on
         2026-11-23 into rebuild-2026-11-22/realworld-p150(-ats)   -- not available locally
     RW10: generated in its own build fb-direct-2026-11-24-v2 (204797b4): the record is already in the release
```

### Per part: matching method and original record

The match uses the seed id plus a check of the code. The PoC is checked by exact sha256 of `shared/poc.py`. The
consumer is checked by exact sha256 of `synth/code/app.py`, and if that differs, by sha256 of the AST with docstrings
removed (comments stripped). All files in the code directory are also compared as a set.

| part | seeds | PoC match | consumer match | original record found | samples |
|---|---|---|---|---|---|
| synthetic direct | 15 | 15/15 exact | 8 exact, 7 differ only by stripped comments (AST equal) | freeze `synth/sample.json`: `rho_app_v1` v3 + `rho_poc_v1` v7, `claude-opus-4-6`, `temperature: null`, `prompt_sha` per target | 178 full |
| synthetic transitive | 6 | 6/6 | 6/6 exact | same, freeze synthetic-transitive | 81 full |
| transitive10 | 6 | 6/6 | 6/6 exact | run1 `synth/sample.json`: v3/v7, opus-4-6, temp null, prompt_sha | 82 full |
| transitive10 (linuxfabrik-lib-T, redshift-connector-T) | 2 | 2/2 exact | 2/2 exact | **none**. Both crashed after admission in `_write_closure_manifests` (uv lock), so only `synth/` + `shared/` were kept (README of v4-transitive10). The build log shows the model calls; `PROMPT_VERSIONS = {app: 3, poc: 7}` at ad160338 (synth.py:200). The model is inferred from the same run's 6 other seeds (opus-4-6), not recorded. No prompt_sha, no metrics.json. | 28 partial |
| real-world direct RW1-3 | 3 | 3/3 exact | app staged (provided), glue AST-equal | freeze realworld-direct: app `staged`, PoC `rho_poc_v1` v7, opus-4-6, temp null, prompt_sha (3793a922..., 39781e45..., dbde52e6...) | 21 full |
| real-world transitive RW4-6 | 3 | 3/3 exact | provided app, glue AST-equal | freeze realworld-transitive: app `staged`, origin `fixture`, PoC v7, opus-4-6, temp null, prompt_sha (3cd2d0a5..., 7e3c3a73..., 70255ae1...) | 10 full |
| real-world p150 RW7-9 | 3 | **no local generated record** | provided app | Every local sample.json of these PoCs (20 copies per seed across rebuilds, NAT, OWASP and replicate folders) says `reused`. `rq2-v2-inputs-copy-2026-11-30/p150-old/*/metrics.json` shows the PoC was model-generated: 3 / 9 / 6 PoC calls, token counts, $0.62 / $1.43 / $0.96, 0 app calls. It has no prompt id, version, model or digest. The rejected attempts keep only `verdict.json`, and `p150-old/vexds.db` has no runs. Not found in any git ref either. | 18 partial |
| real-world RW10 | 1 | n/a | provided app | in the release itself (P4) | 2 full |

**Totals over the 420 samples:**

- Complete (prompt id, version, model, temperature, digest for every generated target): **374**, of which 372 are
  traced back and 2 are already in the release.
- Partial: **46**.
  - 28 samples (2 seeds): generated, code verified, versions known from the code, model inferred, no digest.
  - 18 samples (3 seeds): generated, token counts only. Model and version not verified.
- None at all: **0**.
- By store: D 139 full + 19 partial; D_OBF 230 full + 27 partial; D_rej 5 full.
- The 61 D_rej SYNTH attempts never had a per-attempt prompt id or model. Their origin is only the `copied_from`
  folder.

**Reliability of a mapping.**

- The seed id gives a unique path to the original build.
- The PoC sha256 is a reliable check: 84 distinct (seed, PoC) records across all local datasets, and no PoC appears
  under two different records.
- The consumer hash is not reliable on its own, for two reasons:
  - 7 synthetic-direct consumers were changed by comment stripping after generation, so an exact hash misses them.
  - 4 of 60 generated consumer texts appear byte-identical under more than one record across builds. Examples: the
    pyjwt-T consumer also appears in an October `code-pass-live` run with an unversioned record, and one
    terminal-controller-T consumer appears under two different `prompt_sha` values.
- The safe mapping is therefore: seed id → the lineage table above → original `synth/sample.json`, with PoC sha256
  exact and consumer AST-equal as a check.
- The freeze records are complete for every synthetic and RW1-RW6 seed. In all of them `temperature` is `null`, which
  means not sent (provider default).

## 4. Real-world PoCs: what each real-world sample says

| seeds | release `synth.app` | release `synth.poc` | `origin` (canonical) | truth (original record) |
|---|---|---|---|---|
| RW1-RW3 (21 samples) | `staged` | `reused`, model null, from `realworld-direct` | `fixture` (correct) | PoC `rho_poc_v1` v7, opus-4-6, temp null, digest, in the freeze |
| RW4-RW6 (10) | `reused` (wrong: the app is provided, not reused generated code) | `reused`, from `realworld-transitive` | `llm` (**wrong**; the freeze says `fixture`) | PoC v7, opus-4-6, temp null, digest, in the freeze |
| RW7-RW9 (18) | `reused` (same issue) | `reused`, from `realworld-p150` | `llm` (**wrong**) | PoC model-generated (token counts in p150-old), record not local |
| RW10 (2) | `staged` | `rho_poc_v1` v7, opus-4-6, temp null, `prompt_sha` bcf61450887e1ee7 | `fixture` | same: the only complete PoC record in the release |

So 49 of the 51 real-world samples do not say that their PoC was generated by a model, and 6 canonical real-world
samples claim their consumer was written by the model.

## 5. Paper claims vs the release

Overleaf snapshot (read-only):

- **impl.tex:684-687** (§4.2.1 Synthesis, "What is recorded"): "Every generated file records, in the provenance of the
  sample that contains it, the identifier and version of its prompt template, the model, the sampling temperature, and
  a digest of the exact prompt sent, so that a third party can tell which template produced it."
  This holds for 2 of 420 released samples (RW10's PoC). It is false for the other 418.
- **schema.tex:128-131**: "the `provenance` block (prompt id, prompt version and hash, model, sampling temperature,
  pinned verifier versions) lets a third party reconstruct and re-check a sample after the generative model is
  retired". In the release the block holds the verifier versions, but for 418 samples it has no prompt version, hash,
  model or temperature.
- **appendix.tex:352** (App. H, Table: symbol to JSON path): "$\rho$, model, and sampling temperature, per generated
  file & `provenance.synth`". The field exists but holds `reused`/`staged` markers.
- **appendix.tex:163-167** (App. E): "They are the templates that produced every synthesized consumer and PoC of the
  evaluated benchmark: consumer generation at template version 3 and exploit generation at version 7, both sent to
  `claude-opus-4-6` at the provider's default sampling temperature."
  - **True for every case that can be verified**: all 372 traced samples plus RW10 have v3 / v7 / opus-4-6 /
    temperature null in their original records.
  - For transitive10's 2 crashed seeds, the generating commit ad160338 has versions 3/7, and the model is inferred.
  - For RW7-RW9 the version and model are **not verified**: the original records are on the remote host.
  - The sentence cannot be checked from the released data, which shows no version for 418 samples.
- No visible paper sentence says that the evaluated build reused its consumers and PoCs from earlier builds. Only the
  LaTeX comment at eval_v2.tex:7-11 and :110 does ("consumers and PoCs reused from an earlier build and verified
  again").

### Option (a): text change that makes the paper true today

Replace impl.tex:684-687 with something like:

> "When a file is generated, the build records in the provenance of the sample the identifier and version of the
> prompt template, the model, the sampling temperature and a digest of the exact prompt sent. The evaluated benchmark
> was rebuilt from consumers and PoCs generated in an earlier build and verified again under the current verifier;
> its samples mark these files as reused, and the generation records of the earlier build are released alongside
> it."

Two follow-ups go with this text:

1. Ship the earlier build's records. At minimum the 35 original `synth/sample.json` files, or a provenance side table
   per seed.
2. Keep or soften the RW7-RW9 part. "every" in App. E holds only if the remote records confirm v3/v7.

Other edits:

- **schema.tex:128-130**: say the block records the generation record when the file was generated in that build, and
  a `reused`/`staged` marker otherwise.
- **appendix.tex:352**: add "or a reused/staged marker".
- **appendix.tex:163**: optionally add "(recorded by the build that generated them)".

Without follow-up 1, the honest minimum is to drop "so that a third party can tell which template produced it" and
the "lets a third party reconstruct" clause for this release.

### Option (b): carry provenance through `--reuse-app` and fix the records

**Code fix (future builds).**

1. In `reuse_affected`, `_stage_frozen_closure` and `stage_affected`, read the source seed's
   `(D/)synth/sample.json` `provenance.synth`.
2. Where an entry is a generation record, carry it with an explicit tag, e.g.
   `{"prompt_id":"rho_app_v1","version":3,"model":"claude-opus-4-6","prompt_sha":...,"temperature":null,"reused_from":{"build":...,"sha256":...}}`.
   Where the source entry is itself `reused` with a carried record, carry it on. Otherwise keep today's marker.
3. Send real-world transitive seeds with an `app:` block to an app `staged` entry, and fix the writer's origin rule
   (writer.py:276) so a provided app is `fixture`.
4. Fill `runs.synth_model` from the carried record.

This reverses decision 6 in part. AGENTS.md requires a new decision page, unit tests for TargetProvenance and the
three reuse paths, and `make test-slow` with fresh images (Docker, about 6 min of suite plus image builds).
Effort: about 1-2 days including review. Risk: low for correctness, but it touches the build path every rebuild uses.

**Patching the existing release without rerunning: yes, for 374 of 420.** A new `vexds` subcommand (for example
`vexds dataset carry-provenance`) would, with no Docker and no model call:

1. Map each seed through the lineage table, refusing a seed unless the PoC sha256 is exact and the consumer is
   AST-equal.
2. Write the original records, tagged as reused, into `provenance.synth` of every sample.json of that seed: D,
   D_OBF, and the D_rej mutants.
3. Set `origin` back to `fixture` for RW4-RW9.
4. Update `runs.synth_model`/`synth_backend` in `vexds.db`.
5. Rerun `vexds report rq1`.

Effects:

- Sample ids, programs, labels and NAT verdicts (keyed by sample_id) do not change.
- Table 5 and `sample_id_sha256` do not change.
- `FROZEN.json` `synth_prompt_ids`/`synth_models` change.
- Reports read only `origin == "obfuscation"` (paper.py:284/294) and the model and prompt-id sets (rq1.py:148-152).
- Effort: about 0.5-1 day plus a diff check that every report number is unchanged. The run itself takes seconds.

Risks and gaps:

1. **RW7-RW9 (18 samples)** need the original sample.json from the contributor's remote build. Until then they can
   only carry a marker such as "generated by SYNTH, record not retained", with the token counts from p150-old.
2. **The 2 crashed transitive10 seeds (28 samples)** have no record. A reconstructed entry (v3/v7 from ad160338,
   model inferred, `prompt_sha: null`, flagged `reconstructed`) is possible.
   - The consumer prompt is built from seed fields only, so its digest could be recomputed offline at ad160338.
   - The PoC prompt includes source read from the installed library in a sandbox, so recomputing it probably needs
     Docker.
   - Not verified.
3. **Stripped consumers.** For the 7 synthetic-direct consumers whose comments were stripped, the record describes
   the text before stripping. The patch must say so.
4. **Copies drift.** 418 sample.json files change bytes, so the copies already handed to NAT, OWASP, replicate and
   tavily runs differ from the record. I did not check whether any of those stored a hash of sample.json.
5. **Also fix the 54 D_rej `origin.json` host paths** if the release is touched: they contain the user name and
   real-world folders.

A full rebuild instead of the patch would take the ~3 h build plus fresh images, produce new sample ids, and require
NAT verdicts to be carried again. Not recommended.

## Not verified

- The model and prompt versions of RW7-RW9's PoCs (remote host only).
- The model for the 2 crashed transitive10 seeds (inferred from the same run).
- Whether any downstream artifact hashes sample.json bytes.
