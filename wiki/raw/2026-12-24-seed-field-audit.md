# v2 seed field audit: which code reads each field (2026-12-24)

Read-only. Worktree `~/vexds-work/wt-seedaudit`, detached at `91d6decb` (head of PR #189,
`vex-ds-v4-hs/vdyn-chain`). All `file:line` below are at that commit. Nothing was edited, run in
Docker, committed or pushed.

## Scope and method

- Seeds: 43 v2 seed dirs = `datasets/paper10-direct` 17, `datasets/paper10` 15, the two
  `datasets/realworld-*` sets 10 (referred to below only by count, "RW"), `tests/fixtures/seeds_v2` 1.
  Every dir has exactly `seed.yaml synth.yaml verification.yaml mutation.yaml`; none has `chain.yaml`
  (#189 reads the chain from the existing fields, `verify/chain/seedchain.py:1-3`). 10 dirs (all RW)
  also have an `app/` tree.
- Field paths come from `yaml.safe_load` on every file, keys walked, list indices collapsed to `[]`,
  and the two data-keyed maps collapsed (`advisory.dates.<source:id>`, `sink.vulnerable_functions[].<file>`).
- Readers: `git grep` on attribute and key spellings, then through the adapter. **This matters more
  than anything else here:** the pipeline (build, verify, report) never reads a v2 file. It reads the
  legacy `vexds.spec.models.Seed` that `spec/adapt.py:to_seed` (`adapt.py:165-213`) makes from the
  `SeedBundle` (`models.py:796-804` `load_seed`). So:
  - a v2 field that **`to_seed` does not copy** is read by nothing past `spec/` unless some code
    loads the `SeedBundle` itself. Only three places do: `evaluate/metrics/paper.py:273`
    (`synth.app` for disclosure/alias), `harvest/emit_v2.py:235`, and `harvest/transitive.py:143,160`.
    Two harvest helpers read the raw YAML (`harvest/cli.py:170-175,257`, `harvest/vulnfuncs.py:746-783`).
  - a field it **does** copy is also written into every build output that dumps the legacy `Seed`:
    `seed.json` (`verify/gate.py:115,571`, `verify/audit.py:249`, the progstore), the store DB
    `seeds.raw_yaml` (`store/db.py:418`), and, for `library.*` and `cve.location.*`, every
    `sample.json` (`build/writer.py:366,374` dump the whole `Library` and `VulnLocation`). Below,
    "EMIT" means the value ends up in outputs whether or not anything reads it there.
- Classes: BUILD (`build/`, `sandbox/`, `store/` when it builds), VERIFY (`verify/`), REPORT
  (`evaluate/`, `relabel/`), SPEC (`spec/` loading/validation only), HARVEST (`harvest/`), TESTS, NONE.

Proposed home: **seed** (the pipeline reads it), **provenance** (only harvest, spec validation or
nothing reads it), **unsure** (see note). A **V** after "provenance" means a validator reads it
today, so moving it needs that validator changed first (summary list at the end).

Counts are "seeds that have the path" out of 43.

## seed.yaml

| field | # | readers (class: file:line) | home |
|---|---|---|---|
| `schema_version` | 43 | SPEC `v2.py:90` (`Literal[2]`) | seed (format marker, all 4 files) |
| `seed_id` | 43 | SPEC `v2.py:479` (same id in all 4 files); BUILD after adapt `build/run.py:1587`, `prompt.py:372` | seed |
| `language` | 43 | adapt `adapt.py:174`; EMIT `writer.py:364` | seed |
| `library.purl` | 43 | BUILD `prompt.py:221`, `run.py:1266`, `context.py:99`; VERIFY `gate.py:414`, `seedchain.py` `lib_dist`; STORE `db.py:412`; HARVEST `cli.py:172` | seed |
| `library.affected_version` | 43 | → legacy `library.version` (`adapt.py:178`). BUILD `prompt.py:226`, `run.py:1266`; VERIFY `gate.py:414`; adapt itself `adapt.py:101` (lock pin check) | seed |
| `library.python_version` | 43 | BUILD `run.py:1640`, `writer.py:286`; VERIFY `gate.py:558`; STORE `progstore.py:286` | seed |
| `library.extra_reqs[]` | 7 | BUILD `run.py:1641`, `sandbox/docker.py:216,262` (also the image tag), `progstore.py:617`; VERIFY `gate.py:563` | seed |
| `library.fixed_version` | 36 | VERIFY `gate.py:549` through `models.py:255-258` `fixed_install`; `audit.py:201`; HARVEST `vulnfuncs.py:621` | seed |
| `library.fixed_commit.{repo,commit}` | 2 | VERIFY via `fixed_install` (`models.py:258`) → `gate.py:549`; SPEC `v2.py:159-164` (not both forms) | seed |
| `library.import_name` | 6 | **not copied by the adapter** (legacy `Library` has no such field). HARVEST only (`emit_v2.py:122-123`, `facts.py`); TESTS `test_harvest.py`. The `import_name` hits in `verify/spec.py` are a local helper `_guarded_import_names`, unrelated | provenance |
| `library.upstream_fix` | 34 | SPEC `v2.py:272-278` and legacy `models.py:565-574` (both `upstream_fix_problem`, `models.py:70-82`: required when `vulnerable_functions` is non-empty). Copied `adapt.py:181`, so EMIT in `sample.json` `seed.library` and `seed.json`, read there by nothing. HARVEST `vulnfuncs.py:619,682,738,773`. No BUILD/VERIFY/REPORT reader | provenance **V** (two validators) |
| `advisory.id` | 43 | → `cve.id`. BUILD `prompt.py:224`, `run.py:1587`, `writer.py:308`; STORE `db.py:414`; HARVEST `cli.py:257` | seed |
| `advisory.aliases[]` | 43 | **not copied**. HARVEST only (`emit_v2.py:131`, `sources.py`); TESTS `test_harvest.py`. The `aliases` hits in `evaluate/` (osv_scanner, owasp_failures) are OSV's alias data fetched by the scorer, not the seed's | provenance |
| `advisory.uri` | 43 | → `cve.advisory_uri`. EMIT `writer.py:375`; STORE `db.py:417`; HARVEST `cli.py:258` | seed |
| `advisory.cwe[]` | 43 | → `cve.cwe`. BUILD `prompt.py:224,452`, `mutate.py:1393,1472`, `run.py:1587`; EMIT `writer.py:369`; SPEC `v2.py:266,283` (profile) | seed |
| `advisory.dates.<source:id>` | 43 | **not copied**. SPEC only: `v2.py:186-198` (`disclosed` must be the earliest), `v2.py:527` blocker "no disclosure date" → `adapt.py:63` refuses the build | provenance **V** (and the blocker) |
| `advisory.disclosed` | 43 | **not copied**. SPEC `v2.py:193` only. No REPORT reader (every `disclos*` hit in `evaluate/` is `app.disclosure`) | **unsure**: no code reads it, but `v2.py:177-178` says it exists to place a seed against a model's training cutoff. Suggest it stays in seed as the one date fact |
| `advisory.disclosed_by` | 43 | **not copied**. SPEC `v2.py:195-197` | provenance **V** |
| `advisory.description` | 42 | → `cve.advisory_text`. BUILD `prompt.py:269` (in the prompt as untrusted data) | seed |
| `mutation_profile` | 21 | BUILD `mutate.py:1472`; REPORT `paper.py:353` (`profile_set`); SPEC `v2.py:257-270,283`; adapt `adapt.py:175-176` (`category`) | seed |
| `sink.module` | 43 | BUILD `prompt.py:228,343,376`, `mutate.py:1575`, `context.py:239`; VERIFY `seedchain.py:145-146`; REPORT `owasp_failures.py:425` (from seed.json); SPEC [llm] field `v2.py:242` | seed |
| `sink.fq_call` | 43 | BUILD `prompt.py:228`, `mutate.py:128,174`, `feedback.py:153`, `context.py:99`; VERIFY `seedchain.py:145`, `gate.py:125` (rule label), V_spec default `v2.py:505` → `spec.py:1025`; STORE `db.py:416`; HARVEST `cli.py:173` | seed |
| `sink.safe_alternatives[]` | 43 (32 non-empty) | BUILD `prompt.py:236` only (the app prompt; no mutator reads it) | seed |
| `sink.vulnerable_functions[].<file>` | 34 | BUILD `mutate.py:836,1419`, `vcnp_dummy.py`; VERIFY `seedchain.py:102,147`, `vcnp.py`; HARVEST `vulnfuncs.py:753` | seed |
| `sink.harmful_calls[]` | 31 | BUILD `mutate.py:836`; VERIFY `seedchain.py:105,144`, `chain/predicates.py:54`; SPEC `v2.py:225-231` | seed |
| `provenance.<field>.{by,source}` (keys below) | 43 | SPEC reads only `.verified` of the [llm] fields (next row). `by`, `source`, `confidence`, `candidates` are read by nothing; HARVEST writes them (`emit_v2.py:138-174`) | provenance |
| `provenance.{sink.module,sink.fq_call,sink.safe_alternatives}.verified` | 43 | SPEC `v2.py:116-133` `_llm_fields_accounted`: an [llm] field must have `verified: true` here or be listed in `unverified`, or the seed does not load | provenance **V** |
| `provenance.sink.fq_call.{confidence,candidates[]}` | 1 | NONE (one seed, `paper10-direct/pyyaml-cve-2017-18342`) | provenance |
| `unverified` | 43 (all empty) | SPEC `v2.py:106-133`, `v2.py:517-519,535` (`buildable`); `adapt.py:62` refuses the build when non-empty | **unsure**: harvest state, but it is also the gate that keeps a harvested draft from building. It can move only if `SeedBundle` still reads it from provenance.yaml (or the gate is re-expressed as "all [llm] fields verified" read from there) |

Keys under `seed.yaml provenance:` and how often: `advisory.cwe` 27, `advisory.dates` 43,
`advisory.description` 33, `advisory.disclosed` 43, `library.affected_version` 19, `library.extra_reqs` 2,
`library.fixed_commit` 2, `library.fixed_version` 16, `library.import_name` 18, `library.purl` 18,
`library.python_version` 3 (with `verified`), `mutation_profile` 7, `sink.fq_call` 43, `sink.harmful_calls` 31,
`sink.module` 43, `sink.safe_alternatives` 43, `sink.vulnerable_functions` 2 (with `verified`).
`by` mix: `sink.fq_call` human 42 / auto 1, `sink.module` human 42 / auto 1, `sink.safe_alternatives`
human 25 / auto 18. Some keys record a field that is unset: `library.import_name` provenance in 18 seeds,
the field in 6; `library.fixed_version` provenance in 16 explains, by design, why it is unset (`emit_v2.py:158-161`).

## synth.yaml

| field | # | readers | home |
|---|---|---|---|
| `schema_version`, `seed_id` | 43 | SPEC | seed |
| `transitive` | 43 | → `location.transitive` (`adapt.py:192`) → `is_transitive` `models.py:607`: BUILD `prompt.py:155`, `run.py:496,1552`; VERIFY `seedchain.py:141,150`; SPEC `models.py:535-563`; HARVEST `transitive.py:108` | seed |
| `consumer` | 43 | adapt `adapt.py:64,79,152-157` (`AppSpec.consumer`) → `is_provided_app` `models.py:610-627` → VERIFY V_spec choice; SPEC `v2.py:363-373,494-498`; REPORT kind (`paper.py:393`, `nat_failures.py:455`, from seed.json) | seed |
| `reach_via[]` | 22 (14 non-empty) | BUILD `mutate.py:129,661-667`, `run.py`, `prompt.py`, `feedback.py:169`; VERIFY `spec.py`, `gate.py`, `seedchain.py:150`; REPORT `realism.py`, `nat_failures.py` | seed |
| `sink_recipe` | 24 | BUILD `prompt.py:231` via `verified_recipe` `prompt.py:184-192`; SPEC `v2.py:375-383` | seed |
| `app.launch.entrypoint` | 43 | → `synth.expected_entrypoint`. STORE `progstore.py:288` (manifest `entry_point`) only | seed |
| `app.launch.transport` | 43 (all `http`) | → `poc.transport`. BUILD `prompt.py:163,306`, `poc_role` `models.py:753` → `prompt.py:415`, `verify/dyn.py:279`; EMIT `writer.py:295-296` | seed |
| `app.launch.http.port` | 43 | → `expected_port`. BUILD `prompt.py:166,310`; VERIFY `dyn.py:283,894`, `effects.py:86`; STORE `progstore.py:291` | seed |
| `app.launch.http.{method,path,content_type}` | 43 | BUILD `prompt.py:167`; VERIFY `dyn.py:280-282` | seed |
| `app.source` | 10 (RW) | adapt `adapt.py:155` → BUILD sandbox staging (`run.py:1233`); SPEC `v2.py:366` | seed |
| `app.lockfile` | 10 | adapt `adapt.py:155` → BUILD `run.py:1360`, sandbox | seed |
| `app.library_pin` | 10 | BUILD `sandbox/__init__.py:142`, `sandbox/docker.py`, `progstore.py` | seed |
| `app.system_deps[]` | 3 | BUILD `sandbox/docker.py`, `progstore.py`; REPORT `nat3/images.py` | seed |
| `app.commit` | 10 | **not copied** (`app_spec`, `adapt.py:155-157`, leaves it out). SPEC `v2.py:366-367` only (required for `consumer: provided`) | provenance **V** |
| `app.disclosure`, `app.alias` | 4, 4 | REPORT `paper.py:269-274` (loads the spec dir with `SeedBundle.load` itself), `rejections.py:285-288`, `owasp_failures.py:410`; SPEC `v2.py:343-348` | seed (report and anonymisation need them) |
| `provenance.sink_recipe.{by,verified}` | 24 | SPEC `v2.py:375-383`; **adapt `adapt.py:171,201-202` → `SynthSpec.sink_recipe_provenance` → BUILD `prompt.py:189-190`**: the recipe is put in the SYNTH prompt only when `by` is llm/human and `verified` | provenance **only after the adapter change** (see "Blockers") |
| `provenance.sink_recipe.{model,prompt_sha}` | 16 | copied `adapt.py:202`; EMIT in seed.json / `raw_yaml`; read by nothing | provenance (with the row above) |
| `provenance.sink_recipe.source` | 24 | NONE | provenance |
| `provenance.{app.launch,app.alias,app.commit,app.disclosure,reach_via}` | 43, 4, 10, 4, 1 | NONE | provenance |
| `unverified` | 17 (all empty) | as in seed.yaml (`SynthFile` has no [llm] fields, so only an empty list validates, `v2.py:110-113`) | provenance (nothing it can hold) |

## verification.yaml

| field | # | readers | home |
|---|---|---|---|
| `schema_version`, `seed_id` | 43 | SPEC | seed |
| `v_dyn.witness` | 43 | VERIFY `chain/effects.py:77,84,96,102,475`, `seedchain.py:149`; BUILD `prompt.py:458` (`effect_text`) | seed |
| `v_dyn.library_reach_function` | 43 | BUILD `build/context.py:104` (library source in the PoC prompt); HARVEST `cli.py:174` (`seed recipe` default `--reach`); SPEC [llm] field `v2.py:428` | seed |
| `v_dyn.library_reach_file` | 24 | **not copied**; NONE. `v2.py:393-396` itself says no stage reads it since the chain decision | provenance (dead) |
| `v_dyn.entry_function`, `v_dyn.entry_file` | 24, 24 | **not copied**; NONE. The `entry_file` hits in `build/run.py:374-425`, `mutate.py:596`, `chain/observe.py:318,347` are the tracer's `entry_files` record key, unrelated | provenance (dead) |
| `v_dyn.timeout_seconds` | 25 | VERIFY `dyn.py:926`, `gate.py:137-139,576`, `audit.py:253`; BUILD via `poc_time_limit` `models.py:772-773` (the PoC prompt states it) | seed |
| `v_dyn.start_timeout_seconds` | 3 | VERIFY `dyn.py:907`, `gate.py:71` | seed |
| `v_stat.engine` | 43 | VERIFY `gate.py:125,131,141`; EMIT `writer.py:276`; STORE `migrate.py:146`; REPORT `relabel/direct.py:319-320` (from `raw_yaml`) | seed |
| `v_stat.mode` | 31 | VERIFY `gate.py:153,159`; REPORT `rejections.py:180-183`, `migrate_stores.py:402`; SPEC `v2.py:494-498` forces it to equal `vstat_mode_for(consumer)` | seed (derivable, see duplicates) |
| `v_stat.rule` | 15 | → `bandit_rule`. Read only for `engine: bandit` (`stat.py:388-416`); `rule_label` ignores it for codeql/semgrep (`stat.py:44-48`). All 15 seeds that set it have engine semgrep or codeql, so it is read in none of them | **unsure**: dead in practice, but it is a verifier setting, not harvest provenance (#185 point 2 proposes dropping it) |
| `v_spec.must_call` | 10 (RW) | `SeedBundle.must_call` `v2.py:505` → `adapt.py:209` → VERIFY `spec.py:1025,1515`, `gate.py:335` | seed |
| `provenance.v_dyn.library_reach_function.verified` | 43 | SPEC `v2.py:116-133` (the [llm] check) | provenance **V** |
| `provenance.v_dyn.library_reach_function.{by,source}`, `provenance.v_dyn.witness`, `provenance.v_stat.engine` | 43, 19, 7 | NONE | provenance |
| `unverified` | 43 (all empty) | as in seed.yaml | **unsure** (same as seed.yaml) |

## mutation.yaml

| field | # | readers | home |
|---|---|---|---|
| `schema_version`, `seed_id` | 43 | SPEC | seed |
| `skip.<justification>` | 33 (IMAE 17, VCCA 6, VCNIEP 4, VCNP 6) | `adapt.py:124` `mutation_skips` → BUILD `run.py:1796-1799` (into metrics.json `skipped: "seed: <reason>"`); `v2.py:515` (`justifications`); SPEC `v2.py:482-491` | seed (the reason text reaches metrics.json) |

## Defined in `spec/v2.py` but set by no committed seed

`advisory.disputed` (SPEC blocker `v2.py:525`; the harvester writes it, `emit_v2.py:132-133`),
`library.system_deps` (the adapter refuses it, `adapt.py:67-69`), `sink.safe_alternatives_note`
(BUILD `prompt.py:238` when set), `app.launch.argv_template`, `app.launch.env_var` (all 43 seeds are
`http`), `mutation.justifications` (`v2.py:513`), and in `Provenance`: `confidence`/`candidates`
(one seed only), `model`/`prompt_sha` (only under `sink_recipe`).

## Blockers: where the adapter or a validator derives a pipeline value from a provenance-looking field

1. **`synth.provenance.sink_recipe` feeds the SYNTH prompt.** `adapt.py:171,201-202` copies it into
   `SynthSpec.sink_recipe_provenance`, and `prompt.py:189-190` uses the recipe only if `by` is llm/human
   and `verified`. Move it without changing the adapter and the 24 seeds with a recipe lose it from the
   app prompt, which changes the golden prompts (`tests/fixtures/golden_prompts/MANIFEST.json` points at
   paper10-direct seeds). It is redundant for v2: `v2.py:375-383` already refuses a `sink_recipe` that is
   not `by: llm|human, verified: true`, so the adapter could build a fixed
   `RecipeProvenance(by=<from provenance.yaml or "human">, verified=True)` whenever `sink_recipe` is set.
   `model`/`prompt_sha` would then drop out of seed.json unless the adapter reads provenance.yaml.
2. **`provenance.<llm field>.verified` decides whether a seed loads at all.** `v2.py:116-133`. With the
   `provenance:` blocks gone from the four files, every seed fails to load unless the check moves to
   wherever provenance.yaml is read (or `SeedBundle.load` merges provenance.yaml back in). Fields:
   `sink.module`, `sink.fq_call`, `sink.safe_alternatives`, `v_dyn.library_reach_function`
   (and `sink.safe_alternatives_note` when set).
3. **`unverified` and `advisory.dates` / `advisory.disputed` gate the build.** `adapt.py:62-63` refuses
   when `b.unverified` is non-empty or `b.blockers` (`v2.py:522-531`: disputed, no `dates`, profile
   undecided) is non-empty. If `dates` moves, the blocker must test `disclosed` instead; if `unverified`
   moves, `buildable` must read it from provenance.yaml. "Never reads provenance.yaml" and "a harvested
   draft does not build" cannot both hold unless the gate is kept in the seed files in some form.
4. **`library.upstream_fix` is required by two validators**, the v2 one (`v2.py:272-278`) and the legacy
   one (`models.py:565-574`). The legacy one runs on the adapter's output, so if the adapter passes
   `upstream_fix=None` while `vulnerable_functions` is set, all 34 such seeds fail in `Seed(...)`. Both
   must change (or move to a provenance check). It also disappears from `sample.json seed.library`,
   which is a dataset-output change (nothing reads it there).
5. **`app.commit`** is required for `consumer: provided` by `v2.py:366-367`; no other reader.
6. **`advisory.disclosed` / `disclosed_by`** are tied to `dates` by `v2.py:186-198`; moving any of them
   means moving or dropping that validator.
7. Not blockers but worth knowing: `harvest/transitive.py:153` copies exactly the four `FILES` and edits
   them as text (`:81-113`), then compares the two bundles with `_same_facts` (`:119-136`). A
   provenance.yaml has to be added to that copy. `harvest/emit_v2.py:177,185,191,203` writes the
   `provenance:` blocks inline and `check()` (`:233-247`) validates the result with the same validators.
   Adapter derivations that are fine as is: `cve.location.symbol` from `fq_call` (`adapt.py:187`, read by
   nothing), `category` from the profile (`adapt.py:175`), `library.lockfile` from a `requirements.lock`
   in the seed dir (`adapt.py:182`), `v_spec` from `must_call or fq_call` (`v2.py:505`).

## Duplicates and disagreements seen in the 43 seeds

- `library.import_name` (6) always equals the top of `sink.module` (6/6), and nothing reads it.
- `app.library_pin` (10, RW) always equals `<purl dist>==<affected_version>` (10/10).
- `v_spec.must_call` (10, RW): equal to `sink.fq_call` in 2, different in 8 (the real apps call the
  library another way); in the other 33 it is derived from `fq_call`.
- `v_stat.mode` is fully determined by `synth.consumer` (`v2.py:494-498`): 21 hard/synthesized,
  10 advisory/provided, 12 seeds leave it out (default `hard`).
- `advisory.disclosed` = min(`dates`) and `disclosed_by` = its key, enforced by `v2.py:186-198`. RW seeds
  store the dates as quoted strings, the paper10 seeds as YAML dates (pydantic coerces both).
- `provenance.X.verified` and `unverified` say the same thing twice, kept in step by `v2.py:116-133`.
  `provenance.sink_recipe.verified` is always true when `sink_recipe` is set (validator).
- `synth.transitive`, `reach_via` and the `-transitive` id suffix agree in all 43 (8 transitive seeds
  have `reach_via: []`, named at build time as designed).
- `library.upstream_fix` vs `fixed_version`: equal in 26 of 34. The other 8 (paper10 / paper10-direct
  pairs): `pyyaml-cve-2020-14343` upstream_fix `5.4` vs fixed_version `6.0.1` (the diff release vs the
  installed fixed release; allowed by `v2.py:148-153`, but two values for "the fix");
  `templated_dictionary-cve-2023-6395` `commit bcd90f0daf` vs `fixed_commit` (consistent);
  `snorkel-cve-2026-31223`, `terminal-controller-cve-2025-61492` `none` with no fixed version.
- `v_dyn.library_reach_file` (dead): mixed meanings, sometimes a package name (`banks`, `jwt`, `snorkel`,
  `terminal_controller`) and sometimes a file. Only 4 of the 18 seeds that also list
  `vulnerable_functions` name a file found there. `library_reach_function` is in the
  `vulnerable_functions` qualnames in 28 of 34, and equals the `fq_call` name part in 27 of 43.
- `v_dyn.entry_file`/`entry_function` (dead): 12 synthetic seeds have the defaults `app.py`/`do_POST`,
  2 name a library function, the RW seeds name an app function.
- `v_stat.engine: semgrep` (25 seeds) now means CodeQL+Pysa (`stat.py:39`, #185 point 1), and the 15
  `v_stat.rule` values sit on non-bandit engines (#185 point 2).
- Free-text notes: the YAML comments (865 lines in seed.yaml across 41 files, 176 in synth, 106 in
  verification, 109 in mutation) are dropped by `yaml.safe_load`, so no code reads them. Moving them
  into provenance.yaml is editorial only.

## Summary of proposed homes

- **provenance (no validator involved):** `library.import_name`, `advisory.aliases`, every `provenance.*`
  key's `by`/`source`/`confidence`/`candidates`/`model`/`prompt_sha` except `sink_recipe`,
  `v_dyn.library_reach_file`, `v_dyn.entry_function`, `v_dyn.entry_file`, `synth.unverified`.
- **provenance, validator change needed (V):** `library.upstream_fix` (v2.py:272 + models.py:570),
  `advisory.dates` (v2.py:186, blocker v2.py:527), `advisory.disclosed_by` (v2.py:195), `app.commit`
  (v2.py:366), `provenance.*.verified` of the 4 [llm] fields (v2.py:116-133).
- **provenance only after an adapter change:** `synth.provenance.sink_recipe` (adapt.py:171,201 →
  prompt.py:189).
- **unsure:** `advisory.disclosed` (unread, but the training-cutoff fact; suggest keep), `unverified` in
  seed/verification (the build gate), `v_stat.rule` (dead verifier setting, #185, not provenance),
  `advisory.disputed` (unset everywhere; a build gate if set).
- **seed:** everything else in the tables.

## Related

- The handoff that asks for this table, `handoff/2026-12-14-seed-format-cleanup-185.md` (section "Added
  2026-12-17 (Jawed)", item 2), is **not on 91d6decb**. It is on `claude/chain-check`,
  `claude/root-cause-judge`, `claude/entry-point`, `claude/fix-commit-search` (last change `aa0fdfbd`).
  It plans a `chain` rename (`fq_call`→`chain.entry_point`, `vulnerable_functions`→`chain.root_cause`,
  `harmful_calls`→`chain.sink`) and "drop seed fields nothing reads". I found no `provenance.yaml`
  proposal in any branch (`git log --all -S'provenance.yaml'` is empty), so the file layout is still to be designed.
- Tests that pin the fields to be moved: `tests/unit/test_seed_v2_example.py` (validators, `dates`,
  `upstream_fix`, provenance `verified`), `test_seed_adapt.py` (`sink_recipe` provenance, `disclosed`),
  `test_harvest.py` (aliases, import_name, confidence/candidates, provenance), `test_seed_transitive.py`,
  `test_vcnp_dummy.py` (`upstream_fix`), `test_fq_call_form.py` (`library_reach_file`), the golden prompts.
