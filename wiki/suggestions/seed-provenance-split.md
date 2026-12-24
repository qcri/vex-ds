---
title: Seed clean-up step 1 - keep every field, move what only the harvester needs to provenance.yaml
type: suggestion
status: draft   # decisions from Jawed recorded 2026-12-24 (section "Decided")
sources: [../raw/2026-12-24-seed-field-audit.md, ../../src/vexds/spec/v2.py, ../../src/vexds/spec/adapt.py, ../../src/vexds/spec/models.py, ../../src/vexds/build/prompt.py, ../../src/vexds/harvest/emit_v2.py, ../../src/vexds/harvest/transitive.py]
updated: 2026-12-24
updated_by: claude (for Catherine)
---

Task C1 in `handoff/2026-12-24-jawed-catherine-split.md`. **Catherine's proposal for the first step:**
every seed keeps every value it has today, but the values the build never reads (how a value was found,
judge output, dates, aliases, dead V_dyn fields, comments) move to a `provenance.yaml` beside the seed.
The pipeline never loads that file. Nothing is renamed, nothing is dropped, and no verdict, prompt or
admission changes. #190's one-file format, the `chain:` names and the `witness` → `effect` rename come
after this, and are smaller once provenance is out of the way.

All `file:line` below are at `91d6decb` (head of #189). They come from a read-only audit of the 43
committed v2 seeds (paper10-direct 17, paper10 15, real-world 10, fixture 1): every field, and which
code reads it. Full table: `wiki/raw/2026-12-24-seed-field-audit.md`.

## Why it is cheap

The build, V and the reports never read the v2 files. They read the legacy `Seed` that
`spec/adapt.py:to_seed` (`adapt.py:165-213`) makes. Only three other places load a `SeedBundle`:
`evaluate/metrics/paper.py:273`, `harvest/emit_v2.py` and `harvest/transitive.py`. So a field the adapter
does not copy is dead past `spec/`, and moving it touches only `spec/` and the harvester.

## What moves

| Field | Seeds | Read today by | Change needed |
|---|---|---|---|
| `library.import_name` | 6 | harvester only | none |
| `advisory.aliases` | 43 | harvester only | none |
| every `provenance.<field>` block in the four files (`by`, `source`, `confidence`, `candidates`, `model`, `prompt_sha`, `verified`) | 43 | `verified` by the validator `v2.py:116-133`; the rest by nothing | see "The gate" |
| `v_dyn.library_reach_file`, `entry_function`, `entry_file` | 24 | nothing (`v2.py:393-396`) | none |
| `synth.unverified` | 17 | validator only, always empty (`SynthFile` has no model-written fields) | none |
| `library.upstream_fix` | 34 | validators `v2.py:272-278` and legacy `models.py:565-574` | both checks move to the harvester's check (below) |
| `advisory.dates`, `advisory.disclosed_by` | 43 | validator `v2.py:186-198`; blocker "no disclosure date" `v2.py:527` | the blocker tests `disclosed`; the min-date check moves to the harvester's check |
| `app.commit` | 10 | validator `v2.py:366-367` (required for `consumer: provided`) | check moves to the harvester's check |
| `synth.provenance.sink_recipe` | 24 | **the SYNTH prompt**: `adapt.py:171,201` → `prompt.py:189-190` | see "sink_recipe" |
| YAML comments (about 1,250 lines) | 41 | nothing (`yaml.safe_load` drops them) | copied as text |

## What stays in the seed files

Everything else, including fields nothing reads but that are facts about the seed rather than about
how it was found:
- `advisory.disclosed`: no code reads it, but it places the seed against a model's training cutoff
  (`v2.py:177-178`).
- `unverified` in `seed.yaml` and `verification.yaml`: the build gate (`adapt.py:62`).
- `advisory.disputed`: set by no seed, but a build blocker when set.
- `v_stat.rule`: dead in all 15 seeds that set it, but a verifier setting. Left to #185 point 2.

## provenance.yaml

```yaml
schema_version: 1
seed_id: fpdf2-cve-2026-114609
# Never read by the build. Values moved out of the four seed files, unchanged, under the file and
# path they came from, plus how each value of the seed was found.
moved:
  seed.yaml:
    library.import_name: fpdf
    library.upstream_fix: 2.8.8
    advisory.aliases: [GHSA-...]
    advisory.dates: {cve.org:CVE-2026-114609: 2026-10-22, osv:GHSA-...: 2026-10-23}
    advisory.disclosed_by: cve.org:CVE-2026-114609
  synth.yaml:
    app.commit: null
  verification.yaml:
    v_dyn.library_reach_file: ...
    v_dyn.entry_function: ...
    v_dyn.entry_file: ...
how:                       # the four files' provenance blocks, merged, keyed by file then path
  seed.yaml:
    sink.fq_call: {by: human, source: ..., verified: true}
    sink.module:  {by: human, verified: true}
  synth.yaml:
    sink_recipe: {by: llm, model: ..., prompt_sha: ..., verified: true}
  verification.yaml:
    v_dyn.library_reach_function: {by: auto, source: ..., verified: true}
notes:                     # the YAML comments, as text, by file
  seed.yaml: |
    ...
```

Keys are the field paths as they are today, so the move is mechanical both ways, and #190's renames
later only rename keys. Tool commit and driver round (from #190) fit under `how.<file>.<path>`.

## The gate: one record of what is unverified

Today the same fact is written twice: `provenance.<field>.verified` and the `unverified` list, kept in
step by `v2.py:116-133`. Proposal: `unverified` (in the seed) is the only gate. A model-written field
not listed there counts as verified. `how.<path>.verified` stays in provenance.yaml as the record, and
the harvester's check (below) keeps the two in step. A harvested draft still cannot build, and the
pipeline still never reads provenance.yaml. This also fits Catherine's point 4 on #190: tools clear
`unverified`, not a person.

## sink_recipe

The prompt uses a recipe only if its provenance says `by: llm|human, verified: true`
(`prompt.py:184-192`). For a v2 seed that check is already guaranteed by `v2.py:375-383`. Proposal: the
adapter passes `RecipeProvenance(by="seed", verified=True)` when `sink_recipe` is set, and
`verified_recipe` accepts `by: seed`. The recipe text, and so every golden prompt, is unchanged. Only
`seed.json` loses the recipe's model and prompt hash, which are in provenance.yaml.

## The harvester's check

The checks that leave `spec/` (upstream_fix required when there is a root cause, `disclosed` = the
earliest date, `app.commit` for a provided app, `verified` flags in step with `unverified`) move into
one function run on the seed folder with its provenance.yaml: `harvest/emit_v2.py:check` (today
`:233-247`) when the harvester writes a seed, and the migration below. Nothing is lost, they just run
where the provenance is written.

## Code that changes

- `spec/v2.py`: drop the moved fields from the four file models (still accepted on load for old seeds,
  see below), the validators above, the blocker at `:527`.
- `spec/models.py:565-574`: `upstream_fix` no longer required (the adapter stops passing it).
- `spec/adapt.py:171,181,201-202` and `build/prompt.py:189`: sink_recipe as above, no `upstream_fix`.
- `harvest/emit_v2.py`: writes provenance.yaml; `check()` as above.
- `harvest/transitive.py:153`: copies provenance.yaml with the four files.
- `harvest/vulnfuncs.py:746-783`, `harvest/cli.py:170-175,257`: read `upstream_fix` from provenance.yaml
  (they read the raw YAML today).
- New `vexds seed split-provenance <seeds-dir>`: moves the values of an existing seed (comments
  included) and checks the result. Run on the 43 committed seeds in the same PR.
- Old seeds: the loader still accepts the moved fields in the four files, so stored and released
  datasets keep loading.

## How we know nothing changed

1. Every one of the 43 seeds loads after the move, and `vexds seed split-provenance` is idempotent.
2. For every seed, `to_seed` gives the same `Seed` before and after, except `library.upstream_fix` and
   the recipe's `model`/`prompt_sha`.
3. The golden prompts are byte-identical (`tests/fixtures/golden_prompts/`).
4. Unit suite, then `make test-slow` with fresh images.

Known output change: `sample.json`'s `seed.library` and `seed.json` lose `upstream_fix` (nothing reads
it there). If that matters for the release, the adapter can keep copying it into the legacy model
from the seed folder's provenance.yaml for outputs only.

## Order and clashes

- Branched from `vex-ds-v4-hs/seed-chain-edits` (Q2: corrected chains for utcp-cli, banks, numexpr,
  pyyaml-2017), which is on top of #189 (the build reads the chain through
  `verify/chain/seedchain.py`) and edits the same seed files.
- `v_dyn.witness` is not touched here, so J1 is not affected.
- The 50 new seeds (C2) are written in this layout from the start.

## Decided (Jawed on #190, 2026-12-24)

1. **One `unverified` list: yes, with a safety rule.** `unverified` is a **required** key in
   `seed.yaml` and `verification.yaml`, written even when empty, and a model-written field that is
   unset and not listed is still refused. So a seed that would not load today (a missing `verified`
   flag) still does not load.
2. **`sink_recipe`: `by: seed` in the adapter**, so the build never reads provenance.yaml.
3. **Losing `upstream_fix` from `sample.json` is fine.**
4. **Its own PR first**, then #190's one-file format.
5. The base is `vex-ds-v4-hs/seed-chain-edits` (the Q2 branch, on top of #189), not main.

## New field: database engines for SQL-injection seeds

From Jawed's answer to point 1 on #190: V_dyn's SQL-injection effect starts with SQLite, so a CWE-89
seed records which engines its library uses or supports. Values: `sqlite`, `postgresql`, `mysql`
(MariaDB included), `mssql`, `oracle`, `other`.

| Field | What | Found by |
|---|---|---|
| `library.db_engines` | the engines the library can run on | `harvest/dbengine.py`: the release's `requires_dist` (required, or pulled in by an extra), its driver imports, its database URLs (`sqlite:///`, `mysql+pymysql://`) |
| `chain.db_engine` (#190 format) | the engine the verified chain used | the sink-find trace: an SQLite database the run opened (`sqlite3.connect` audit event), else the one driver it imported |

- How each engine was found goes to `provenance.yaml` (today: the seed's `provenance:` block).
- An engine-neutral layer (SQLAlchemy, peewee, ...) is evidence, not an engine: the library then
  runs on whatever its caller configures. A release with no wheel and no `requires_dist` on PyPI
  is reported as not read, not as "no engine".
- The sandbox has no network, so in sink-find only SQLite can actually be opened.
- Built on `claude/db-engines` (d4f5bc49, Catherine's side): optional `library.db_engines` in schema
  v2, written by the harvester for CWE-89 seeds, and `vexds seed db-engines <seeds>` for existing
  ones. On the 9 CWE-89 CVEs of the 12-20 harvest: dbgpt sqlite/mysql/other; langchain
  sqlite/postgresql/mysql/other; langroid postgresql/mysql; pgadmin4 sqlite/postgresql; praisonai
  sqlite/postgresql/mysql/other; rucio postgresql/mysql/oracle; airflow common-sql only SQLAlchemy;
  mocodo none (it writes SQL text); superset 2.1.2 not read (source archive only).

## See also
- [[harvester-chain-redesign]] - where the chain fields come from
- #190 (the chain-first format), #185 (the older clean-up list), `handoff/2026-12-14-seed-format-cleanup-185.md`
