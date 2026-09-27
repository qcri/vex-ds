# NOTE — dead / stale fields in the seed schema

Audit run 2026-07-18 on branch `jkhelif/vstat-cloc-boundary-templates`, after the
PR #7 open-review code fixes. Method: enumerate every `SynthSpec`/`Seed` field via
Pydantic introspection, cross-reference against (a) the keys actually set in the 38
seed YAMLs and (b) every read in `pipeline/`, `experiments/`, `tools/`, `tests/`.

**Tally: 45 fields used, 2 dead, 1 unexercised.**

---

## 1. Dead — defined and populated, never read

### `VulnLocation.safe_loaders`  — `pipeline/vexds/models.py:46`
- Set in **all 38 seeds** (32 as `[]`; real values in the 3 pyyaml seeds + `docling_core`).
- **Zero** reads: no attribute access, no dict/`getattr`, nothing in the `.ql` queries.
- Only non-seed mention is `docs/HANDOFF-inline-mitigation-transitive.md:112,152`,
  which describes it as input to a *planned* inline-mitigation feature never built.
- Still serialized into every program dir's `seed.json` and into sample JSON.

### `AppSpec.entrypoint`  — `models.py:117` (default `"python app.py"`)
- Set in all 14 `app:` seeds.
- Only reference in the repo is `experiments/_retired/prep_transitive_seeds.py:227`,
  which *writes* it. Nothing live imports `_retired/`.
- Its docstring claims "How V_dyn launches the app", but the real path is
  `synth.expected_entrypoint` -> `progstore._entry_point_filename()` ->
  `harness["entry_point"]`; the container CMD is `run_harness.py`.

### `VerdictBreakdown.transitive`  — `verify.py:1505` (internal dataclass, not a seed field)
- Set at `verify.py:1598`, `:1628`, `:1701`; **never read**. `admitted` consults only
  `v_spec.ok`, `v_stat_required`, `v_dyn.ok`.
- Its comment still says "See `admitted` for the profile" — stale: the transitive
  admission profile was collapsed into the plain conjunction.
- NB the **seed** field `location.transitive` is very much alive (drives the V_stat
  DB-scope switch at `verify.py:1667` and the V_spec wrapper switch at `:1677`).

## 2. Live code, dead data

### `PocSpec.env_var`
- Read by `verify.py:1261-62` (the `env`/`file` transports) but set by **0/38 seeds**.
- Working capability with zero coverage from the seed corpus. Not a dead field.

## 3. Fixed in this pass — `SynthSpec.prompt_template`

Was `required`, set in all 38 seeds, but only ever read by the DIRECT synth
(`synth.py:237`). `synth_transitive.py` builds its own prompt from `sink_recipe` +
CVE metadata and never reads it — so on the 14 `app:` seeds it was dead weight that
falsely read as "this is what generated the app" (3 of them already said so in prose:
*"RQ4 real-world consumer (app: mode, no Synth)"*).

Done: made it `str | None = None`, stripped from all 14 `app:` seeds (-189 lines),
added a loud guard in `synth.py` for a direct seed reaching Synth without one.
All 38 seeds load; 0 `app:` seeds carry a prompt; 0 direct seeds lost one.

## 4. Paper gaps (`VEX_DS (3)/schema.tex`, Table `tab:schema-map`)

| Missing | Status in code | Note |
|---|---|---|
| `provenance.verifier_versions` | **required** | Zero mentions in any `.tex`. Clearest genuine omission. |
| seed `app:` block (`source`, `lockfile`, `library_pin`, `system_deps`) | used, 14 seeds | Closure described prose-only (`impl.tex:17`, `appendix.tex:25`); Table 1's `seed` row still lists only direct-seed contents, though transitive is now RQ1's cohort of record. |
| `synth.sink_recipe` | used, 10 seeds | Never named in the paper. It is the one hand-authored input on the "grounded only in the CVE record" transitive path — belongs in `limitations.tex`. See `docs/LIMITATION-transitive-synth-recipe.md`. |
| `sample_id`, `created_at` | present | Bookkeeping; absent from Table 1. Minor. |

Paper's claim that the seed caches the derived class `q = cls(c.cwe)` **holds** — that
is `category`.

## 5. If removing `safe_loaders` / `app.entrypoint`

Removing `safe_loaders` changes `seed.model_dump_json()` output, which flows into every
program dir's `seed.json` and its `content_sha`. **Do it before the RQ1 regeneration
(handoff item 0), not after** — otherwise hashes churn on a freshly frozen dataset.

Neither field has been removed yet; both are pending a decision.
