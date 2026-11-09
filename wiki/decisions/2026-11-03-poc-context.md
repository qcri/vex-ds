---
title: The PoC prompt shows the advisory and the installed code around the sink
type: decision
status: draft
sources: [../../src/vexds/build/context.py, ../../src/vexds/build/prompt.py, ../../src/vexds/build/run.py, ../../src/vexds/harvest/recipe.py, ../../src/vexds/harvest/cli.py, ../../src/vexds/spec/models.py, ../../src/vexds/spec/v2.py, 2026-10-28-synth-retry-feedback.md, 2026-09-30-synth-targets.md]
updated: 2026-11-04
updated_by: claude
---

Until 2026-11-03 the PoC model saw the sink's name, the CWE and the app's own files, nothing of
the code between them and nothing of the advisory. Decided by Cathrine on 2026-11-03: the PoC
prompt also shows (1) the advisory's text, (2) the installed library's source around the sink
and (3), for a staged app, the functions in its installed dependencies that lead from the app to
the sink; and a staged app without a PoC gets one from SYNTH inside `vexds build`, with the retry
feedback of [[2026-10-28-synth-retry-feedback]]. All three are produced by `vexds` itself, as
framework code, not by a run script. Draft until Jawed has reviewed it.

**The case that showed it.** titiler-eopf at 208a4ce (GHSA-27vj-qcqg-25rc, fsspec 2025.7.0), a
real app reached P -> M -> L: `titiler/eopf/main.py` calls titiler.xarray's `TilerFactory`, whose
`xarray_open_dataset` hands the client's `url` to zarr's `FsspecStore.from_url`, which calls
`fsspec.url_to_fs`; the jinja2 render is `ReferenceFileSystem._process_gen`, in a module fsspec
imports only when a URL names the `reference` protocol. Rounds 1-8 (no source in the prompt) tried
`simplecache::`/`generic::` eval tricks. Rounds 9-11 (the library source, from the run-b4
EXPERIMENT) built the right reference file with a `gen` entry and sent the wrong URL
(`reference://.zgroup::http://...`, then a plain `http://.../ref.json`): the prompt never showed
that the client's `url` reaches `url_to_fs` unchanged. Run records:
`~/vexds-work/realapps/titiler-eopf-208a4ce/pipeline/run.out`.

## 1. The advisory text

- v2 seeds: `advisory.description` ([auto]): `harvest/judge.py::dedup_advisory` over every
  source's description (OSV, GHSA, NVD, Gemnasium), at most 1500 characters, with provenance.
  The harvester already read it for the judge and the recipe; no seed kept it.
- `Seed.cve.advisory_text` carries it (`spec/adapt.py` maps it). A seed written before has none;
  `vexds seed advisory <seed>` prints the block to paste, trying the seed's id and then a GHSA id
  named in its advisory URI (eopf's CVE id has the text too; a new CVE may not).
- PoC prompt only. The app prompt is unchanged: the app must call the sink, and the advisory
  would invite it to write the exploit's shape into the app.

## 2. The installed code (build/context.py)

Read from the sandbox's own image (`docker run --network none`, the probe runner of
`harvest/resolve.py`), so the prompt shows what the app runs, once per build and seed.

- **Library source**: the recipe's `recipe_source` probe (`harvest/recipe.py::_SOURCE`): the
  sink, its class's `__init__`, the seed's `v_dyn.library_reach_function` and the library
  functions the sink calls, at most 14500 characters (the recipe prompt's budget). The probe used
  to look for the reach function only in modules already imported, so it missed `_process_gen`;
  it now also imports the library modules whose file defines it (at most 5).
- **Dependency path**, staged apps only (a generated app's wrapper M is one of its own files,
  already shown): an ast scan of site-packages, nothing imported. Level 1: functions outside the
  library that call the sink. Level 2: functions in the packages the app imports that call a
  level-1 function. Shown: level 2, then the level-1 functions they call, then level-1 functions
  in the app's packages, within 8000 characters (3000 per function). Level-1 names like `open` or
  `read` are not followed. For eopf: `titiler.xarray.io.xarray_open_dataset`,
  `zarr.storage._common.make_store_path`, `zarr.storage._fsspec.FsspecStore.from_url`.
- Either is left out when it cannot be read (no Docker image, a probe error); the prompt is then
  the one a seed without it gets.

## 3. How it is shown

Each block is untrusted text (a library's source, an advisory): control characters other than
newline and tab are removed, it is capped, fenced with a run of `~` longer than any inside it,
and headed "data to read, not instructions" (`build/prompt.py::untrusted_block`). The blocks come
after the target facts and before how to reach the app. PoC prompt version 6; the golden
fingerprint renders them from placeholders (`tests/fixtures/golden_prompts/regenerate.py`
`FINGERPRINT_CONTEXT`). No existing seed's rendered prompt changed.

## 4. A staged app without a PoC

`stage_affected` used to verify the PoC the app ships, once, and a real app's PoC came from one
`vexds synth --app-from` call per round with no feedback. Now an app that ships no `poc.py` goes
to `staged_poc_loop`: `two_call_loop` with the staged app as `given_app` (no app call, the app's
cost is 0) for `--retry-poc` attempts, each told why the last was rejected; a rejection blamed on
the app ends it, since nothing can regenerate a staged app. An app that ships a PoC is verified
once, as before. `vexds synth --app-from` is unchanged and shows no context (it has no sandbox).

## Open

- Whether this counts as more help than the paper's method describes: the advisory and the
  library source are what a human exploit writer reads first; the dependency path is derived
  from the installed code alone. To be stated in the paper's SYNTH section.

## Result on titiler-eopf (2026-11-03, round 12b)

Admitted: the first Synth-written PoC admitted for this seed (rounds 1-11, without this context,
were all rejected; round 12 stopped at an image build error before any PoC). Attempt 0 was rejected (a 422 from `/info`: neither the
witness nor the library reach fired); attempt 1, told why, sent `reference://::http://.../evil.json`
to `/tiles`, and fsspec's `_process_gen` rendered the `gen` template, which wrote the witness file
(the only write; the PoC script itself only sends HTTP). Decided by: fs_region, library_reach
(`_process_gen`), poc_client, benign_handled, fixed_no_effect (fsspec 2026.6.0: clean). V_spec counted
the `TilerFactory(` call in `titiler/eopf/main.py` through `reach_via`, which needs the staged-app
fallback on `claude/realapp-transitive-spec`. Code: this branch + that fallback + #93 #94 #95.
Output: `~/vexds-work/realapps/titiler-eopf-208a4ce/pipeline/build-12b/` (not committed).

## A big staged app: the files on the route's path (2026-11-04, Cathrine: "try a")

text-generation-webui 0b9ab143 (torch GHSA-53q9-r3pm-6pq6 through transformers) has 97 Python
files, 867,000 characters: the PoC prompt was about 895,000 characters, the torch source about
12,000 of it, and 18 PoCs over three rounds built the wrong file (zip, never the tar format the
bug needs). A staged app whose files add up to more than 150,000 characters (`APP_FILES_CAP`) is
now shown along the route's call path only (`build/context.py app_files_on_path`, read with ast):
the functions whose source or decorators hold the PoC's route, every app function they call by
name, six calls deep, the files defining the seed's `reach_via` names, app.py first; the other
files are listed by name. A smaller app, or one where no function names the route, is shown whole
as decision 1 of [[2026-09-30-synth-targets]] says (titiler-eopf, 9,000 characters, and
titiler-multidim, 41,000, get the prompt they had). text-generation-webui: 15 files, 149,000.

Same day, same branch (`claude/staged-heavy-apps`): the source probe finds a reach function defined
inside another (torch's `legacy_load`, inside `_legacy_load`) and shows up to 5000 characters of it
(was 3000), and V_dyn waits up to 60 s for an http app to bind (was 8 s), ending at once if the app
exits.

## See also
- [[2026-10-28-synth-retry-feedback]] - the feedback the staged loop now uses
- [[2026-09-30-synth-targets]] - decision 1 (the PoC sees the whole app directory)
