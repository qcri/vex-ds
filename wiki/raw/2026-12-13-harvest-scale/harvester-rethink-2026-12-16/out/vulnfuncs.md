# `vexds seed vulnerable-functions`: how it works, how well it finds the root cause, and what it could add

Agent: vulnfuncs (harvester rethink, 2026-12-16). Code read at `origin/main` = 9856d8b5 (the working tree of
the repo is at the same commit; `src/vexds/harvest/vulnfuncs.py` there is byte-identical). The tool came in
with 88362d82 (#146) and was reworked by 4 review commits on #149 (1bbc7841, 032675ac, 5593afa6, b596b736).
All citations below are `origin/main:src/vexds/harvest/vulnfuncs.py:<line>` unless another file is named.
Scratch: `D/harvester-rethink-2026-12-16/scratch/vulnfuncs/` (seed copies, raw JSON output, checksums,
the harmful-calls sketch).

## 1. How it works

Entry: `vexds seed vulnerable-functions SEED_DIR... [--check] [--json]`, registered at
`origin/main:src/vexds/cli/commands.py:43-44` -> `vulnfuncs.main` (`:788-849`). It loads each `seed.yaml`
with `yaml.safe_load` (`:746-749`), calls `propose(seed)` (`:605-741`) and **prints**; it never writes a
seed (no write call in the module; confirmed by checksums in section 2). Nothing in `vexds seed harvest`
calls it (`git grep vulnfuncs f5244de0 -- src` hits only the CLI registration).

### Step 1: which fix (`:618-631`)
`library.upstream_fix` is the fix the list is read from (decision page
`wiki/decisions/2026-10-25-vcnp-vulnerable-functions.md:37-45`): a release (`"9.9.1"`), a commit
(`"commit bcd90f0daf"`) or `none`. The tool takes, in order:
1. the seed's own `library.upstream_fix` (ignored with `--check`, `:802-804`);
2. else the **first fixed release**: the advisories' `fixed` (OSV/GHSA via `sources.aggregate`, `:613-614`),
   then the seed's `fixed_version` (`:621-623`);
3. else the first **linked fix commit** (`:624-625`): any GitHub `/<o>/<r>/commit/<sha>` URL among the
   advisory references (`sources.py:283-290`; PR URLs and compare URLs are not read);
4. else `none` -> empty proposal with `needs_human` "no upstream fix: name the def that holds the dangerous
   line..." (`:628-631`). Same for a seed with no `affected_version` (`:678-679`).

So for every harvested seed (all have `fixed_version`, none has `upstream_fix`) the diff is a **release
diff**, affected wheel vs fixed wheel. There is no GitHub "compare" diff.

### Step 2: get the code and diff it (AST, function by function)
- **Releases** (`release_files`, `:88-120`): the PyPI JSON, the first wheel (pure-Python first), every
  `.py` under its installed path (`.data/purelib|platlib` mapped to site-packages paths). `{}` when there
  is no wheel or the wheel has no `.py` (a meta-package such as `apache-airflow`). Cached under
  `$VEXDS_HARVEST_CACHE/fix-sources` (`:74-85`, only non-empty results).
- **Commits** (`commit_files`, `:161-190`): GitHub API for the changed-file list (all pages, `:123-148`),
  then `raw.githubusercontent.com` at the parent and at the commit, **only the changed non-test `.py`
  files**, keyed by the path at the parent (a renamed file keeps its old, installed name, `:177-181`).
  Repo paths are mapped to wheel paths by longest suffix match (`map_paths`, `:193-200`;
  `src/copier/_main.py` -> `copier/_main.py`). Commit paths not in the affected wheel are dropped
  (`mapped`, `:640-648`). Compiled sources (`.pyx .c .rs` ...) are only flagged (`:151-158`, `:728-733`).
- **Tests/docs** (`is_test_path`, `:62-69`): dropped by directory (`test(s)/ doc(s)/ example(s)/`) and by
  file name (`test_*.py`, `*_test.py`, `conftest.py`).
- **The diff** (`diff_functions`, `:449-504`): each file is `ast.parse`d on both sides (`_defs`, `:205-227`:
  every function and method by qualname `Class.method`, nested as `outer.inner`, defs under `if/try`
  included; several defs under one name kept in order). A file that does not parse on either side is
  skipped and flagged (`:461-464`). Kinds:
  - `changed`: `ast.dump` of the def differs after stripping docstrings and positions (`_code`, `:233-252`).
    This covers **body edits, signature edits, decorator edits** and **added checks**; reformatting and
    docstring edits do not count. A purely cosmetic AST edit does count (llama-index-cli below:
    `values.get("query_pipeline", None)` -> `values.get("query_pipeline")`).
  - `removed`: the name is gone from the file (kept as a candidate, with its old lines, `:466-468`).
  - `added`: new name; never a candidate (`_pick`, `:546`).
  - `referenced`: a def named by a module/class-level statement that the fix removes or changes
    (`_referenced`, `:408-428`; PyYAML 5.4 registrations).
  - A nested def is dropped when its enclosing def is listed (`:500-504`).
- **Moves and renames.** A file rename inside one commit is followed (old path kept). A **function moved to
  another file, or renamed**, shows up as `removed` at the old place (a candidate) plus `added` at the new
  place (not a candidate). In a release diff a renamed module turns every def in it into `removed`. There is
  no move detection.
- **Check-only fixes (rule 4)** (`_guarded`, `:318-330`, via `_insertions`, `:279-315`): when the change
  only **adds** statements (matched by position on the docstring-free AST) and one of them contains a
  `raise`, that is a guard. The function is then replaced by what the guard protects: the same-file
  functions called after it in the same block (`_callees`, `:371-387`: `self.m()`/`cls.m()` in the class,
  `f()` at module level); if none, the class's methods that read the `self.<attr>` the guard checks
  (`_checked_attrs` / `_readers`, `:333-368`; pyjwt `__init__` -> `fetch_data`). Calls to library-external
  functions (`open`, `subprocess.run`) are **not** followed: a check in front of `open()` keeps the
  function itself.

### Step 3: pick (`_pick`, `:544-586`, signals set at `:702-707`)
A release diff spans everything between two versions (mlflow 3.9.0 -> 3.10.0: 1289 changed/added defs), so
the live candidates (`changed|removed|referenced`) are narrowed by the first signal that selects any:
1. `in_fix_commit`: the def is also changed by a **linked fix commit** (all linked commits are diffed,
   `:650-658`);
2. `named_in_advisory`: the def's name appears in the advisory text (`_named`, `:525-536`: a lowercase
   word only when written as code; `C.__init__` when `C` is named);
3. else every live candidate.
If more than one remains and only some have changed lines matching the CVE class's keyword regexes
(`classify._RULES`, `origin/main:src/vexds/harvest/classify.py:19-31`), those are kept (`:557-559`). These
regexes are written for advisory prose (`path travers`, `\.\./`, `pickle`, `subprocess`), so for CWE-22
they rarely match code. Check-only picks are swapped for what they protect (`:560-565`).

### Step 4: output
`Proposal` (`:509-522`): `seed_id`, `upstream_fix` (the release, `commit <sha10>`, or `none`),
`upstream_fix_from` (which rule chose it), `vulnerable_functions` as `[{installed_path: qualname}]` (the
seed's own spelling), `why` (which signal picked), `needs_human` (`;`-joined reasons, else null) and, with
`--json`, every candidate with `kind / check_only / protects / via / in_fix_commit / named_in_advisory /
touches_class`. `needs_human` is raised (`:566-586`, `:711-740`) when: nothing links the changes to the CVE;
more than 3 picked; check-only (confirm what it guards); an unread fix commit or advisory source; a name
`verify.vcnp.find_def` cannot find at module/class level (`_unresolved`, `:589-602`); a file that does not
parse; compiled sources; several fix commits but one read. Two picked functions with a link (llama-index-cli)
are **not** flagged.

### `--check` (`check`, `:768-785`; summary `:823-848`)
Hides the seed's `upstream_fix`, proposes, and compares with the seed's hand-filled
`sink.vulnerable_functions`: `same_list`, `hand_in_candidates`, `hand_missed`, `extra`, and both
`upstream_fix` values. Seeds without a hand list are printed `nolist` and not counted. It is the
regression check against hand lists, not a proposal mode. On the 20 hand-listed seeds it was built on:
same list 13/20 seeds (9/16 CVEs), hand list among the candidates 18/20
(`wiki/concepts/vulnerable-functions-from-fix.md:106-110`); the page itself says those rules were tuned on
the same seeds (`:137-140`). The harvested seeds have no hand list, so `--check` says nothing for them;
I ran the plain proposal.

### Where the two fields are consumed
- **VCNP** (`origin/main:src/vexds/build/mutate.py:1418-1433`): no `vulnerable_functions` -> VCNP refused
  ("needs vulnerable_functions"), no fallback to fq_call's def (decision page, amended 2026-11-18). The
  listed defs get a feature-off body in the installed library (`build/vcnp_dummy.py:126-148`, `find_def`
  at module/class level only, `verify/vcnp.py:41-51`).
- **VCCA** (`mutate.py:836-842`): `vulnerable_functions` set but `harmful_calls` absent -> VCCA refused.
  With both, the benign run must execute one of the `harmful_calls` sites inside a listed def
  (`verify/dyn.py:424-500`, `_callee` at `:387-397` = exact dotted callee text; probe
  `verify/probes/generic.py:339-397`, role `verify/probes/registry.py:376-384`). With neither, VCCA only
  checks the sink is reached (role recorded, not decisive).
- **Schema** (`spec/models.py:70-110`, `spec/v2.py:142, 210-223, 268-270`): a non-empty list needs
  `upstream_fix`; `harmful_calls` needs `vulnerable_functions`, is a list of dotted identifiers or `entry`.

## 2. Evaluation on 20 real seeds (read-only)

### Setup
- Seeds copied to `scratch/vulnfuncs/seeds/` (16 audited from `gA.jsonl`/`gB.jsonl` + 4 admitted). The list
  is `scratch/vulnfuncs/seedlist.txt`.
- Command, one seed at a time (so one crash does not hide the rest), from the repo:
  `VEXDS_HARVEST_CACHE=scratch/vulnfuncs/cache GITHUB_TOKEN=$(gh auth token) PYTHONPATH=scratch/vulnfuncs/pydeps
  .venv/bin/vexds seed vulnerable-functions scratch/vulnfuncs/seeds/<seed> --json`. Raw output:
  `scratch/vulnfuncs/out/<seed>.json` (+ `.err`, only SyntaxWarnings from parsing old library code).
- **It did not run as shipped.** The repo's `.venv` has no `packaging`, and `pyproject.toml` on origin/main
  does not declare it, while `sources._latest` imports it (`origin/main:src/vexds/harvest/sources.py:168`,
  reached from `aggregate` via `_parse_osv` `:400`). Every seed failed with `ModuleNotFoundError: No module
  named 'packaging'`. I installed `packaging 26.4` into `scratch/vulnfuncs/pydeps` (not the venv) and put it on
  `PYTHONPATH`. After that all 20 ran, rc=0, 9-33 s each.
- The cache was redirected into scratch (`VEXDS_HARVEST_CACHE`; `~/.cache/vexds-harvest` got nothing).
- **Seeds were not written:** sha256 of all 80 files of the 20 original seed folders and of the copies, before
  and after: identical (`orig-before/after.sha256`, `copies-before/after.sha256`; copies equal originals).
- None of the seeds has `upstream_fix`, so the fix is always the release diff `affected -> fixed`, narrowed
  by the advisory's linked fix commits. `--check` was not used: the seeds have no hand list.

### The 16 audited seeds vs the auditors' fix function (gA.md / gB.md)

| CVE | tool's proposal (`vulnerable_functions`) | ground-truth fix function | match | note |
|---|---|---|---|---|
| mlflow-cve-2026-2614 | `mlflow/server/handlers.py: _create_model_version` | `handlers.py::_create_model_version` (fix 6e801f42) | exact | 1289 changed defs in 3.9.0->3.10.0; the fix commit narrows to 1. Harm (file read) is in `get_model_version_artifact_handler`, also a candidate (named) but not picked |
| gradio-cve-2026-49119 | `gradio/components/file_explorer.py: FileExplorer.preprocess` | `FileExplorer.preprocess` (97d541f3) | exact | the def returns a path; no I/O in it |
| datamodel-code-generator-cve-2026-54656 | `.../model/pydantic_v2/base_model.py: BaseModel._process_validators` | `_process_validators` (a43d0290) | exact | the new `validators.py` defs are `added`, correctly not proposed |
| litellm-cve-2026-59820 | `.../skills/prompt_injection.py: SkillPromptInjectionHandler.extract_all_files`, `.../skills/sandbox_executor.py: SkillsSandboxExecutor.execute` | both (6a15adcd); write in `execute` | exact | 151 candidates -> 2 by the fix commit |
| termux-sync-cve-2026-141553 | `termux_sync/__init__.py: _check_member_root`, `extract_archive` | `_check_member_root` (40a01633); write in `extract_archive` | exact | the extra pick is the def with the write: good for VCNP |
| dagster-cve-2025-51481 | `dagster/_grpc/impl.py: get_notebook_data` | `_grpc/impl.py::get_notebook_data` (3a3cec2b) | exact | the def holds the `open` |
| python-liquid-cve-2026-45017 | `CachingFileSystemLoader.__init__`, `FileSystemLoader.__init__`, `FileSystemLoader.resolve_path`, `TemplateNotFoundError.__init__` | `FileSystemLoader.resolve_path` | partial (flagged) | no linked fix commit (advisory gives a compare), so "named in the advisory" picks 4 of 28; flag "4 functions ... pick the security change" |
| nbconvert-cve-2026-114140 | `nbconvert/preprocessors/extractoutput.py: ExtractOutputPreprocessor.preprocess_cell` | `ExtractOutputPreprocessor.preprocess_cell` (ce4bd99a) | exact | the write is later, in `FilesWriter.write` |
| transformers-cve-2026-9856 | `transformers/processing_utils.py: ProcessorMixin.save_pretrained`, `transformers/tokenization_utils_base.py: PreTrainedTokenizerBase.save_chat_templates` | both (PR #46191) | exact (flagged) | 860 candidates -> 2. Flag "check-only fix that calls nothing after its check" is noise: the guard sits before an `open()` the rule does not follow |
| wsgidav-cve-2026-48099 | `wsgidav/fs_dav_provider.py: FilesystemProvider._loc_to_file_path` | `_loc_to_file_path` (4.3.3...4.3.4) | exact | the def is the check; I/O is in its callers |
| apache-airflow-cve-2026-45360 | none: "could not read a wheel of apache-airflow 3.2.1" | `SerializedReferenceModels.SerializedCustomReference.deserialize_reference` (in `apache-airflow-core`) | no output | `apache-airflow` is a meta wheel with 0 `.py` files; `release_files` returns `{}` and the message misreports it as a fetch failure. The code is in another distribution |
| apache-airflow-providers-google-cve-2026-49297 | 15 unrelated defs (`BigQueryHook.__init__`, `BigQueryCheckOperator.execute`, ...) | `GCSToSFTPOperator._resolve_destination_path` (PR #67667) | miss (flagged) | the seed's affected 22.2.0 is already patched (gB), so the fix is not in 22.2.0->22.2.1; the advisory links a PR, not a commit, so nothing narrows. Flag: "nothing links the 15 changed function(s) to this CVE" |
| prefect-cve-2026-5366 | `GitRepository.is_current_commit`, `.pull_code`, `._clone_repo`, `.to_pull_step`, `.pull_code`, `._clone_repo` | `GitRepository.__init__` (commit_sha check) + `pull_code` / `_clone_repo` (`--`) (PR #21384) | partial (flagged) | the check in `__init__` is replaced by every method reading `self._commit_sha` (rule 4), adding 2 extras. **Bug:** `pull_code` and `_clone_repo` are listed twice (protected + changed, `_pick` `:560-565` does not dedupe), and the ">3" flag counts `hit` (3) not the 6 picks |
| octoprint-cve-2025-58180 | `octoprint/events.py: CommandTrigger._executeSystemCommand` | `CommandTrigger` / `_executeSystemCommand` (be4201ef) and `util/files.py::sanitize_filename` (c3a94096) | exact | the fix rewrote the class: the old def is `removed`; 13 live in the two commits, the CWE-78 keyword filter (`subprocess`, `shell=True`) keeps the right one and drops `sanitize_filename` (the second fix) |
| llama-index-cli-cve-2025-1753 | `llama_index/cli/rag/base.py: RagCLI.chat_engine_from_query_pipeline`, `RagCLI.handle_cli` | `RagCLI.handle_cli` (b57e7673) | partial (not flagged) | the extra is a no-op edit in the fix commit (`values.get("query_pipeline", None)` -> `values.get("query_pipeline")`); 2 picks do not trigger a flag |
| thumbor-cve-2026-53502 | `thumbor/loaders/file_loader.py: load` | `loaders/file_loader.py::load` (3b986d13) | exact | the def holds the `open` |

**Summary (16 audited):** exact **11/16** (mlflow, gradio, datamodel-code-generator, litellm, termux-sync,
dagster, nbconvert, transformers, wsgidav, octoprint, thumbor); partial 3 (python-liquid, prefect: flagged;
llama-index-cli: one extra, unflagged); miss 1 (airflow-providers-google, flagged; the seed's version is
wrong); no output 1 (apache-airflow, meta wheel). Every proposal **without** `needs_human` (11) contained the
ground-truth function; 10 of the 11 were exactly it. The ground-truth fix function was among the candidates
in 14/16 (all but the two airflow seeds).

Comparison with the harvester's own `fq_call` on the same 16: only 3 seeds had an `fq_call` that is the fix
function (python-liquid `resolve_path`, wsgidav `_loc_to_file_path`, apache-airflow `deserialize_reference`;
llama-index-cli has the right name under a wrong module; per gA/gB). The tool gives the fix function exactly
for 11 and in a short flagged list for 2 more.

What made it work: a **linked fix commit** (13/16 had one that the tool read). Without one it falls back to
"named in the advisory" (python-liquid: 4 picks) or "everything" (airflow-google: 15). The CWE keyword
filter helped once (octoprint) and never matched a CWE-22 change (its regexes are written for prose).

### The 4 admitted CVEs (no auditor ground truth; compared with the advisory and the release diff)

| CVE | tool's proposal | reference (my reading) | match | note |
|---|---|---|---|---|
| fpdf2-cve-2026-114609 | 15 defs in `fpdf.py`, `image_parsing.py`, `svg.py`, `text_region.py` (`FPDF.image`, `load_image`, `preload_image`, ...) | `fpdf/image_parsing.py: load_image` (holds `urlopen`, line 224 in 2.8.7) plus the callers that pass URLs | partial (flagged) | the fix commit itself touches 28 defs (a resource-access policy threaded through every image path); "15 ... pick the security change" |
| gitpython-cve-2026-44243 | `RefLog.path`, `RemoteReference.delete`, `SymbolicReference.set_reference`, `.delete`, `.rename` | the defs whose path the fix validates: `set_reference`, `delete`, `_create`, `rename` (3.1.47->3.1.48 diff of `git/refs/symbolic.py`) | partial (flagged) | no linked commit; "named in the advisory" drops **`SymbolicReference._create`**, which is the def `Reference.create` (the seed's `fq_call`, admitted) reaches (`symbolic.py:767` `return cls._create(...)`, write at `:713 open`). VCNP built from this list would not stub the admitted sample's path |
| pypickle-cve-2025-5174 | `pypickle/pypickle.py: load` | advisory: "the function load of the file pypickle/pypickle.py", patch 14b4cae7 | exact | `pickle.load` at `pypickle.py:108` |
| sqlparse-cve-2026-59894 | `sqlparse/filters/output.py: OutputPythonFilter._process`, `OutputPHPFilter._process` | advisory: `sqlparse/filters/output.py` fails to escape backslashes | exact (by the advisory) | 23 live candidates in 0.5.5->0.6.0; the linked commit narrows to 2 |

Overall on 20: exact 13, partial 5, miss 1, no output 1.

## 3. Can the same machinery propose `harmful_calls`?

Yes for about half of the seeds, by a small extension; for the other half the fix function does not
contain the harm, and the field's contract (calls **inside** `vulnerable_functions`,
`verify/dyn.py:432-438`, `spec/models.py:90-110`) then has no answer without adding a second def.

### A sketch
`vulnfuncs` already holds both ASTs of every picked def. Add, per picked def:
1. **Catalogue calls in the def.** Walk its `ast.Call`s and spell each callee with the same function the
   runner uses (`dyn.py:387-397` `_callee`: dotted text as written, e.g. `os.system`, `tf.extract`, `open`), so
   a proposed name matches exactly what V_dyn compares. Keep those whose last part is in a per-CWE list of
   primitives (CWE-22: `open`, `extract(all)`, `write_text`, `os.remove`, `shutil.*`...; CWE-78: `os.system`,
   `subprocess.*`, `run_process`, `create_subprocess_*`; CWE-94/502: `eval`, `exec`, `import_string`,
   `pickle.load(s)`, `yaml.load`, `jinja2.Template`; CWE-918: `urlopen`, `requests.*`). This is the "sink"
   role of the brief; it could reuse `xi_cwe.yaml` / Pysa's sink models (`resources/rules/pysa/`) as the list.
2. **Anchor on the diff.** Prefer catalogue calls that (a) sit on a changed line, (b) take a name assigned on
   a changed line, or (c) follow the guard of a check-only fix: `_guarded` already returns those statements
   (`vulnfuncs.py:327-329`, `block[j + 1:]`) and `_callees` already walks them, only restricted to same-file
   defs (`:385`). Removing that restriction for catalogue names gives "the calls the fix guards".
3. **No catalogue call in the def:** propose nothing and flag "the fix def does not run the harm" with the
   def's return-value users as hints (that is the section 4 walk, one hop).
4. Output as `harmful_calls` with `by: auto` provenance and `needs_human`, like `vulnerable_functions`.

### Run on the ground-truth defs of the 16 seeds
Prototype `scratch/vulnfuncs/harmful_sketch.py` (step 1 only), run read-only on the auditors' unpacked
affected sources; output `scratch/vulnfuncs/harmful_out.jsonl`.
- A catalogue call inside the ground-truth def: **9/16** (dagster, litellm, llama-index-cli, prefect,
  thumbor, octoprint, transformers, apache-airflow, termux-sync).
- None: **7/16** (mlflow `_create_model_version`, gradio `preprocess`, wsgidav `_loc_to_file_path`,
  python-liquid `resolve_path`, datamodel-code-generator `_process_validators`, nbconvert
  `ExtractOutputPreprocessor.preprocess_cell`, airflow-google `_resolve_destination_path`). Each is a path
  builder, validator or record writer; the harm runs in a caller or a later stage. For these the field would
  need a second vulnerable def (e.g. `FileSystemLoader.get_source`/`_read`, `FilesWriter.write`,
  `FileResource.begin_write`).
- Admitted CVEs: fpdf2 `load_image` -> `urlopen` (`image_parsing.py:224`); pypickle `load` -> `pickle.load`
  (`:108`); gitpython `_create` -> `open` (`:713`); sqlparse `OutputPythonFilter._process` -> none (code
  injection into generated text; no call is the harm, so `entry` or nothing).

Concrete examples:
1. **dagster `get_notebook_data`** (`dagster/_grpc/impl.py:571-582`): one hit,
   `with open(os.path.abspath(notebook_path), "rb") as f:` (`:580`) -> `harmful_calls: [open]`. Clean.
2. **llama-index-cli `RagCLI.handle_cli`** (`llama_index/cli/rag/base.py:177-296`): two `os.system` sites,
   `:200` `os.system(f"rm -rf {self.persist_dir}")` and `:291` `os.system(" ".join(command_args))`. The diff
   anchor picks `:291` (its arguments come from the changed `f"--files {shlex.quote(path)}"` line). The field
   is name-level, so `[os.system]` matches both sites anyway: a benign run that clears the store would count.
3. **termux-sync `extract_archive`** (`termux_sync/__init__.py:603-639`): the catalogue over-matches
   `dest_path.mkdir` (`:611`) and `tarfile.open` (`:615`); the harm is `tf.extract` (`:626-636`, 4 sites).
   The name to write is the local variable spelling `tf.extract`, which is what `_callee` compares
   (brittle across versions, but exact). Diff anchoring (rule c, after `_check_member_root`) keeps only
   `tf.extract`.
4. **transformers `save_chat_templates`** (`tokenization_utils_base.py:3277-3330`): three `open` sites
   (`:3299`, `:3310`, `:3317`); only `:3317` takes the attacker-named `template_filepath` (the fix guards it).
   `[open]` is still the right name, but the probe passes if any of the three lines ran.
5. **Negative: wsgidav `_loc_to_file_path`** (`fs_dav_provider.py:432-455`): 9 calls, no primitive; it returns
   a string. No `harmful_calls` is possible inside it.

Feasibility: **easy to propose for ~9/16** (one name, often one site), with diff anchoring to rank. Two limits
are in the field's design, not the diff: names are matched per def, not per site (examples 2, 4), and the
field cannot point outside `vulnerable_functions`, so ~7/16 need the list extended to the def that runs the
harm, which is the same up/down call walk as section 4.

## 4. From root cause up to an entry point (picking `fq_call`)

**Nothing in origin/main walks from a library function up to its public callers inside the library.**
What exists, and how close each comes:

| Code | What it does | Direction / scope | Reusable for "vuln def -> public caller"? |
|---|---|---|---|
| `origin/main:src/vexds/build/context.py:142-228` (`_PATH_SCRIPT`, `callers()` at `:172-205`) | In the image, AST-reads site-packages and lists functions that call the sink by **name** (level 1), then functions in the app's imported packages that call those (level 2) | **Upward, by name, 2 levels**, but it **skips the library itself** (`if top == lib_top ... subs[:] = []`, `:159`), and drops generic names (`GENERIC`, `:213-215`) | Closest code. Pointed at the library's own package instead of excluding it, and iterated to a fixed point, it is the walk we want (name-based, over-approximate) |
| `origin/main:src/vexds/crawl/callers.py:21-50` | Regex search of a dependent package M for L's vulnerable call (`SINKS` table, hand-written) | Upward across packages, regex | No: hand table, text match, M not L |
| `origin/main:src/vexds/harvest/resolve.py:260-286` (`_PUBLIC_API`) and `resolve()` `:483` | In a sandbox: the package's public callables (top-level functions/classes + one level of public methods), and the shallowest public import path of an object (`_public_module`, `:224-243`) | No call graph; gives the **set of admissible entry points** and the import path | Yes, as the stopping condition: walk up until a caller is in `public_api` |
| `origin/main:src/vexds/harvest/capi.py:269-280` (`reanchor`) | If the top-ranked name is a raw stdlib sink, put a fix-changed library function on top | Swap, no walk | No; it picks the fix def itself (often private) |
| `origin/main:src/vexds/harvest/judge.py:38-48` | LLM prompt: "treat changed_by_fix as the INTERNAL sink -- map UP to the public caller rather than picking it" | Asks the LLM to walk up, but gives it **no caller information**, only the candidate list | Explains part of the 11/43 "no candidate is the entry point" notes: the public caller is usually not among the candidates |
| `origin/main:src/vexds/verify/stat.py:161-280` + `verify/boundary.py` + `resources/rules/codeql/VstatTaint.ql` | CodeQL taint from `RemoteFlowSource` in the app to calls of `fq_call` (args); transitive seeds build the DB over site-packages (`_stage_transitive_source_root`, `stat.py:108-160`) | **Forward, app -> fq_call**; needs fq_call already chosen | The machinery (DB over the library, `API::` graphs) is there; the query is not. A new query could list `Function`s from which the vulnerable def is reachable through the call graph (sketch below) |
| `origin/main:src/vexds/verify/stat_pysa.py`, `relabel/pysa.py` | Pysa taint, app source -> c.loc sink | Forward | Pysa can also dump a call graph (unverified for our pyre version); not used anywhere |
| `origin/main:src/vexds/harvest/recipe.py:99-131` (`callees`) | Library functions the reach function calls (for the PoC prompt) | **Downward** | No |
| `vulnfuncs._callees` / `_readers` (`vulnfuncs.py:359-387`) | Same-file callees after a guard; same-class readers of a checked attribute | Downward / sideways, one file | Shows the AST approach; not upward |

### How hard: a sketch
1. **Index the affected wheel** (already downloaded by `release_files`; no import, no container): for every
   def, its qualname, the module's public path, and the dotted callee text of every call in it (dyn.py's
   `_callee`). Resolve `self.m()` / `cls.m()` to the own class and its bases (same package), `f()` and
   `mod.f()` through the file's imports, and `obj.m()` only by method name (over-approximate, like
   `context.py`).
2. **Reverse the edges** and BFS from each proposed vulnerable def; stop at defs that are public
   (no `_` in any qualname part, module importable from a root: `resolve.public_api` gives the exact set,
   but needs Docker; a static `__all__`/underscore rule is a cheap approximation). Rank by hop count,
   then prefer a parameter that can carry input (`resolve.signature`), then by how many public callers
   share the path.
3. **Hand the list to the judge** as candidates with "calls <vuln def> in N hops", instead of asking it to
   "map up" blind.

Expected difficulty per seed class (from the 16 audited seeds):
- **Easy (1 hop, same file/class):** dagster `get_notebook_data` <- `DagsterApiServer.ExternalNotebookData`
  (gRPC servicer, `dagster/_grpc/server.py:700`); gitpython `SymbolicReference._create` <- `create`
  <- `Reference.create`; llama-index-cli `RagCLI.handle_cli` is itself public; termux-sync
  `extract_archive` / `cmd_restore`; thumbor `file_loader.load` is the public module function; prefect
  `GitRepository.pull_code` is public. Roughly 8 of 16 need 0-1 hops.
- **Hard:** the entry is not a Python call at all (mlflow REST route, dagster gRPC, OctoPrint event
  handlers fired by config, airflow operators run by the scheduler: `GCSToSFTPOperator.execute`), or the
  path crosses a framework callback (gradio `preprocess` called from the request pipeline; nbconvert
  `preprocess_cell` reached through `Exporter.from_notebook_node` -> `FilesWriter.write`), or `obj.m()`
  dispatch on an unknown type (wsgidav `_loc_to_file_path` <- `get_resource_inst` <- DAV app). Name-based
  reverse edges then over-approximate badly (every `.write(`).
- Static call-graph tools would help on the hard ones: CodeQL builds a Python DB over the library already
  for transitive seeds; a query such as `from Function f, Function v where v.getQualifiedName() = $VULN
  and f.getACall*() ...` (exact predicate names unverified) gives public functions that reach `v`. Cost:
  one DB build per library version (minutes for mlflow/transformers size; unverified).

Effort estimate (unverified): the name-based walk on the wheel is ~150-250 lines reusing `_defs` and
`context.py`'s `callers()`; adding import resolution and the public-API stop rule another ~150. It would
give the judge real "public caller" candidates for the ~8/16 easy seeds; the other half need either the
CodeQL query or a human, and an `entry_points` field (still not built, decision page `:88-89`).

## Unverified / open questions

- **Ground truth for the 4 admitted CVEs** is my reading of the advisory and the release diff, not an
  auditor's. fpdf2 in particular has no single root (the fix adds a resource policy to every image path).
- **"exact" means the fix function**, as gA/gB define it. For 6 of the 11 exact seeds that function does not
  run the harm (gradio, wsgidav, mlflow, datamodel-code-generator, nbconvert, python-liquid's partial). VCNP on
  it is what the decision page asks for (`2026-10-25-vcnp-vulnerable-functions.md:10-14`), but whether a
  VCNP stub there makes a sound "not present" sample when the harm sits in a sibling or caller was not tested.
- **Network-dependent:** results depend on today's OSV/GHSA records (which fix commits they link) and on
  GitHub being readable; I ran with a GitHub token (`gh auth token`). Without one, GitHub's 60 calls/hour
  could leave commits unread (flagged, `vulnfuncs.py:711-714`), and the picks would fall back to the weaker
  signals.
- **The `packaging` crash** happened with the repo's `.venv` (Python 3.13.13). Whether the harvest-scale run
  (f5244de0) used another environment that has `packaging` was not checked; `pyproject.toml` at origin/main
  does not list it (unverified at f5244de0: `git show f5244de0:pyproject.toml | grep packaging` printed nothing).
- **Bugs seen, not fixed (read-only):** duplicate entries when a check-only fix protects a def that the fix
  also changes (prefect; `_pick` `:560-565`); the ">3" flag counts pre-expansion picks (`:573`); a meta
  wheel with no `.py` is reported as "could not read a wheel ... rerun" (`:698-701`, apache-airflow); a
  no-op AST edit counts as a change (llama-index-cli).
- **harmful_calls prototype** covers step 1 (catalogue) only; diff anchoring (step 2) was applied by hand
  in the examples. The catalogue lists are mine, not reviewed.
- **Section 4 effort and the CodeQL predicate names** are estimates; no query was written or run. Pysa's
  call-graph dump was not checked against the installed pyre version.
- **Not checked:** whether `public_api` (Docker probe) would mark the 1-hop callers above as public; the
  "~8/16 easy" count is from reading gA/gB and the sources, not from running a walk.
