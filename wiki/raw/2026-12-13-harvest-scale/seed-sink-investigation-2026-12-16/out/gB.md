# gB: seed sink / witness investigation (8 CVEs)

Method: read seed.yaml / verification.yaml / metrics.json / D_rej attempts under `D/build50only*` and `D/build20`,
downloaded the affected wheels into `D/seed-sink-investigation-2026-12-16/scratch/gB/` and read the source,
diffed the fix commits via `gh api`. Nothing was executed. Witness for every seed is `filesystem` (file WRITE under
`/tmp/vexds_watch`) because none is CWE-918.

Note on labels: the brief's table has no "does-not-resolve" label. Three seeds (airflow-core, llama-index-cli,
thumbor) have an `fq_call` whose head is not importable in the pinned release. I give the closest table label as
primary and tag the unresolvable head as an off-table secondary `UNRESOLVED_HEAD`.

---

## 1. transformers-cve-2026-9856 (CWE-22, affected 5.9.0, fixed 5.10.0)
- Seed: `fq_call = PeftConfigLike.save_pretrained`, module `transformers._typing`, witness `filesystem`.
- What it is: a `typing.Protocol` stub with an ellipsis body.
  `transformers/_typing.py:175 class PeftConfigLike(Protocol):` ... `:181 def save_pretrained(self, save_directory, **kwargs: Any) -> None: ...`
  No body runs. Nothing can be written by calling the Protocol method.
- Fix commit: PR #46191 "Fix path traversal when saving named chat templates" (merge eaaaf849). It changed
  `PreTrainedTokenizerBase.save_chat_templates` (`tokenization_utils_base.py:3277`, vulnerable write at `:3316-3317`)
  and `ProcessorMixin.save_pretrained` (`processing_utils.py:904-905`): `template_filepath = os.path.join(chat_template_dir, f"{template_name}.jinja")`
  with `template_name` an untrusted dict key; fix adds `Path(template_filepath).resolve().parent != Path(chat_template_dir).resolve()` -> ValueError.
- Effect kind: file WRITE. The witness kind is right; the function is wrong.
- Evidence of the fault: the harvester's own candidate list named `save_chat_templates` as "the internal sink changed by fix" but the LLM
  re-rank chose the Protocol stub (seed.yaml sink.fq_call source). Attempt 0 even had `config.json` appear in `/tmp/vexds_watch`
  (probe fs_region=True, via a real `PretrainedConfig.save_pretrained(save_path)`) but `v_spec_ok=false` because the app did not call
  the named stub; the rest of the 9 attempts are blamed on the poc/app mismatch.
- Primary: **SINK_STUB**. Secondary: none.
- Right seed: `fq_call = PreTrainedTokenizerBase.save_chat_templates` (or `ProcessorMixin.save_pretrained`), witness `filesystem` (write), with a `chat_template` dict key like `../x`.
- Confidence: high (fix commit diffed, wheel source read).

## 2. wsgidav-cve-2026-48099 (CWE-22, affected 4.3.3, fixed 4.3.4)
- Seed: `fq_call = FilesystemProvider._loc_to_file_path`, module `wsgidav.fs_dav_provider`, witness `filesystem`.
- What it is: a real but private method that only returns a string.
  `wsgidav/fs_dav_provider.py:432 def _loc_to_file_path(self, path: str, environ: dict = None):` ... builds
  `os.path.abspath(os.path.join(root_path, *path_parts))`, then `:451 if not file_path.startswith(root_path) and not is_shadow: raise RuntimeError(...)`.
  It opens, writes, reads nothing. Its callers (`get_resource_inst` :463, FileResource/FolderResource copy/move/create) do the I/O.
- Fix commit: v4.3.3...v4.3.4 changes exactly this function: containment check made path-boundary aware (append `os.sep` to both sides).
  So the sink location is right, but it is the check, not the effect.
- Effect kind: boundary-check bypass leading to GET (read), PUT (write) and DELETE outside the share root. A call to the helper alone has no
  filesystem effect at all, and the bypass only matters for a sibling-prefix layout (root `/tmp/share`, target `/tmp/share_evil/...`).
- Evidence from attempts: every app builds `FilesystemProvider("/tmp", readonly=True, fs_opts={})` and calls
  `provider._loc_to_file_path(body)` directly (D_rej/synth.attempt-0/code/app.py). The helper returns a string, nothing is written
  (`Response: 200 /tmp/vexds_watch/pwned`). With root=/tmp the witness dir is inside the root, so no escape is needed, and
  `readonly=True` forbids writes anyway.
- Primary: **SINK_PRIVATE_HELPER**. Secondary: **APP_FEATURE_OFF** (needs a real share root with a prefix-sharing sibling dir, and a
  writable provider; the app uses root `/tmp`, readonly).
- Right seed: the public write path through the provider, e.g. `FolderResource.create_empty_resource` / `FileResource.begin_write`
  (PUT) reached via `FilesystemProvider.get_resource_inst`, with root `/tmp/share` + sibling `/tmp/share_evil`; witness `filesystem` (write) for PUT.
- Confidence: high (fix diff read; behaviour of attempts read).

## 3. apache-airflow-cve-2026-45360 (CWE-502, affected 3.2.1, fixed 3.2.2)
- Seed: `fq_call = SerializedCustomReference.deserialize_reference`, module `apache_airflow`, witness `filesystem`.
  seed.yaml itself says `sink.module: NOT resolved in apache-airflow==3.2.1: symbol not found` yet marked `verified: true`.
- What it is: a real public classmethod, but of a class NESTED inside `SerializedReferenceModels`, in the separate dist
  `apache-airflow-core` (the `apache-airflow` wheel is a meta package with no code).
  `airflow/serialization/definitions/deadline.py:57 class SerializedReferenceModels:` -> `:267 class SerializedCustomReference(SerializedBaseDeadlineReference):`
  -> `:308 def deserialize_reference(cls, reference_data: dict):` with `custom_class = import_string(reference_data["__class_path"])`
  then `custom_class.deserialize_reference(reference_data)`.
  It is NOT importable as `airflow.serialization.serialized_objects.SerializedCustomReference`.
- Fix commit: 3.2.1 -> 3.2.2 diff of that file replaces `import_string(reference_data["__class_path"])` with
  `find_registered_custom_deadline_reference(...)`. Same function as `fq_call`, so the sink is right.
- Effect kind: arbitrary class import plus call of its `deserialize_reference` classmethod (code-exec / unsafe deserialization),
  not a file write. A write could only appear if the PoC plants a module with a `deserialize_reference` classmethod that writes a file.
- Evidence from attempts: verdict of attempt 4: `ImportError: cannot import name 'SerializedCustomReference' from 'airflow.serialization.serialized_objects'`,
  `runnable=False, app_started=False`. All 5 attempts import from guessed paths; the payload keys were guessed (`type`, `classpath`) rather
  than `__class_path`, and the attempt-0 PoC planted a class with only `__init__`, which has no `deserialize_reference`.
- Primary: **WITNESS_OTHER** (effect is import/exec, not a write). Secondary: off-table `UNRESOLVED_HEAD` (nested class in another dist; this is the
  proximate blocker in all 5 attempts).
- Right seed: `airflow.serialization.definitions.deadline.SerializedReferenceModels.SerializedCustomReference.deserialize_reference`
  (dist `apache-airflow-core==3.2.1`), input key `__class_path`; witness `code_exec`/import-side-effect, or write via a planted module with that classmethod.
- Confidence: high on facts (wheel + 3.2.2 file diff); medium on label choice (primary is arguably UNRESOLVED_HEAD).

## 4. apache-airflow-providers-google-cve-2026-49297 (CWE-22, affected 22.2.0, fixed 22.2.1)
- Seed: `fq_call = providers._resolve_destination_path`, module `providers`, witness `filesystem`.
  seed.yaml: "head = the module, guessed from the package (not resolved)"; the LLM said "no public operator execute() methods are listed".
- What it is: a private METHOD of `GCSToSFTPOperator`, not a function of any `providers` module.
  `airflow/providers/google/cloud/transfers/gcs_to_sftp.py:173 def _resolve_destination_path(self, source_object: str, prefix: str | None = None) -> str:`
  It returns a string (the resolved path). The write happens in `_copy_single_object` via an SFTP hook on the remote server.
  `providers` is only the namespace package `airflow.providers`; the attempt-0 app imports it and, on AttributeError, defines its own
  stand-in `_resolve_destination_path` ("mimics what the vulnerable library code does") and attaches it to `providers`: the app never ran library code.
- Fix commit: PR #67667 "Validate destination paths derived from GCS object names" (OSV FIX ref; merge 2026-06-17) changed this exact method
  (`return os.path.join(...)` -> normpath + containment check -> ValueError).
- IMPORTANT version fault: the pinned "affected" release 22.2.0 is ALREADY PATCHED. Diffing wheels: 22.1.0 has
  `return os.path.join(self.destination_path, source_object)` (vulnerable, line 179); 22.2.0 has the containment check; 22.2.0 vs 22.2.1
  `gcs_to_sftp.py` and `operators/gcs.py` are byte-identical (empty diff). 22.2.1 (2026-07-03) is a re-cut release; the OSV range
  `fixed: 22.2.1` is the git range of a docs-prep commit (c7bcb8d4), so the harvester's `affected_version` (newest listed affected = 22.2.0)
  is off by one release. Nothing in 22.2.0 can be exploited through this path, so no seed on this version can produce the effect.
- Effect kind: file WRITE, but on the remote SFTP server (GCSToSFTPOperator), so the local `/tmp/vexds_watch` watch cannot observe
  it without a faked SFTP target; the second operator (GCSTimeSpanFileTransformOperator) writes to a worker temp dir.
- Primary: **SINK_PRIVATE_HELPER**. Secondary: off-table `UNRESOLVED_HEAD` (module `providers`) and affected_version pinned to a patched release.
- Right seed: `GCSToSFTPOperator.execute` (or `GCSTimeSpanFileTransformOperator.execute`) from `apache-airflow-providers-google==22.1.0`;
  witness `filesystem` write only if the SFTP target is local/faked.
- Confidence: high (22.1.0 / 22.2.0 / 22.2.1 wheels diffed; PR #67667 and PyPI dates checked).

## 5. prefect-cve-2026-5366 (CWE-94, affected 3.6.24, fixed 3.6.25)
- Seed: `fq_call = BlockStorageAdapter.pull_code`, module `prefect.runner.storage`, witness `filesystem`.
  The LLM's own reason: "GitRepository is the public API; consumers construct it then call pull_code" but the written `Head.name`
  used the wrong class.
- What it is: a real public async method of an unrelated class.
  `prefect/runner/storage.py:757 class BlockStorageAdapter:` -> `:791 async def pull_code(self) -> None:` body is
  `self.destination.mkdir(...)` then `await self._block.get_directory(local_path=str(self.destination))`. No git, no subprocess.
- Fix commit: PR #21384 "Fix git argument injection in GitRepository pull steps" (merged 2026-04-02). It changed `GitRepository.__init__`
  (commit_sha validated with `^[0-9a-fA-F]{4,64}$`) and the `git sparse-checkout set` calls in `GitRepository.pull_code` / `_clone_repo`
  (added `--`). Vulnerable lines in 3.6.24: `storage.py:~480 ["git","fetch","origin", self._commit_sha]`, `["git","checkout", self._commit_sha]`,
  `["git","sparse-checkout","set", *self._directories]`.
- Effect kind: command EXEC (git `--upload-pack=<cmd>` flag injection). A write witness can only fire if the injected command itself writes.
- Evidence from attempts: attempt-0 app builds `LocalFileSystem(basepath=INPUT)` + `BlockStorageAdapter(block).pull_code()`: it copies a directory
  and never calls git. `library_reach=True` (function reached) but `fs_region=False` over 15 attempts. PoCs were also rejected for planting files themselves (attempts 2, 8, 10, 11).
- Primary: **SINK_WRONG_FUNCTION**. Secondary: **WITNESS_OTHER** (exec).
- Right seed: `GitRepository.pull_code` (class `prefect.runner.storage.GitRepository`) with attacker `commit_sha` / `directories`
  (e.g. `--upload-pack=...`); witness is a write made by the injected command.
- Confidence: high (fix diff read; 3.6.24 source read).

## 6. octoprint-cve-2025-58180 (CWE-78, affected 1.11.2, fixed 1.11.3)
- Seed: `fq_call = Client.upload`, module `octoprint_client`, witness `filesystem`.
- What it is: the REST CLIENT helper that POSTs a local file to an OctoPrint server.
  `octoprint_client/__init__.py:276 def upload(self, path, file_path, additional=None, file_name=None, ...)` -> `self.request("POST", ...)`.
  It is client-side, not the vulnerable server code.
- Fix commits (OSV FIX refs): be4201ef "fix: escape parameters in system event handlers" (`octoprint/events.py`: `CommandTrigger` /
  `SystemEventSubscription`, shlex-quoting the `{__filename}` etc. parameters; vulnerable path in 1.11.2 is `events.py:424 _executeSystemCommand`
  with `subprocess.check_call(cmd, shell=True)` at `:433` and `command.format(**params)` at `:536`) and c3a94096
  (`octoprint/util/files.py` `sanitize_filename` strips `;|&?$*<>`).
- Effect kind: command EXEC, and only when an admin has configured a system event handler containing a filename placeholder and the event fires
  (the advisory says "If no event handlers executing system commands with uploaded filenames... this vulnerability does not have an impact").
- Evidence from attempts: attempt-0 app starts a FAKE OctoPrint HTTP server in-process (`FakeOctoPrintHandler`, port 9876) and calls
  `Client(...).upload(..., file_name=attacker_input)` against it. The real server code is never run; all 15 attempts return "Upload completed".
- Primary: **SINK_WRONG_FUNCTION**. Secondary: **APP_FEATURE_OFF** (needs a running OctoPrint with an enabled system event handler using filename placeholders), WITNESS_OTHER (exec).
- Right seed: `octoprint.events.CommandTrigger` / `SystemEventSubscription` execution of the system command (`_executeSystemCommand`) with an uploaded-file
  event payload, or `octoprint.util.files.sanitize_filename`; witness = write by the injected shell command.
- Confidence: high (both fix commits diffed; 1.11.2 source read).

## 7. llama-index-cli-cve-2025-1753 (CWE-78, affected 0.4.0, fixed 0.4.1)
- Seed: `fq_call = llama_index_cli.handle_cli`, module `llama_index_cli`, witness `filesystem`. seed.yaml: "head = the module, guessed from the package (not resolved)".
- What it is: does-not-resolve. The wheel `llama_index_cli-0.4.0` installs the namespace `llama_index/cli/...`; there is no module `llama_index_cli`
  (attempt verdict: `ModuleNotFoundError: No module named 'llama_index_cli'`). The real function is the async METHOD
  `llama_index/cli/rag/base.py:177 async def handle_cli(self, files=None, question=None, chat=False, verbose=False, clear=False, create_llama=False, **kwargs)` of class `RagCLI` (`base.py:67`).
- Fix commit: b57e7673 "fix: escape user input before shelling out command (#17953)" changes exactly `RagCLI.handle_cli`
  (`f"--files {path}"` -> `f"--files {shlex.quote(path)}"` before `os.system(" ".join(command_args))`, `base.py:291`). Same function name, so the name is right, the head is wrong.
- Effect kind: command EXEC via `os.system`. Reached only with `create_llama=True`, `npx` on PATH, a history file written by a prior ingest
  (`--files` run, which needs an embedding model / pipeline), and `os.path.exists(path)` true for the stored path (`base.py:~270`). The first `os.system` (`rm -rf {persist_dir}`, `:200`) needs `clear` plus an interactive `input()` confirm.
- Evidence from attempts: attempts 0-4 all blame the app; import fails; the app calls `llama_index_cli.handle_cli()` as a free function with `sys.argv`.
- Primary: **APP_FEATURE_OFF** (right method once resolved, but needs `create_llama` + `npx` + prior ingest + an existing path). Secondary: off-table `UNRESOLVED_HEAD`
  (proximate blocker), WITNESS_OTHER (exec; a write is still observable through an injected `touch`).
- Right seed: `llama_index.cli.rag.base.RagCLI.handle_cli` (`RagCLI(...).handle_cli(files=..., create_llama=True)` with `--files` containing shell metacharacters); witness `filesystem` write by the injected command works once the app enables the create_llama flow.
- Confidence: high on resolution and fix function; medium on how reachable the feature path is (unverified: not run).

## 8. thumbor-cve-2026-53502 (CWE-22, affected 7.7.7, fixed 7.8.0)
- Seed: `fq_call = thumbor.file_loader`, module `thumbor`, witness `filesystem`, `library_reach_function: file_loader`.
- What it is: the name names a MODULE, not a function: `thumbor/loaders/file_loader.py`. `thumbor.file_loader` does not exist (`ls thumbor/` has no `file_loader`;
  the module lives at `thumbor.loaders.file_loader`). The app also called the module `.load(...)` and failed with
  `ImportError: cannot import name 'conf' from 'thumbor.config'` (verdict, attempt 0), so it never ran library code.
  The real function: `thumbor/loaders/file_loader.py:~18 async def load(context, path):`.
- Fix commit: 3b986d13 "fix(file_loader): enforce root boundaries after decoding paths" changes `load` (decode `unquote(path)` BEFORE the root check and use
  `commonpath`). So the right function is `thumbor.loaders.file_loader.load`.
- Effect kind: file READ / disclosure. `load` ends with `with open(file_path, "rb") as source_file: ... result.buffer = source_file.read()`; it never writes a file.
  The file-write witness can never fire even with a perfect exploit.
- Primary: **WITNESS_READ**. Secondary: off-table `UNRESOLVED_HEAD` (module vs function; `thumbor.file_loader` is not a resolvable symbol).
- Right seed: `fq_call = thumbor.loaders.file_loader.load` with witness `file_read` (sentinel file outside `FILE_LOADER_ROOT_PATH`, content returned via `LoaderResult.buffer`).
  The file_read witness is in `resources/probes.yaml` / `spec/v2.py:400` but the harvester never selects it.
- Confidence: high (fix diff read; 7.7.7 wheel read; verdict stderr read).

---

## Label tally (primary)
| label | n | CVEs |
|---|---|---|
| SINK_STUB | 1 | transformers |
| SINK_PRIVATE_HELPER | 2 | wsgidav, airflow-providers-google |
| SINK_WRONG_FUNCTION | 2 | prefect, octoprint |
| WITNESS_READ | 1 | thumbor |
| WITNESS_OTHER | 1 | apache-airflow |
| APP_FEATURE_OFF | 1 | llama-index-cli |
| SINK_CONSTRUCTOR / SINK_EXCEPTION / SINK_REEXPORT | 0 | |

Secondary tags: WITNESS_OTHER (prefect, octoprint, llama-index-cli), APP_FEATURE_OFF (wsgidav, octoprint),
off-table UNRESOLVED_HEAD (airflow, airflow-providers-google, llama-index-cli, thumbor: 4 of 8, i.e. the fq_call head is not importable in the pinned release;
airflow-providers-google additionally has a pinned affected_version that is already patched).
