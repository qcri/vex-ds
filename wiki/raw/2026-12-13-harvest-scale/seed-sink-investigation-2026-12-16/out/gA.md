# gA findings (8 CVEs) -- seed sink / witness audit

Source libs: `pip download --no-deps` into `scratch/gA/dl/`, unzipped to `scratch/gA/src/<pkg>/`. Fix diffs fetched with `gh api repos/<o>/<r>/commits/<sha>` (diff Accept header). Nothing executed.

## 1. mlflow-cve-2026-2614
- CWE-22 (really: arbitrary local file READ via API). Seed `fq_call` = `mlflow.MlflowException`, witness `filesystem` (write).
- What fq_call is: an exception class, re-exported at `mlflow/__init__.py:58` (`from mlflow.exceptions import MlflowException`); def `mlflow/exceptions.py:67: class MlflowException(Exception):`. Its `__init__` only stores message/error_code. Calling/instantiating it does nothing.
- Fix commit 6e801f4259d96804c73107315b24cef0f6aa115a changes `mlflow/server/handlers.py::_create_model_version` (hunk @@ -2627, adds a check rejecting `file://` and absolute sources when the `mlflow.prompt.is_prompt` tag is present, and `raise MlflowException(...)` inside it). `MlflowException` appears only as the thing the fix raises; it is the fix's error, not the bug.
- Effect kind: file READ/disclosure. `get_model_version_artifact_handler()` (`handlers.py:2388` in 3.9.0) serves the stored local path over HTTP. Needs the mlflow tracking server (Flask) running and two requests (CreateModelVersion with prompt tag, then GET artifact).
- Primary label: **SINK_EXCEPTION**. Secondary: WITNESS_READ (also APP_FEATURE_OFF: needs a running mlflow server, not an app calling a library function).
- Right seed: sink `mlflow.server.handlers._create_model_version` (private; public surface is the REST route) with a `file_read` witness. Harvester's own candidate list had `_create_model_version` and `get_model_version_artifact_handler` but ranked the exception first.
- Confidence: high (fix diff read; def quoted). Rejected attempts' app.py only did `from mlflow import MlflowException` plus an invented `mlflow.artifacts.utils` import (ModuleNotFoundError in attempts 1-2) -- the app could not even start.

## 2. gradio-cve-2026-49119
- CWE-22, effect: path-escape on the value returned to the developer callback (read of arbitrary file only if the callback opens it). Seed `fq_call` = `gradio.FileExplorer`, witness `filesystem` (write).
- What fq_call is: a component class, `gradio/components/file_explorer.py:31: class FileExplorer(Component):`; `__init__` at line 40 only stores config (`root_dir` etc.). Instantiating it touches no files.
- Fix commit 97d541f3d5fd05b2587a69ecc94b68fe5d2d7004 (PR 13437) changes `FileExplorer.preprocess` (lines 149-152 in the diff): `os.path.normpath(os.path.join(self.root_dir, *payload.root[0]))` -> `self._safe_join(payload.root[0])`. In the affected 6.15.2 release, `preprocess` at `file_explorer.py:134` just RETURNS the joined path string; it does not open anything.
- Effect kind: file READ/disclosure at best, and indirect (the dev's callback reads the escaped path). No write at all.
- Primary label: **SINK_CONSTRUCTOR** (fq_call is the class; the changed code is a method on it that the app must also call with a crafted FileExplorerData). Secondary: WITNESS_READ.
- Right seed: `gradio.FileExplorer.preprocess` (public method, invoked by gradio's request pipeline) with `file_read` witness (the callback must read the returned path).
- Confidence: high (fix diff read; def quoted).

## 3. datamodel-code-generator-cve-2026-54656
- CWE-94 (code injection into generated Python source). Seed `fq_call` = `datamodel_code_generator.Path`, witness `filesystem` (write).
- What fq_call is: a stdlib re-export. `datamodel_code_generator/__init__.py:16: from pathlib import Path`. Not the library's code; the harvester's own source note says "head = the module, guessed from the package (not resolved)". The candidate list (Path, IO.read, Path.write_text, Mapping.values, Path.touch, defaultdict) contains only stdlib symbols.
- Fix commit a43d02906111a2fdcaf13ee5b62eb2da85376f19 changes `model/pydantic_v2/base_model.py::_process_validators` (`fields_str = ", ".join(f"'{f}'" ...)` -> `repr(f)`, `mode_str=f"mode='{mode}'"` -> `{mode!r}`, plus `normalize_validators` identifier validation in new `validators.py`). `generate()` (`__init__.py:550`) takes `extra_template_data`, which reaches it.
- Effect kind: code EXEC at import of the GENERATED module (two steps: generate with malicious extra-template-data, then import output). Not a file write by the library.
- Primary label: **SINK_REEXPORT**. Secondary: WITNESS_OTHER (exec at import; also APP_FEATURE_OFF since the app must run generate() with validators extra-template-data and then import the output).
- Right seed: `datamodel_code_generator.generate` (public entry; validators pass via `extra_template_data`, output_model_type pydantic_v2.BaseModel), witness = exec marker on importing generated module (a payload that writes under /tmp/vexds_watch would satisfy `filesystem`, but only after the import step).
- Confidence: high (fix diff read; re-export line quoted). Rejected app.py (`synth.attempt-8`) just does `Path(body)`; the app never calls the generator.

## 4. litellm-cve-2026-59820
- CWE-22, effect: arbitrary file WRITE (zip-slip from an uploaded skill archive). Seed `fq_call` = `IO.write`, witness `filesystem` (write). Witness KIND is correct here; the sink is not.
- What fq_call is: `typing.IO.write`. Seed provenance: "resolved in litellm==1.83.6: consumers import it from typing". Def (CPython typing.py): `@abstractmethod\n def write(self, s: AnyStr) -> int:\n    pass` (checked in /usr/lib64/python3.14/typing.py:3575-3577; same abstract no-op in 3.11). The candidate list (IO.write, IO.writable, IO.read, Batch.validate, CallTypes.join, CallTypes.index) holds no litellm skills function. Rejected app (`synth.attempt-0/code/app.py`) just does `f = open(path,'w'); f.write(content)` and imports litellm unused; feedback repeatedly "The app did not call `IO.write` on the attacker-controlled input" (the checker cannot even attribute a real file object's write to `typing.IO.write`).
- Fix commit 6a15adcd64137d37f73dee76dfe7481f8c2d9196 changes two functions: `SkillPromptInjectionHandler.extract_all_files` (`litellm/llms/litellm_proxy/skills/prompt_injection.py`, adds posixpath.normpath / `..` / isabs skip; in-memory dict only) and `SkillsSandboxExecutor.execute` (`sandbox_executor.py`, `local_path = os.path.abspath(os.path.join(tmpdir, path))` + `startswith(tmpdir_abs + os.sep)` guard). The real write is `with open(local_path, "wb") as f: f.write(content)` inside `execute` (affected 1.83.6: `os.path.join(tmpdir, path)` unguarded, sandbox_executor.py ~lines 97-101).
- Effect kind: file WRITE. In `execute` the write sits inside `with SandboxSession(...)` after `from llm_sandbox import SandboxSession`, so it needs the optional `llm-sandbox` dependency and a container runtime; without it `execute` returns "llm-sandbox not installed" before writing anything.
- Primary label: **SINK_REEXPORT** (typing.IO). Secondary: SINK_STUB (the method body is an abstract `pass`); also APP_FEATURE_OFF (llm_sandbox + docker needed to reach the write).
- Right seed: `litellm.llms.litellm_proxy.skills.sandbox_executor.SkillsSandboxExecutor.execute` (fed `skill_files` from `SkillPromptInjectionHandler.extract_all_files`), witness `filesystem` is the right kind.
- Confidence: high (fix diff read; typing def quoted). Whether the write can fire without llm_sandbox is unverified (code reading says no).

## 5. termux-sync-cve-2026-141553
- CWE-22, effect: arbitrary file WRITE (tar extraction on `restore`). Seed `fq_call` = `Path.open`, witness `filesystem` (write). Witness kind is right; sink is wrong.
- What fq_call is: `pathlib.Path.open`. `termux_sync/__init__.py:26: from pathlib import Path` (stdlib re-export); the package does not define Path. Candidate list is all stdlib/rich (Path.open, Path.home, Path.exists, Path.mkdir, Path.stat, Column.copy). Rejected attempts returned HTTP 500s from an app that opens attacker-supplied paths directly.
- Fix: CVE fixed in 1.3.8 by commit 40a016331662c2c161f6045657b374fd00c05811, which changes `_check_member_root` (adds `jail = (dest_path / expected_top).resolve()` and symlink/hardlink target checks, signature gains `dest_path`). The preceding commit 3dd44a266cc9fba816c684164067616c7c0ef61d (1.3.7) introduced `_check_member_root`/`expected_top` and the `cmd_restore` change. Both touch `extract_archive` / `cmd_restore`, the real write is `tf.extract(member, dest_path, ...)` in `extract_archive` (1.3.7: `termux_sync/__init__.py:603-640`).
- Note on affected version: pinned affected = 1.3.7, which ALREADY has the by-name guard (`_check_member_root`, `_safe_extract_member` rejects `..`/absolute). What remains vulnerable in 1.3.7 is escape through symlink/hardlink members (1.3.8 changelog: "The 1.3.7 check only looked at member names... symbolic link such as `etc -> bin`, or a hard link"). A PoC built from the advisory prose (plain `../` or wider-parent member names, as tested on 1.3.6) will be rejected by 1.3.7. This is a seed/advisory-version mismatch to flag (unverified whether OSV's "affected 1.3.7" is the cause: advisory text says tested on 1.3.6).
- Effect kind: file WRITE (via tar extraction), plus follow-on exec if a binary is replaced.
- Primary label: **SINK_REEXPORT** (pathlib.Path.open). Secondary: APP_FEATURE_OFF (needs a crafted backup archive and a restore flow: `cmd_restore(cfg)` with BACKUP_ITEMS roots under `$PREFIX`; also link-based exploit needed in 1.3.7).
- Right seed: `termux_sync.extract_archive` (public-named function; archive_path, dest_path, label, progress, expected_top), or `termux_sync.cmd_restore`; witness `filesystem` is the right kind.
- Confidence: high on the sink (fix diff read, def quoted); medium on the exact residual bug in 1.3.7 (inferred from 1.3.8 diff + changelog).

## 6. dagster-cve-2025-51481
- CWE-22, effect: arbitrary file READ (gRPC `ExternalNotebookData`). Seed `fq_call` = `MetadataValue.notebook`, witness `filesystem` (write).
- What fq_call is: a real public static factory that only wraps the string: `dagster/_core/definitions/metadata/metadata_value.py:138: def notebook(path: Union[str, os.PathLike]) -> "NotebookMetadataValue":` ... `return NotebookMetadataValue(path)`; `NotebookMetadataValue.__new__` (line 608) just does `check.opt_path_param(path, "path", default="")`. No file is opened. Rejected app returns `repr(MetadataValue.notebook(body))`, i.e. `NotebookMetadataValue(path='../../../../tmp/vexds_watch/exploit.ipynb')`, which shows the "traversal" string passes through harmlessly.
- Fix commit 3a3cec2b51577c4970e6fc4c199cda6418c09a9d changes `dagster/_grpc/impl.py::get_notebook_data` (adds `os.path.commonpath([requested_path, working_dir])` containment). Affected 1.10.15 source at `dagster/_grpc/impl.py:571-581`: `def get_notebook_data(notebook_path):` ... `with open(os.path.abspath(notebook_path), "rb") as f: content = f.read(); return content` (only an `.ipynb` suffix check). It is called from `dagster/_grpc/server.py:700` (gRPC `ExternalNotebookData`).
- Effect kind: file READ (returns bytes of any `*.ipynb` path). Not a write; `.ipynb` suffix constraint also applies.
- Primary label: **SINK_WRONG_FUNCTION**. Secondary: WITNESS_READ.
- Right seed: `dagster._grpc.impl.get_notebook_data` (plain function; module name begins with `_grpc`, so the harvester's public-name ranking likely hid it) with a `file_read` witness (read of an `*.ipynb` file outside cwd).
- Confidence: high (fix diff and affected def both read).

## 7. python-liquid-cve-2026-45017
- CWE-22, effect: arbitrary file READ (render of absolute-path templates through `{% include %}`/`{% render %}`). Seed `fq_call` = `FileSystemLoader.resolve_path`, witness `filesystem` (write). This is the one seed where the SINK IS CORRECT and the witness KIND is wrong.
- What fq_call is: a real public method, `liquid/builtin/loaders/file_system_loader.py:47` area: `def resolve_path(self, template_name: str) -> Path:`; in 2.1.0 the guard is `if os.path.pardir in template_path.parts:` only, then `source_path = path.joinpath(template_path)`; `joinpath` with an absolute template_name discards the search path. It returns a `Path`; it never opens the file (reading is in `_read`, `source_path.open(encoding=...)`, via `get_source`).
- Fix (v2.1.0..v2.2.0 compare, advisory patch snippet): same function, `resolve_path`: guard becomes `if os.path.pardir in template_path.parts or template_path.is_absolute():` (plus an unrelated `reject_symlinks` option and `is_file()` check). So fq_call = the fixed function.
- Evidence the traversal works but nothing is written: rejected attempts' app returned `str(loader.resolve_path(body))` and the PoC saw `Response: 200 /etc/passwd` and `/proc/self/status`, i.e. the escape reproduced, the V_dyn write witness `/tmp/vexds_watch` stayed empty.
- Effect kind: file READ/disclosure. Needs the template contents to be rendered back, and "targeted files would need to contain valid Liquid markup".
- Primary label: **WITNESS_READ**. Secondary: none (a stricter call is that `resolve_path` alone only returns a path, so a faithful sample should call `Environment.get_template` / `FileSystemLoader.get_source`).
- Right seed: keep `liquid.FileSystemLoader.resolve_path` (or better `FileSystemLoader.get_source` / `Environment.get_template`) with a `file_read` witness (read of a file outside `search_path`).
- Confidence: high (fix function equals fq_call; advisory patch snippet + file diff; rejected-run output quoted).

## 8. nbconvert-cve-2026-114140
- CWE-22, effect: arbitrary file WRITE (extracted output filename from notebook metadata). Seed `fq_call` = `Preprocessor.preprocess_cell` (module `nbconvert.preprocessors.base`), witness `filesystem` (write). Witness kind is right; sink is wrong.
- What fq_call is: the abstract base class method. `nbconvert/preprocessors/base.py:11: class Preprocessor(NbConvertBase):`, `base.py:72: def preprocess_cell(self, cell, resources, index):` whose body is `msg = "should be implemented by subclass"; raise NotImplementedError(msg)`. Calling it on the base class only raises. Rejected app does exactly `Preprocessor().preprocess_cell(cell, resources, 0)`.
- Fix commit ce4bd99aec31d81d759fa8eeb8643179392ec66f changes `nbconvert/preprocessors/extractoutput.py::ExtractOutputPreprocessor.preprocess_cell` (subclass override; `filename = out.metadata["filename"]` -> `os.path.basename(fname)`). Even the fixed function does not write to disk: it fills `resources["outputs"]`; the file write happens later in `FilesWriter.write` -> `_write_items` (`nbconvert/writers/files.py:80,106-109`) (or via the CLI).
- Effect kind: file WRITE, but two stages after fq_call (preprocessor -> exporter -> FilesWriter).
- Primary label: **SINK_STUB**. Secondary: SINK_WRONG_FUNCTION (the fix is in the `ExtractOutputPreprocessor` override, not the base). Also APP_FEATURE_OFF for the faithful variant (needs `output_files_dir`, a markdown/latex/rst/asciidoc exporter and FilesWriter).
- Right seed: `nbconvert.preprocessors.extractoutput.ExtractOutputPreprocessor.preprocess_cell` is the changed function, but the write is in `nbconvert.writers.files.FilesWriter.write`; for an observable effect use `FilesWriter.write` fed by `MarkdownExporter.from_notebook_node` (witness `filesystem` stays right).
- Confidence: high (fix diff read; base def quoted). Rejected PoCs were also blocked by a harness rule ("script put /tmp/malicious.ipynb on the app's machine itself"), a secondary symptom of the app having no file route.

## Label tally (n = 8)
| label | count | CVEs |
|---|---|---|
| SINK_REEXPORT | 3 | datamodel-code-generator, litellm, termux-sync |
| SINK_EXCEPTION | 1 | mlflow |
| SINK_CONSTRUCTOR | 1 | gradio |
| SINK_STUB | 1 | nbconvert |
| SINK_WRONG_FUNCTION | 1 | dagster |
| WITNESS_READ | 1 | python-liquid |

Secondary tags: WITNESS_READ x3 (mlflow, gradio, dagster), APP_FEATURE_OFF x4 (mlflow, litellm, termux-sync, nbconvert), WITNESS_OTHER x1 (datamodel-code-generator), SINK_STUB x1 (litellm), SINK_WRONG_FUNCTION x1 (nbconvert).

Witness kind actually needed: READ 4 (mlflow, gradio, dagster, python-liquid), WRITE 3 (litellm, termux-sync, nbconvert), EXEC 1 (datamodel-code-generator). So 5 of 8 seeds also carry a write witness that cannot fire for the CVE's real effect (the 3 write-kind seeds have a right witness but a wrong sink).
