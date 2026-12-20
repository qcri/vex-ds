# g1-fs-cwe22-a: CWE-22, rejected on fs_region (194 attempts, 19 seed copies, 10 CVEs)

## 1. Summary
- Root cause 1 (most attempts): the harvester sets the witness from the CWE alone (`harvest/facts.py:125`, "CWE-918 -> ssrf_canary, else filesystem"), and `harvest/classify.py:53` even labels CWE-22 as `effect="arbitrary_file_read"`. All 10 seeds got `witness: filesystem` (-> fs_region). 4 of 10 CVEs are read-only bugs (dagster, gradio, mlflow, asyncssh), 90 attempts / 8 copies. A read cannot create a file in /tmp/vexds_watch, so fs_region could never pass: `SEED_WITNESS_WRONG`. The catalogue has `file_read_canary` (probes.yaml:97, witness map line 377) but no harvester path selects it.
- Root cause 2: seed function wrong / not the sink. Dagster: `MetadataValue.notebook` only wraps a path (real bug is `_grpc.impl.get_notebook_data`, which does `open(...,"rb")`). Gradio: `FileExplorer` constructor (bug is in `preprocess()`). Mlflow: `MlflowException`, an exception class (bug is in the REST handlers). nbconvert: base `Preprocessor.preprocess_cell` (bug is `ExtractOutputPreprocessor`). Airflow: private helper that only returns a path string. litellm: generic `IO.write`. In the mlflow runs the app constructs `MlflowException(...)` just to satisfy V_spec.
- Write-type CVEs (clickmigrate, internetarchive, litellm, magic-wormhole, nbconvert, airflow-google): clients do aim at /tmp/vexds_watch, but the app never reaches the real sink, or the env blocks it (no network, no relay/SFTP).
- Feedback is `FEEDBACK_UNHELPFUL` throughout: "The effect did not appear." plus the app's own output; it never says "no file was created", never says the bug may be read-only. Stale app tracebacks are re-sent on every retry (asyncssh, mlflow).
- No CHECK_TOO_STRICT case found.

## 2. Pattern table
| Label | Attempts | Copies | CVEs | Description | Best example |
|---|---|---|---|---|---|
| SEED_WITNESS_WRONG | 90 | 8 | dagster, gradio, mlflow, asyncssh | read-only bug judged by file-write witness | build20/dagster-cve-2025-51481/D_rej/synth.attempt-14 |
| SEED_FUNCTION_WRONG | ~120 | 12 | dagster, gradio, mlflow, nbconvert, airflow, litellm, magic-wormhole (partly) | seed fn is not the sink; app passes input to a harmless fn | build50only/nbconvert-cve-2026-114140/D_rej/synth.attempt-14 |
| APP_NOT_VULNERABLE | ~150 (overlaps) | all | all | app never reaches the vulnerable code path with input | gradio: 0/30 apps call preprocess |
| POC_PAYLOAD_WRONG | ~45 | 4 | clickmigrate (+ mlflow, gradio) | prefix constraint: name is `001_<msg>.sql`, needs existing dir | build50only/clickmigrate-cve-2026-68549/D_rej/synth.attempt-1 |
| POC_DOES_EFFECT (poc_client guard) | ~25 | 8 | clickmigrate, internetarchive, magic-wormhole, nbconvert, gradio, mlflow | PoC creates the prerequisite itself, guard rejects | clickmigrate attempt-3 (feedback names `/tmp/test_migrations/001_`) |
| ENV_LIMIT | ~45 | 6 | asyncssh (`ssh-keygen` missing), internetarchive (archive.org), magic-wormhole (relay), airflow (GCS/SFTP) | no network / binary | asyncssh feedback attempts 5-10 |
| FEEDBACK_UNHELPFUL | 194 | 19 | all | see section 1 | any dagster attempt |
Counts are approximate where marked "~" (not exact tallies; overlaps).

## 3. Per CVE
Targets (grep of poc.py/app.py over all attempts): `vexds_watch` is in the poc.py of 190/194 attempts and in 0 app.py. So POC_TARGET_WRONG does not apply: clients aimed at the right directory.

| CVE | Real bug | Evidence | App passes input to the vulnerable function? | Labels | Conf |
|---|---|---|---|---|---|
| dagster-cve-2025-51481 | READ (gRPC get_notebook_data, `open(os.path.abspath(p),"rb")`, 1.10.15 impl.py:580) | advisory "read arbitrary files"; source read via GitHub | No. 30/30 apps call only `MetadataValue.notebook` (or a transitive wrapper); it returns a value object, response shows `NotebookMetadataValue(path='../../..')` | SEED_WITNESS_WRONG, SEED_FUNCTION_WRONG, FEEDBACK | high |
| gradio-cve-2026-49119 | READ (FileExplorer.preprocess, os.path.join escape) | advisory "arbitrary file read" | No. 0/30 apps mention `preprocess`; all only construct `gr.FileExplorer(root_dir=body)`; client sends `/tmp/vexds_watch` as root_dir | same | high |
| mlflow-cve-2026-2614 | READ (CreateModelVersion tag bypass, then get_model_version_artifact serves file) | advisory | No. 0/22 apps touch mlflow.server/handlers; 13 apps use `MlflowException(...)` as a fake sink, attempts 0-12 first hit `No module named 'mlflow.artifacts.utils'`; app answers 400 "outside artifact root" | same + ENV-ish import | high |
| asyncssh-cve-2026-45309 | READ (authorized-keys file path from `%u` username) | advisory "read an authorized-keys file outside the directory" | Partly: 11 apps call `SSHAcceptor.update(username=...)`; none sets `AuthorizedKeysFile ... %u` or does an SSH login (0 hits on authorized_keys). Clients lacked `ssh-keygen` | SEED_WITNESS_WRONG, APP_NOT_VULNERABLE, ENV_LIMIT | high |
| clickmigrate-cve-2026-68549 | WRITE (`create_revision` writes `.sql`) | 1.0.0 manager.py:109-113: `filename=f"{ver}_{name}.sql"`, `open(filepath,"w")` | Yes, 12/13 feedback says not called on some attempts, but later apps do call it (errno "No such file ... /tmp/test_migrations/001_../../vexds_watch/..."). Fails because the first component `001_..` is not a directory | POC_PAYLOAD_WRONG (needs an existing `001_x` dir), POC_DOES_EFFECT guard (PoC mkdir rejected), FEEDBACK | high |
| internetarchive-cve-2025-58438 | WRITE (File.download path) | advisory | 9/21 apps call `.download(`; 0 stub archive.org; `--network none` | ENV_LIMIT, POC_DOES_EFFECT (PoC wrote `/tmp/.ia`) | medium |
| litellm-cve-2026-59820 | WRITE (zip extraction, advisory "arbitrary file write") | advisory | No (1 rejected attempt here; 0 zipfile/IO.write hits; feedback says not called) | SEED_FUNCTION_WRONG | medium |
| magic-wormhole-cve-2026-32116 | WRITE (receive overwrites files) | advisory | 8/21 apps call `cli.go`; feedback repeatedly "could not follow input into cli.go"; receive needs a relay (no network) | SEED_FUNCTION_WRONG, ENV_LIMIT | medium |
| nbconvert-cve-2026-114140 | WRITE (ExtractOutputPreprocessor joins output filename onto output_files_dir) | advisory | No. 22/22 apps call the base `Preprocessor.preprocess_cell`, a no-op; 0 mention ExtractOutputPreprocessor | SEED_FUNCTION_WRONG | high |
| apache-airflow-providers-google-cve-2026-49297 | WRITE (SFTP destination / worker temp dir) | advisory | `_resolve_destination_path` is a method on `GCSToSFTPOperator` (22.2.0 gcs_to_sftp.py:173) that only returns a string; 4/11 apps import it from `hooks.gcs` (wrong module, seed module is `providers`) | SEED_FUNCTION_WRONG, ENV_LIMIT | medium |

Read vs write verdict: READ = dagster, gradio, mlflow, asyncssh. WRITE = the other six. None "both".
file_read witness: for the 4 read CVEs it could only have passed if the app reached the real sink. For dagster/gradio/mlflow the apps would still fail (wrong function, `via_lib` needs an `open` from library code). Not tested (no runs allowed).
Contrast, gitpython-cve-2026-44243 (admitted): write bug, seed sink `Reference.create` really writes, so the filesystem witness fits. Only a quick look (unverified detail of its client).

## 4. CHECK_TOO_STRICT cases
None found. fs_region was correctly empty in every verdict I opened; the effect did not happen. The poc_client guard rejections (clickmigrate) were correct: the PoC created the prerequisite directory itself. But note the dilemma: the clickmigrate exploit needs a directory the app must create at startup, and the prompt/feedback never says the app may do that.

## 5. Fix proposals
- harvester/seed: derive the witness from the fix/advisory (read vs write), CWE-22 default should not be filesystem-write. Choose `file_read` for dagster, gradio, mlflow, asyncssh. Saves 90 attempts / 4 CVEs only if the sink is also right (estimate).
- harvester/seed: reject sinks that are constructors, exception classes, base-class no-ops or private helpers (`MlflowException`, `FileExplorer`, `Preprocessor.preprocess_cell`, `MetadataValue.notebook`, `IO.write`); take the function from the fix commit diff. Affects 7 CVEs.
- SYNTH feedback: when fs_region is empty and the app's answer shows the path unchanged, say "no file appeared in the watched directory"; stop re-sending stale app tracebacks; if the same unchanged result repeats 3 times, say the seed may be wrong. 194 attempts are identical in kind.
- SYNTH prompt: allow the app to set up state (create a directory the exploit depends on) and say that explicitly (clickmigrate, ~25 attempts).
- image/env: add `ssh-keygen` (asyncssh), or drop CVEs needing archive.org/relay/SFTP/GCS from the auto build (internetarchive, magic-wormhole, airflow).
- V check: none needed.

## 6. Not checked
Fix commits were not diffed for gradio, mlflow, asyncssh, internetarchive, magic-wormhole, litellm (advisory text only). Only dagster impl.py, clickmigrate 1.0.0 manager.py and airflow 22.2.0 source were read. Counts marked "~" are not exact. Whether `file_read` would pass with a corrected sink was not tested. Open: do `audit` events cover the real dagster/mlflow reads (open via library frames)?
