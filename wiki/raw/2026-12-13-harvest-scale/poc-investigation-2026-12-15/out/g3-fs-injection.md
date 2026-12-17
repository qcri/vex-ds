# g3-fs-injection: why 157 fs_region rejections happened

## 1. Summary
- 157 rejected attempts, 18 seed copies, 9 CVEs. Each CVE has two copies (`X`, `X-transitive`); their `seed.yaml` differ only in `seed_id`, so copy counts below double-count one root cause.
- The generator was never the main problem: `/tmp/vexds_watch` appears in 154/157 `poc.py` (grep; the 3 misses are alerta x1, nltk x2) and in 0 `app.py`. The paths and shell/Python syntax of payloads are plausible for their sinks. The fault is upstream: **the seed's sink function is not where the CVE is** (`SEED_FUNCTION_WRONG`): 137/157 attempts, 16/18 copies, 8/9 CVEs. In these the input does reach the seed function (library_reach=True in octoprint 30, nltk 28, prefect 22, hydra 4, virtualenv 20) but that function cannot execute anything, or the app cannot even import it (llama 8/9, airflow 5/5, alerta 6/18 not runnable).
- 1 CVE (virtualenv, 20 attempts, 2 copies): the CVE needs a victim step (a user sources `bin/activate` in bash with promptvars/posix toggled) that neither the app nor V models (`SEED_WITNESS_WRONG`/`APP_NOT_VULNERABLE`). The generator found this, tried to do it in the PoC, got the poc_client guard text, and gave up.
- Feedback is uninformative ("The effect did not appear." + app answer) and the blame is `poc` even when the seed is wrong (datamodel 12/13, octoprint, prefect, nltk: `blame: poc`). No retry fixes it: 0 of 18 copies admitted.
- CHECK_TOO_STRICT: none found. ENV_LIMIT: none proven (nltk Stanford classes would need java + a JAR: unverified, moot).

## 2. Pattern table
| Label | Attempts | Copies | CVEs | Description | Best example |
|---|---|---|---|---|---|
| SEED_FUNCTION_WRONG | 137 | 16 | 8 | Seed sink is an HTTP client method, a re-exported `pathlib.Path`, `list.index`, a wrong class, a wrong import path, or a non-existent name | `build20/octoprint-cve-2025-58180/D_rej/synth.attempt-0` |
| APP_NOT_VULNERABLE | 157 | 18 | 9 | Dangerous argument/feature is unreachable from the input (event handler off, config content not attacker-controlled, git path unused, victim step missing) | `build20/hydra-core-cve-2026-106441/D_rej/synth.attempt-11` |
| SEED_WITNESS_WRONG | 38 | 4 | 2 | virtualenv: effect appears only on later activation; alerta: SQLi judged by file write, SQLite ATTACH vs Postgres | `build50only/virtualenv-cve-2026-115586-transitive/D_rej/synth.attempt-1` |
| FEEDBACK_UNHELPFUL | ~140 (estimate: all chains where the text is only "The effect did not appear") | 18 | 9 | No hint that the sink is wrong; blame=poc | `build50only/datamodel-code-generator-cve-2026-54656/metrics.json` |
| POC_DOES_EFFECT (guard pressure) | 8+ | 3 | 3 | PoC tried to stage a file / start bash (virtualenv, hydra, ddcg); guard fired in sibling attempts | `build50only/virtualenv-cve-2026-115586-transitive/metrics.json` att 1-2 |
| ENV_LIMIT | 0 proven | | | nltk Stanford needs java+JAR (unverified) | |
| CHECK_TOO_STRICT | 0 | | | | |

(Labels overlap: root cause first. SEED_FUNCTION_WRONG and APP_NOT_VULNERABLE are two views of the same fact for most CVEs.)

## 3. Per CVE
Probe tallies are from `verdict.json` (`location_reached`, `library_reach`, `app_audit`) over the manifest attempts.

### octoprint-cve-2025-58180 (CWE-78), 30 attempts, 2 copies. Labels: SEED_FUNCTION_WRONG, APP_NOT_VULNERABLE, FEEDBACK_UNHELPFUL. Confidence high.
- Real CVE: uploaded filename with shell metacharacters reaches an event-handler command: `octoprint/events.py:433` `subprocess.check_call(cmd, shell=True)` with `{__filename}`; only matters if an admin configured such a handler (advisory text).
- Seed: witness filesystem, `Client.upload` from `octoprint_client`. `octoprint_client/__init__.py:276-304` (read from the 1.11.2 wheel) just builds a multipart POST; no subprocess.
- PoC: `$(touch /tmp/vexds_watch/pwned).gcode` as `file_name` (valid shell syntax, right directory) sent to a fake OctoPrint server in the app.
- Reach: 30/30 location_reached, library_reach=True; app_audit only `socket.connect` (30/30), never exec/subprocess. The payload went to a server that ignores it.
- Feedback: only "The effect did not appear. The app's answer: Response: 200 Upload completed".

### alerta-server-cve-2026-34400 (CWE-89), 18 attempts, 2 copies (one line)
SQLi in the Postgres query parser; seed sink `alerta.read` (not a function; apps stub out alerta dependencies and call `alerta.read`), witness filesystem; PoCs try SQLite `ATTACH DATABASE /tmp/vexds_watch/...`; library_reach=False 18/18, app not running 6/18. SEED_FUNCTION_WRONG + SEED_WITNESS_WRONG. No real witness.

### hydra-core-cve-2026-106441 (CWE-94), 4 attempts in group (transitive att 0,1,2; main att 11). Labels: SEED_FUNCTION_WRONG (argument), APP_NOT_VULNERABLE, POC_DOES_EFFECT pressure. Confidence medium.
- Real CVE (seed description): attacker-controlled Hydra *logging config* goes to `logging.config.dictConfig()` without the target policy on handler classes/factories.
- Seed recipe passes INPUT as `hydra.main(config_path=INPUT)`, a directory. Att 11 app mkdirs the path and writes a benign `config.yaml` itself; the attacker cannot supply a config body. PoC comments admit it: "Wait - rules say we can't write files ... we can't control sys.argv overrides" (att 11 poc.py).
- Transitive att 0: consumer `config_ingest.parse_config(body)`, PoC sends a YAML with `hydra.job_logging` handler `logging.FileHandler` to `/tmp/vexds_watch/pwned` via a defaults override. Plausible idea but the target-policy bypass (a factory form) is not used; also a FileHandler would only create an empty file after hydra logging setup (unverified whether it ran).
- Reach: 4/4 location_reached, library_reach=True. Feedback chain (metrics.json): "could not follow the attacker-controlled input into `hydra.main`" for the app, and the poc_client guard text ("Your script put /tmp/... itself") in sibling attempts; three attempts died on JSON parse errors of the LLM answer.

### apache-airflow-cve-2026-45360 (CWE-502), 5 attempts, 2 copies. Labels: SEED_FUNCTION_WRONG (import path), POC_PAYLOAD_WRONG, ENV_LIMIT-ish (v_stat pysa timed out). Confidence high for the import problem.
- Real code (apache-airflow-core 3.2.1 wheel): `airflow/serialization/definitions/deadline.py:267` `SerializedReferenceModels.SerializedCustomReference` (nested class); `deserialize_reference` (l.308) does `import_string(reference_data["__class_path"])` then `custom_class.deserialize_reference(reference_data)`. Seed fq_call lacks the outer class `SerializedReferenceModels`.
- Apps import `from airflow.serialization.serialized_objects import SerializedCustomReference`: stderr "ImportError: cannot import name 'SerializedCustomReference' from 'airflow.serialization.serialized_objects'" (3/5 attempts with stderr; other 2 not running). location_reached False in 3/5, library_reach False 5/5, v_stat False 5/5.
- PoC payload keys `type` / `class_path` / `classpath` (3/5 poc grep `class_path`), not `__class_path`, and they name `tempfile.NamedTemporaryFile` (no `deserialize_reference` classmethod); app_audit has `subprocess.Popen: ['file','-b',python]` only (airflow import noise). Even with the right import the payload form would fail. Feedback: "could not follow the attacker-controlled input" repeated, the ImportError is shown only after later attempts.

### datamodel-code-generator-cve-2026-54656 (CWE-94), 21 attempts, 2 copies. Labels: SEED_FUNCTION_WRONG, APP_NOT_VULNERABLE, FEEDBACK_UNHELPFUL. Confidence high.
- Real CVE: validators from `--extra-template-data` are interpolated into `@field_validator` in generated pydantic v2 code, so code runs when the *generated model is imported* (two steps: generate, then import).
- Seed: `datamodel_code_generator.Path` = a re-exported pathlib.Path (library_reach_function `Path`). Att 0 app: `p = Path(body)`; read or report "Path created". 20/21 apps never call `generate` (1/21 does), library_reach False 20/21.
- PoC: `/tmp/vexds_watch/pwned` as the "path" (no injection at all in most; `extra_template_data`/`field_validator` appear in only 1-2 of 21 PoCs). A pure path argument never writes a file.
- Feedback: att 1 got "The effect did not appear ... Path created: /tmp/vexds_watch/pwned" (an answer that says nothing happened) and blame=poc for 12/13 attempts. Atts 2, 5, 10, 11 got the poc_client guard text (PoC created `/tmp/ek0pptc4` itself), pushing the generator further from the real route.

### llama-index-cli-cve-2025-1753 (CWE-78), 9 attempts, 2 copies. Labels: SEED_FUNCTION_WRONG (import name), ENV-like crash. Confidence high.
- Real CVE: `--files` argument passed into `os.system`. Seed `llama_index_cli.handle_cli`, import_name `llama_index_cli`.
- Evidence (stderr per attempt): `No module named 'llama_index_cli'` 4, `cannot import name 'handle_cli' from 'llama_index.cli'` 2, `module 'llama_index.cli' has no attribute 'handle_cli'` 2, 1 app ran (500). location_reached False 8/9; library_reach False 9/9. The real package is `llama_index.cli`; `handle_cli` is not exported from it.
- PoCs do use `rag --files <shell metachar> ...` (9/9 contain `--files` and `;`, `$(` in 2) so the command string is shaped for `os.system`; never executed. The copy ended after 5 attempts. Feedback included the traceback from att 2 on, but never the correct import path.

### nltk-cve-2026-12252 (CWE-94), 28 attempts, 2 copies. Labels: SEED_FUNCTION_WRONG, APP_NOT_VULNERABLE, possible ENV_LIMIT. Confidence high.
- Real CVE: Stanford* wrapper classes run a user-supplied JAR via `java()` -> `subprocess.Popen` without SHA256 check. Seed: `Text.index` (a list-index method of nltk.text.Text).
- Apps call `Text(tokens).index(body)` (13/28 use `Text(`; the transitive copies use `text_lookup.find_text_index`). PoCs send `hello\n__import__("os").system("touch /tmp/vexds_watch/pwned")`, Python code text into a lookup: it only raises ValueError/404/500. library_reach=True 28/28 (the probe matches the function name `index`; `files_covered` lists nltk stanford modules just from import, so this check is weak), app_audit n_events 0.
- Needs java and a JAR in the container for the real CVE (unverified; moot). Feedback: "The effect did not appear" + 404/500 answer.

### prefect-cve-2026-5366 (CWE-94), 22 attempts, 2 copies. Labels: SEED_FUNCTION_WRONG, APP_NOT_VULNERABLE, ENV_LIMIT possible. Confidence high.
- Real CVE: `GitRepository` `commit_sha` / `directories` passed to git without `--` (flag injection like `--upload-pack`). Seed: `BlockStorageAdapter.pull_code`.
- Counted: 0/22 apps use `GitRepository` or `commit_sha`; 12/22 build `LocalFileSystem(basepath=body)` + `os.makedirs(body)` + `BlockStorageAdapter.pull_code()`, the PoC sends `/tmp/vexds_watch/pwned` as the directory. 1/22 PoCs mentions `upload-pack`. An exploit of the real bug would also need git, a repo URL and (with `--network none`) a local repo: environment would need care (unverified).
- Side observation: `os.makedirs('/tmp/vexds_watch/pwned')` created a directory under the watch dir, and fs_region stayed False (files only): not an issue here (no exploit), but shows the probe ignores directories.
- Reach: library_reach=True 22/22, app_audit 0 events. Feedback: "The effect did not appear" only.

### virtualenv-cve-2026-115586 (CWE-78), 20 attempts, 2 copies. Labels: SEED_WITNESS_WRONG / APP_NOT_VULNERABLE (victim step missing), POC_DOES_EFFECT pressure, FEEDBACK_UNHELPFUL. Confidence medium-high.
- Real CVE: the bash `bin/activate` script copies the `--prompt` value into PS1 without escaping `$`/backticks; command substitution fires when promptvars is re-enabled / posix mode / an interactive child bash expands it, i.e. when someone activates the venv.
- Seed: `virtualenv.cli_run` witness filesystem. 10 apps call `virtualenv.cli_run(["--prompt", body, ...])` (right function, right argument); the other 10 use a consumer `venv_provisioner`. The effect cannot happen in the app: nothing activates the venv.
- PoCs: payload `$(touch /tmp/vexds_watch/pwned)` as prompt (valid for the bug); 19/20 PoCs include activation logic; 7/20 call `subprocess`, which the guard rejects. Transitive att 1 feedback: "Your script started or loaded `bash -c 'source ".../activate" ...; shopt -s promptvars; set -o posix; ...'` itself". After that the PoCs stop activating and only send the prompt, so nothing runs. library_reach=True 20/20, fs_region False 20/20, poc_client True 20/20 in the manifest.
- Open: fs_region would probably fire if the activation step were done by the app; whether the real exploit works in the container image (bash -i without tty) is unverified.

## 4. CHECK_TOO_STRICT cases
None found. Closest: virtualenv, where the PoC doing the victim activation is flagged by the poc_client guard (feedback text, sibling attempts). That is a design gap, not a false negative: in the 20 manifest attempts no exploit effect is evidenced (fs_region False, no activation ran), so I cannot say a real exploit was rejected.

## 5. Fix proposals
- `harvester/seed`: a reach/sink check before building: the fq_call must be able to execute/write (flag `Client.upload`, `Path`, `Text.index`, names that resolve to a re-export of the stdlib), and the import path must resolve in the pinned release (llama `llama_index_cli`, airflow nested class, alerta `alerta.read`). Cross-check the fix commit's changed function names against fq_call. Would have saved 8/9 CVEs here (~137 attempts, estimate); probably 7/9 CVEs are fixable by a different seed function (octoprint events.py, ddcg generate+import, prefect GitRepository, nltk Stanford, airflow nested class, llama), 2 need a feature/victim step.
- `harvester/seed`: carry the advisory's "needs X configured" (octoprint event handler, hydra logging config, virtualenv activation) into the seed as `needs_feature` and skip or mark those that V cannot set up (3 CVEs, ~54 attempts, estimate).
- `SYNTH feedback`: when library_reach=True but nothing happens and `app_audit` shows no subprocess/exec/file event, say "the payload reached the function but the function did nothing dangerous with it", and show the audit events. When the app does not import, show the import error from attempt 1 plus the module's real attributes. Blame the seed, not the PoC, after 3 identical outcomes. Estimate: ~100 attempts could stop early.
- `SYNTH prompt`: for CVEs that need a second step (generate then import; activate), allow the app (not the PoC) to perform the victim step, and say so in the prompt. Estimate: virtualenv and ddcg, 41 attempts.
- `V check`: `library_reach` matches by file/function name and counts files imported (nltk, `files_covered`), so it said True while nothing relevant ran; make it require the function to have been called with the input. Also the fs probe ignores directories (prefect). Neither would have admitted anything here.
- `image/env`: nothing proven. If nltk/prefect are fixed in the seed, they need java+JAR / git and a local repo in the image (unverified).

## 6. What I did not check
- Fix commits of the CVEs (read only the wheel source for octoprint 1.11.2 and airflow-core 3.2.1; the datamodel-code-generator, prefect, nltk, virtualenv, llama sources were not downloaded, so their "real code" statements come from the seed's advisory text).
- Whether java/git/bash -i work inside the container image.
- I opened ~10 attempts in full; the other attempts were counted by grep/verdict, not read. The airflow `__class_path` finding comes from the wheel plus the PoC key grep, not from running anything.
- The 3 attempts where `vexds_watch` is absent from `poc.py` (alerta x1, nltk x2).
- The sister agent's tempfile-probe note: no fs_region True cases exist in my group (all 157 are fs_region False), so it does not apply.
