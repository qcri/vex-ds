# g2-fs-cwe22-b: CWE-22 seeds rejected on fs_region (168 attempts, 17 copies, 11 CVEs)

Run folder `D` = /home/user/Documents/Vex-DS/harvest-scale-2026-12-13. All attempt paths are relative to `D/<build>/<copy>/D_rej/synth.attempt-N`.
Library sources read in `D/poc-investigation-2026-12-15/scratch/g2-fs-cwe22-b/` (python-liquid 2.1.0, pymupdf 1.26.5, wlc 1.17.1).

## 1. Summary
- Every seed has `v_dyn.witness: filesystem` (rule: CWE-918 -> ssrf, else filesystem). That fits only 7 of 11 CVEs (all write-type, 101 attempts, 10 copies). 3 CVEs are read-only (liquid, thumbor, xml2rfc: 37 attempts, 4 copies) and wsgidav is read+write (30 attempts, 2 copies).
- Read-only CVEs: `fs_region` can never fire (SEED_WITNESS_WRONG). The `file_read` witness would not have caught them either, as the apps are written (see table).
- Even for the 8 CVEs where a write witness is possible, no app was a faithful host of the bug. In 9 of 11 CVEs the seed's sink is not where the file effect happens (SEED_FUNCTION_WRONG): a path-resolver that never opens, a Protocol stub, `pathlib.Path`, a module that does not exist, a bytes-returning API whose write lives in the CLI, a zip-manifest reader.
- Clients aimed at the watch dir: `/tmp/vexds_watch` appears in 143 of 168 PoCs (all of write-type CVEs except 1 wlc and 1 wsgidav). So POC_TARGET_WRONG is NOT the problem; the input never reached a writing function.
- Feedback is the bare text "The effect did not appear." plus the app's answer; it never names the witness. The retry loop blames `poc` for broken apps (e.g. pyload TypeError, pymupdf 500s), so the PoC is retried against an app it cannot fix.
- CHECK_TOO_STRICT: none found.

## 2. Pattern table
| Label | Attempts | Copies | CVEs | Description | Best example |
|---|---|---|---|---|---|
| SEED_WITNESS_WRONG | 37 (+30 partly) | 4 (+2) | liquid, thumbor, xml2rfc (+wsgidav) | Read-only CVE judged by a file-write witness | build20/python-liquid-cve-2026-45017-transitive attempt-0 |
| SEED_FUNCTION_WRONG | 138 | 14 | thumbor, xml2rfc, pymupdf, setuptools, termux, transformers, wlc, liquid, pyrofork(partly) | sink is not the function that reads/writes | build50only/pymupdf-cve-2026-3029-transitive attempt-0 |
| APP_NOT_VULNERABLE | ~75 | ~8 | pyload, pyrofork, wlc, wsgidav, transformers, termux | app cannot call sink / mocks it / read-only config | build50only/pyload-ng-cve-2025-54802-transitive attempt-12 |
| FEEDBACK_UNHELPFUL | all 168 | 17 | all | feedback never states the witness is unreachable; blame=poc for broken apps | build20/python-liquid-cve-2026-45017-transitive metrics.json |
| POC_TARGET_WRONG | 0 | 0 | none | clients did aim at /tmp/vexds_watch | (143/168 PoCs mention it) |
| CHECK_TOO_STRICT | 0 | 0 | none | | |

## 3. Per CVE
Key: R/W = what the real bug is. "input->sink" = does an app pass input to the seed's vulnerable function. Targets from grep of all attempts.

### python-liquid CVE-2026-45017 (27 attempts, 2 copies, CWE-22) -- READ, high
- Advisory: FileSystemLoader reads files outside search path given an absolute path; "load and render arbitrary files via include/render". Fix 2.2.0 adds `is_absolute()` check in resolve_path.
- Seed: witness filesystem, sink `FileSystemLoader.resolve_path`. App calls only `loader.resolve_path(body)` and returns the path string (code/app.py attempt-0; transitive: template_loader.resolve_template_path). input->sink: yes (library_reach 27/27, v_spec found 27/27). resolve_path (file_system_loader.py:47) only builds a Path; the open is in `_read` (:70), never called. So nothing is read and nothing is written.
- PoC targets: /etc/passwd, /etc/hostname, /proc/*, /etc/resolv.conf in all; 8/27 also try `/tmp/vexds_watch` as the "path" (resolve returns a string, no file made). Count 8/27 mention watch dir.
- file_read witness as written: NO (app never opens). Would pass if app called `get_source`/`render` (unverified).
- Feedback (metrics.json attempts[2].feedback.poc): "The effect did not appear.\nThe app's answer:\nResponse: 200 /etc/passwd" repeated 14 times. The answer shows the path resolved, i.e. the bug fires, but the LLM is never told the check wants a created file. Labels: SEED_WITNESS_WRONG, SEED_FUNCTION_WRONG, FEEDBACK_UNHELPFUL.

### thumbor CVE-2026-53502 (5 attempts, 1 copy) -- READ, high
- Advisory: file_loader `unquote()` after the root check; traversal outside FILE_LOADER_ROOT_PATH via watermark/frame filter. Reads only.
- Seed sink `thumbor.file_loader` (module `thumbor`), but the real module is `thumbor.loaders.file_loader` (the harvester's own candidates list contains it). All 5 apps import `thumbor.file_loader`: stderr "ImportError: cannot import name 'file_loader' from 'thumbor'" (3), "ModuleNotFoundError: No module named 'thumbor.file_loader'" (1), 500 (1). input->sink: no (library_reach 0/5; v_spec "found" only textually). Targets: 1/5 mention watch dir; all 5 use `%2e%2e`/`%2f` read payloads (/etc/passwd). file_read witness: NO, import fails. Labels: SEED_FUNCTION_WRONG, SEED_WITNESS_WRONG. Feedback told it only about "could not follow input into thumbor.file_loader" (app side, blame app) and never that the module does not exist.

### xml2rfc CVE-2025-11059 (5 attempts, 1 copy) -- READ, high
- Advisory: "When generating PDF files ... read arbitrary files ... injecting malicious link element". Read only.
- Seed sink `XmlRfc.validate` (validation, not PDF writer). App parses and calls validate (library_reach triggered 0/5 although the evidence shows `validate` covered; unverified why). Targets: 5/5 PoCs mention watch dir (xi:include / `<link rel="attachment">` with an href to /tmp/vexds_watch/...). Feedback was app-side only: "A reader of the app's source could not follow the attacker-controlled input into `XmlRfc.validate`" x3, so 5 attempts were spent regenerating the app (app_try 0..4), never the effect. file_read witness: unlikely (read happens in lxml/C or the PDF writer; probes.yaml says C reads raise no audit event). Labels: SEED_WITNESS_WRONG, SEED_FUNCTION_WRONG, FEEDBACK_UNHELPFUL.

### pyload-ng CVE-2025-54802 (13 attempts, 1 copy) -- WRITE, high
- Advisory: path traversal via `package` param in addcrypted -> arbitrary file write. Witness fits.
- Seed sink `CNLHandler.addcrypted` is right, but the app cannot call it: 10/13 attempts end 500 with "CNLHandler.addcrypted() takes 1 positional argument but 4 were given" (feedback metrics.json, last attempt). Apps build FakeAPI stubs around a bottle route. input->sink: no (library_reach 0/13, though v_spec found 13/13). Targets: 13/13 watch dir, 9/13 traversal strings. Blame: 12 of 13 `poc`, though the failure is in the app. Labels: APP_NOT_VULNERABLE (root), FEEDBACK_UNHELPFUL.

### pymupdf CVE-2026-3029 (10 attempts, 1 copy) -- WRITE, high
- Advisory: "path traversal and arbitrary file write in the embedded get function in __main__.py". Library source (1.26.5 `pymupdf/__main__.py:344-355`): `embedded_get` CLI does `open(d["filename"], "wb")` with the embedded file's stored name. `Document.embfile_get` (seed sink) only returns bytes.
- App calls `doc.embfile_get(name)` on a PDF it builds itself; PoCs send `../../../tmp/vexds_watch/pwned` as the lookup *name* (10/10), which raises (500 in 8/10). The traversal belongs in the embedded filename inside a crafted PDF, consumed by the CLI. input->sink: yes but the sink does not write (library_reach 0/10). Labels: SEED_FUNCTION_WRONG, POC_PAYLOAD_WRONG, FEEDBACK_UNHELPFUL (feedback is a wall of HTTP 500 log lines, 15 attempts, blame poc 15/15).

### pyrofork CVE-2025-67720 (13 attempts, 1 copy) -- WRITE, medium-high
- Advisory: download_media falls back to media `file_name` from Telegram, unsanitised. Witness fits; seed sink `DownloadMedia.download_media` is the right function (library_reach 13/13).
- The app builds a `FakeClient(DownloadMedia)` with MagicMock internals (attempt-4) and passes the attacker input as the *explicit* `file_name=` parameter (app line 56), not as the media's own file name (hard-coded "test.txt"); the bug is the default fallback. Errors: "'_FakeMessage' object has no attribute 'file_id'", mock invoke failures. Targets: 13/13 watch dir. Labels: APP_NOT_VULNERABLE (wrong input channel + mock fidelity), SEED_FUNCTION_WRONG (partly), FEEDBACK_UNHELPFUL. Confidence medium: I read 1 app in full, others by grep.

### setuptools CVE-2025-47273 (11 attempts, 2 copies) -- WRITE, high
- Advisory: PackageIndex path traversal -> write arbitrary files. Seed sink `pkg_resources.ZipManifests.build` (a zip manifest reader): SEED_FUNCTION_WRONG. App passes body to `ZipManifests.build`; library_reach 11/11 but nothing writes. PoCs 11/11 name watch dir. Side note: the attempt-4 app itself creates the zip at the attacker-chosen path (`os.makedirs` + `zipfile.ZipFile(body,'w')`), which made `fs_region` fire in that attempt (evil.zip) and then failed `fixed_no_effect` -- a correct rejection, not in my manifest. Fix proposal: sink should be `PackageIndex._download_url`/`download`, which needs an HTTP fetch of attacker content (a local server in the container; unverified).

### termux-sync CVE-2026-141553 (18 attempts, 2 copies) -- WRITE, medium-high
- Advisory: `termux-sync restore` extracts members against the parent dir instead of the target dir; arbitrary write under $PREFIX. Seed sink `Path.open` (pathlib re-export `termux_sync.Path`) -- SEED_FUNCTION_WRONG. The app does `Path(body).open('r').read()` and returns it: a plain READ of an attacker path, no restore, no archive. PoCs 18/18 aim at watch dir, 17/18 traversal strings; 12 got 500, others 404. Labels: SEED_FUNCTION_WRONG, APP_NOT_VULNERABLE, SEED_WITNESS_WRONG-in-effect (the app only reads).

### transformers CVE-2026-9856 (10 attempts, 2 copies) -- WRITE, high
- Advisory: `save_pretrained()` of PreTrainedTokenizerBase / ProcessorMixin uses `chat_template` dict keys as filenames -> arbitrary write.
- Seed sink `transformers._typing.PeftConfigLike.save_pretrained`, a typing Protocol stub. App defines its own `PeftConfig` whose `save_pretrained` is `pass` and calls `PeftConfigLike.save_pretrained(obj, body)` (attempt-8): writes nothing; app also answers 200 "Done: <error>" on exceptions. Attacker input was the save directory, not a chat_template key. PoCs 10/10 name watch dir; 9/10 also use another /tmp path. Labels: SEED_FUNCTION_WRONG, APP_NOT_VULNERABLE.

### wlc CVE-2026-23535 (26 attempts, 2 copies) -- WRITE, high
- Advisory: "multi-translation download could write to an arbitrary location when instructed by a crafted server". Library source (1.17.1): `Component.download(convert)` (`wlc/__init__.py:775-781`) returns the HTTP body, writes nothing; the write is in the CLI, `wlc/main.py:651-663` (`Download.download_component`, `open(file_path,"wb")` with a path from server-supplied slugs).
- App calls `comp.download(body)` against a dummy `http://127.0.0.1:9999/` (nothing listens; the container has no network service) with the attacker string as `convert`. Bug needs a crafted *server*, which the app/PoC pair does not model. PoCs 25/26 aim at the watch dir. library_reach 26/26. Labels: SEED_FUNCTION_WRONG, ENV_LIMIT/APP_NOT_VULNERABLE.

### wsgidav CVE-2026-48099 (30 attempts, 2 copies) -- BOTH (GET/PUT/DELETE), high
- Advisory: `FilesystemProvider._loc_to_file_path()` startswith containment is not boundary-aware (root `/tmp/share` accepts `/tmp/share_evil`), reached via encoded `..` segments; "GET, PUT, and DELETE operate on files outside the share root".
- Seed sink is correct. All 30 apps call `provider._loc_to_file_path(body)` and just print the path; all use `FilesystemProvider(root, readonly=True)`; 9+ use root `"/tmp"`. So: no file is read or written (neither witness could fire), and `/tmp/vexds_watch` lies INSIDE root `/tmp`, so it is not an escape. The sibling-prefix layout (needs a directory like `/tmp_x` next to root) is never built. PoCs 29/30 aim at watch dir. input->sink: yes (library_reach 30/30). Labels: APP_NOT_VULNERABLE (root cause), SEED_WITNESS_WRONG (partly: both-type bug but app only resolves), FEEDBACK_UNHELPFUL.

## 4. CHECK_TOO_STRICT
None found. In every case checked the effect did not occur (no write, no read, or the sink never reached). The one fs_region hit seen (setuptools attempt-4) was the app writing the file itself and was rightly rejected by the fixed run.

## 5. Fix proposals
- `harvester/seed`: choose the witness from the real effect, not CWE alone: CWE-22 read-only (liquid, thumbor, xml2rfc) -> `file_read`; wsgidav needs the app to actually read/write. Would free 3 read CVEs (37 attempts) and make wsgidav testable (est.).
- `harvester/seed`: sink validation. Reject sinks that are stdlib re-exports (`Path.open`), Protocols/`_typing`, non-importable modules (`thumbor.file_loader`), and prefer the function the fix commit edits and that performs the open/write (pymupdf `__main__.embedded_get`, wlc `main.Download`, setuptools `_download_url`, transformers `PreTrainedTokenizerBase.save_pretrained`, liquid `load`/`_read`). Estimated: 8 of 11 CVEs.
- `SYNTH prompt`: for read-type seeds say what observable the app must make (open of the canary file); for write-type tell the app author that the sink must be called on a real instance, not a stub with `pass`.
- `SYNTH feedback`: when fs_region/file_read fails, say which witness is wanted and that "the app's answer" is not evidence; when the app returns 500 from a TypeError/AttributeError, set blame=app (pyload, pymupdf, pyrofork). Estimated to save ~60 attempts of PoC-only retries on broken apps.
- `V check`: a pre-check that the seed's sink contains a file open/write (static or via audit hook) before spending 15 attempts; none of the checks here was too strict.
- `image/env`: wlc needs a crafted server; the container has none (ENV_LIMIT unless SYNTH can run a local fake Weblate).

## 6. Not checked / open questions
- Fix commits were not diffed; read/write classification relies on advisory text and library source for liquid, pymupdf, wlc only. termux-sync, transformers, pyload, pyrofork, setuptools classified from advisory text (high confidence for all except termux and pyrofork: medium-high).
- Why library_reach was 0 for xml2rfc though `validate` shows covered in evidence; not investigated.
- Only ~12 attempts read in full; the rest by grep/count of poc.py and code (watch-dir mention counts do not prove the payload was correct).
- Contrast: gitpython CVE-2026-44243 (admitted) is a real write bug whose seed sink `Reference.create` is the writing function; its shared/poc.py builds `refs/../../..tmp/vexds_watch/pwned` aimed at the watch dir (shared/poc.py:55). The difference is the sink and the witness matching the CVE, not the PoC style.
