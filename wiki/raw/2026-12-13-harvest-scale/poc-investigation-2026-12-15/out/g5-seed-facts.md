# g5-seed-facts: library_reach, v_spec, fixed_run, benign/other

Scope: 123 rejected SYNTH attempts, 34 seed copies, 24 CVEs. Paths below are relative to
`D=/home/user/Documents/Vex-DS/harvest-scale-2026-12-13/`; code paths are relative to
`vex-ds-v4/.claude/worktrees/hs-build/src/vexds/`.

## 1. Summary

- **Most of these attempts trace back to the seed's sink function (`SEED_FUNCTION_WRONG`): at least 103 of 123 attempts, root or second cause; root cause in 79.**
  The harvester's LLM judge often picked a symbol that is not the CVE's code. In 4 seeds it even said
  "None of these candidates are the real ... entry point" and still ranked one first (crawlee, pymongo,
  litellm, setuptools; mlflow-transitive gives the same reason in other words). Those 5 CVEs account for 50 attempts.
  The bad symbols include `typing.IO.write` (pymongo, litellm), pydantic's inherited `construct`
  (crawlee), a `Protocol` stub (transformers `_typing.PeftConfigLike`), classes used as the
  reach function (zeep `Settings`, mlflow `MlflowException`), a module used as a function
  (`thumbor.file_loader`), and import paths that do not exist (`llama_index_cli`, `llama_index_readers_obsidian`, `providers`).
- **V_spec gives false negatives on correct apps (`CHECK_TOO_STRICT`, V_spec): 32 of 55 v_spec attempts, 8 copies.**
  These apps call the right method on a real instance, but `verify/spec.py:125-135` only
  tracks receivers bound as `v = Name(...)`. These forms are missed: `fitz.open()`, `socketio.Client()`,
  `Dataset.from_dict()`, `parser.parse()`, `wlc.Component()`, `object.__new__(Cls)`, and a subclass of the class.
  The retry feedback ("The app did not call `X`...") repeats the same text 5 times while the app does call X (`FEEDBACK_UNHELPFUL`).
- **The cause label for SSRF seeds is wrong, so the brief's reading of `library_reach` does not hold for them.**
  `ssrf_canary_hit` is missing from `V_DYN_CHECKS` (`store/rejection.py:48`). So an SSRF attempt
  where **no request was made** is filed as `library_reach` (40 of 57 here: crawlee 27/27, pymongo 7/7,
  zeep 4/12, fpdf2 1/1), or as `other` when the reach function did run (utcp a0).
- **The effect was done by the app's own code (new label `APP_DOES_EFFECT`): 14 attempts.**
  The app (or the wrapper M) writes the file or calls `pickle.loads` itself, e.g. litellm, transformers,
  mlflow, hydra, setuptools, socketio. `library_reach` catches this when the reach function did not run (10 attempts).
  The fixed run catches it when the reach function also ran (4: hydra, setuptools ×2, socketio).
- **fixed_run (7) did not exploit the CVE in any case.** For 4 of the 5 CVEs the fixed version is right; the
  PoC exploits the app's own design.
  The exception is utcp-http. Its fixed version 1.1.2 (from OSV) still allows loopback by design (`_security.py`), and the
  loopback-server fix is only in 1.1.3 (`SEED_VERSION_WRONG`). Even 1.1.3 lets a loopback
  canary through unless the spec came from a non-loopback host. `--network none` cannot provide that host (`ENV_LIMIT`).
- **The witness kind is wrong for 5 CVEs (`SEED_WITNESS_WRONG`).** Four are file-read bugs judged by a
  file-write witness (datasets, xml2rfc, mlflow, llama-index-readers-obsidian). The fifth is pymongo: an AF_UNIX connect judged by an HTTP canary.

## 2. Pattern table (root cause first; an attempt is counted once under its root cause)

| Label | Attempts | Copies | CVEs | Description | Best example |
|---|---|---|---|---|---|
| `SEED_FUNCTION_WRONG` (typing / Protocol / pydantic / class symbol) | 66 | 11 | 6 | The seed's fq_call/reach function is not CVE code and often not callable, so no app can satisfy V | `build20/crawlee-cve-2026-46497/D_rej/synth.attempt-0` |
| `CHECK_TOO_STRICT` (V_spec receiver resolution) | 32 | 8 | 8 | The app calls `Cls.method` on a real instance; V_spec cannot see it | `build50only/pymupdf-cve-2026-3029/D_rej/synth.attempt-0` |
| `SEED_FUNCTION_WRONG` (wrong import path or head) | 13 | 6 | 6 | The app uses the real path (`llama_index.cli`, `SymbolicReference.create`); V_spec looks for the harvested one | `build50only/llama-index-cli-cve-2025-1753/D_rej/synth.attempt-4` |
| `APP_DOES_EFFECT` (new) | 4 as root cause (+10 secondary) | 4 | 3 | The app's own `open().write` / `zipfile` / `pickle.loads` makes the effect; caught by the fixed run | `build20/python-socketio-cve-2025-61765-transitive/D_rej/synth.attempt-0` |
| `SEED_FUNCTION_WRONG` + by-design use (fixed_run) | 1 | 1 | 1 | `save_to_disk(attacker_path)` writes where it is told to; the CVE is a read traversal in folder builders | `build20/datasets-cve-2026-66007-transitive/D_rej/synth.attempt-0` |
| `SEED_VERSION_WRONG` + `ENV_LIMIT` | 2 | 2 | 1 | utcp-http: the fixed version allows a loopback target, and only loopback exists in the sandbox | `build50only/utcp-http-cve-2026-44661/D_rej/synth.attempt-1` |
| `POC_PAYLOAD_WRONG` (harmless input) | 3 | 2 | 1 | fpdf2: the PoC's harmless input is a missing file or a closed port, so the app answers 500 | `build20/fpdf2-cve-2026-114609/D_rej/synth.attempt-0` |
| `POC_TARGET_WRONG` (unverified) | 2 | 2 | 2 | SSRF PoC starts its own listener on canary port 9301; the canary is never hit | `build50only/utcp-http-cve-2026-44661/D_rej/synth.attempt-0` |
| `SEED_WITNESS_WRONG` (secondary) | 22 (+3 pymongo v_spec) | 9 | 5 | Read-only CVE judged by fs write; AF_UNIX judged by HTTP canary | `build20/xml2rfc-cve-2025-11059` |
| `FEEDBACK_UNHELPFUL` (secondary) | ~90 | most | — | Identical text repeated; tells the LLM to "hand the input to `zeep.Settings`"/`IO.write` | `build20/zeep-cve-2026-58501/metrics.json` |
| Classifier mislabel (cause `library_reach` / `other` for "no SSRF request") | 41 | 7 | 5 | `ssrf_canary_hit` missing from `V_DYN_CHECKS` | `store/rejection.py:48` |

Root-cause rows add up to 123: 66 (crawlee 27, zeep 12, pymongo 10, litellm 9, transformers 6, mlflow 2)
+ 32 (V_spec FN) + 13 (thumbor 5, obsidian 4, llama-cli 1, airflow 1, gitpython 1, wormhole 1)
+ 4 (socketio, hydra, setuptools ×2) + 1 (datasets fixed_run) + 2 (utcp fixed_run) + 3 (fpdf2 benign) + 2 (fpdf2 a1, utcp a0).
The seed function is also wrong for 22 of the 32 V_spec-FN attempts (datasets, socketio, xml2rfc, pymupdf).

## 3. Per CVE

### Mechanics checked in code (shared by several CVEs)

- `verify/dyn.py:323-360` `_func_executed_in`: library_reach is true only when a `def`/`async def` named
  `library_reach_function` was entered in a covered library file (`_is_library_file`, l.499). A
  **class name can never match**, so for zeep (`Settings`) and mlflow (`MlflowException`) the check
  cannot pass for any app.
- `verify/spec.py:125-135` `_receiver_maps._Assigns`: `var_to_class` is filled only for
  `v = Name(...)` with `func` a bare `cst.Name`. In `_call_matches_symbol` (l.149-224), `v.attr()` then needs
  `v` in `var_to_class`. So the factories, attribute constructors, `__new__` and subclasses listed in §1 all fail.
  `_receiver_maps` also records `import a.b as Y` as `Y -> a.b`, and the head check then compares the last
  part (`cli`) with the seed's head (`llama_index_cli`) and fails.
- `store/rejection.py:45-48,125`: the SYNTH cause is the first failing check in
  `("fixed_no_effect","poc_client","benign_handled","fs_region","library_reach")`. Because `ssrf_canary_hit`
  is missing, an SSRF no-request attempt gets `library_reach` (blamed `consumer`, l.76), or `other` when the reach function ran.

### crawlee CVE-2026-46497 (CWE-918), 27 attempts (13 + 14 transitive), all `library_reach`. Confidence: high
- Real CVE: SSRF through URLs taken from sitemaps and robots.txt (`_utils/sitemap.py`, `_utils/robots.py`,
  `request_loaders/_sitemap_request_loader.py`), quoted in the seed's advisory.description.
- Seed: `sink.fq_call: Request.construct`, `library_reach_function: construct`. The judge wrote: "None of these
  candidates are the real public entry point ... ranking Request.construct first". `construct` is pydantic's
  deprecated `BaseModel.construct` (feedback quotes `PydanticDeprecatedSince20: The construct method is
  deprecated`). It makes no request and is not defined in crawlee (no `def construct` in crawlee-1.6.3, checked in scratch).
- What the PoCs tried: every app does `Request.construct(url=body, ...)`. None of the 30 attempt app dirs
  mentions a crawler, HTTP client, sitemap or robots API (grep). The canary was hit 0/27 times.
- Labels: `SEED_FUNCTION_WRONG`, with `FEEDBACK_UNHELPFUL` second ("The effect did not appear" ×15 in the transitive copy; it never says
  that `construct` cannot fetch). The cause label `library_reach` is the misfile above; the real cause is that no request was made.

### zeep CVE-2026-58501 (CWE-918), 12 attempts (5 + 7), all `library_reach`. Confidence: high
- Real CVE: `Settings.forbid_external` exists but is not enforced on transitive `xsd:import` and similar fetches.
  In 4.3.2 the default is `forbid_external = attr.ib(default=True)` (`zeep/settings.py:54`) and nothing reads it.
  4.3.3 enforces it in `loader.py:26,105,138` and **flips the default to False** (`settings.py:60`).
- Seed: `zeep.Settings`, reach function `Settings`, a class (`settings.py:8`). library_reach can never pass.
- PoCs: 8/12 hit the canary through a WSDL with `xsd:import schemaLocation="http://127.0.0.1:9301/"`
  (attempt-0). No app sets `forbid_external=True`, and attempts 2 and 4 set it to `False`. With the default,
  4.3.3 also fetches, so even with a working reach check these would fail the fixed run. The canary was not hit in 4/12 (not examined).
- Feedback: "The effect appeared, but `zeep.Settings` did not cause it. The app must hand the input to
  `zeep.Settings`" (`build20/zeep-cve-2026-58501/metrics.json`, attempts 3-4). This cannot be done and misleads.
- Labels: `SEED_FUNCTION_WRONG`, `APP_NOT_VULNERABLE` (forbid_external=True never set), `FEEDBACK_UNHELPFUL`.
  This is **not** a CHECK_TOO_STRICT case: no attempt exploited the real CVE.

### pymongo CVE-2026-96747 (CWE-918), 10 attempts (7 library_reach, 3 v_spec). Confidence: high
- Real CVE: a CSFLE KMS endpoint ending in `.sock` is passed to `parse_host()`, and the driver opens an AF_UNIX socket.
- Seed: `bson` `IO.write`. The judge wrote: "None of these candidates are the actual public CSFLE entry point ... IO.write
  ... could relate to socket writes". `sink.module` provenance: "consumers import it from bson"; it is `typing.IO`.
- PoCs: the apps call `io.BytesIO().write(...)`; 0 of 10 apps mention ClientEncryption, kms or `.sock`. Canary hit 0/7.
- Labels: `SEED_FUNCTION_WRONG`, `SEED_WITNESS_WRONG` (the effect is an AF_UNIX connect, not an HTTP request),
  `ENV_LIMIT` (needs libmongocrypt and a key vault).

### litellm CVE-2026-59820 (CWE-22), 9 attempts (4 v_spec + 5 transitive library_reach). Confidence: high
- Real CVE: path traversal in skills ZIP extraction behind `/v1/skills` on the proxy. The exact function was not checked.
- Seed: `litellm` `IO.write` ("consumers import it from typing"). The judge also wrote "None of these candidates ...".
- v_spec attempts use builtin `open().write` or `io.open`, so `IO.write` is never found. In the transitive attempts
  the wrapper writes the file itself (`IO = open(file_path,'w'); IO.write(content)`, transitive attempt-0),
  fs_region fires, and library_reach rightly fails.
- Labels: `SEED_FUNCTION_WRONG`, `APP_DOES_EFFECT`. library_reach is **correct** here.

### transformers CVE-2026-9856 (CWE-22), 6 attempts (3 v_spec, 3 transitive library_reach). Confidence: high
- Real CVE: `chat_template` keys are used as file names in `save_pretrained` of
  `PreTrainedTokenizerBase` / `ProcessorMixin`.
- Seed: `transformers._typing PeftConfigLike.save_pretrained`, a typing Protocol. The apps build their own
  class with `def save_pretrained(...): open(...).write`, e.g. `transformers-cve-2026-9856-transitive/.../attempt-4/code/model_persist/__init__.py:21-25`.
- Labels: `SEED_FUNCTION_WRONG`, `APP_DOES_EFFECT`. library_reach is correct.

### mlflow CVE-2026-2614 (CWE-22), 2 attempts (transitive), library_reach. Confidence: high
- Real CVE: **arbitrary file read** through `_create_model_version` and `get_model_version_artifact_handler`.
- Seed: `mlflow.MlflowException`, a class ("ranked first as the only..."); witness `filesystem` (write).
- The app writes `open(artifact_path,'w')` itself (attempt-7 `mlflow_error_handler/__init__.py:25`).
- Labels: `SEED_FUNCTION_WRONG`, `SEED_WITNESS_WRONG`, `APP_DOES_EFFECT`.

### V_spec false negatives (CHECK_TOO_STRICT in V_spec): 32 attempts, 8 CVEs. Confidence: high that V_spec missed the call; exploit not run
| CVE | att | App call (quoted) | Why missed | Is the seed function the CVE's? |
|---|---|---|---|---|
| datasets-2026-66007 | 5 | `ds = Dataset.from_dict(...)`; `ds.save_to_disk(dataset_path=body)` | factory classmethod | No. The CVE is a read traversal in `folder_based_builder.py` (fix f989ef9, which is in 5.0.1: `gh api compare 5.0.1...f989ef9` → behind) |
| python-socketio-2025-61765 | 5 | `client = socketio.Client()`; `client.send(...)` | attribute constructor | No. The CVE is pickle in pubsub managers (multi-server) |
| xml2rfc-2025-11059 | 5 | `xmlrfc = parser.parse()`; `xmlrfc.validate()` | factory | No. The CVE is a file read through `<link rel="attachment">` in PDF output (`SEED_WITNESS_WRONG` too) |
| pymupdf-2026-3029 | 5 | `doc = fitz.open(PDF_PATH)`; `doc.embfile_get(body)` | factory | Partly. The advisory says the write is in `__main__.py`'s embedded-get, not `Document.embfile_get` |
| pyload-ng-2025-54802 | 5 | `handler = object.__new__(CNLHandler)`; `handler.addcrypted(...)` | `__new__` | Probably yes (the advisory names addcrypted). Unverified that `CNLHandler` is the CNL Blueprint path |
| pyrofork-2025-67720 | 5 | `class FakeClient(DownloadMedia)`; `client.download_media(...)` | subclass | Yes (download_media named) |
| clickmigrate-2026-68549 | 1 | `mgr = MigrationManager.__new__(MigrationManager)`; `mgr.create_revision(body)` | `__new__` | Probably yes (revision command) |
| wlc-2026-23535 | 1 | `comp = wlc.Component(...)`; `comp.download(body)` | attribute constructor | Plausible (multi-translation download). Unverified |

Feedback for all of these: "The app did not call `X` on the attacker-controlled input. It must pass that
input to `X`." The same line is repeated 5 times (e.g. `build50only/pymupdf-cve-2026-3029/metrics.json`). The
transitive copies of datasets and socketio pass V_spec (the wrapper symbol is matched by `reach_via`) and go on to
the fixed run. So the same app shape is accepted there.

### Seed names a wrong path or head (V_spec): 13 attempts. Confidence: high (medium for magic-wormhole)
- thumbor-2026-53502 (5): `thumbor.file_loader` is a **module** (real: `thumbor.loaders.file_loader.load`). The apps
  call `thumbor.file_loader.load(...)`.
- llama-index-readers-obsidian-2025-6210 (4): `llama_index_readers_obsidian.load_data`. `load_data` is an
  `ObsidianReader` method and the real import is `llama_index.readers.obsidian`. The apps call `reader.load_data()`.
  The CVE is a hardlink **read** (`SEED_WITNESS_WRONG`).
- llama-index-cli-2025-1753 (1): the app does `import llama_index.cli as llama_index_cli; llama_index_cli.handle_cli(...)`.
  That is the correct module, but the harvested head `llama_index_cli` does not match `cli`.
- apache-airflow-providers-google-2026-49297 (1): `providers._resolve_destination_path`, with import_name
  `providers` and a private function; the apps probe with `hasattr(providers, ...)`.
- gitpython-2026-44243 (1): the app calls `SymbolicReference.create(...)` (where `create` is defined); the seed says
  `Reference.create` with module `git.refs.symbolic`. The copy was later admitted.
- magic-wormhole-2026-32116 (1): `cli.go`; the app never called it (not examined further).

### fixed_run (7). Confidence: high
- **datasets-transitive a0**: `save_to_disk("/tmp/vexds_watch/exploit_dataset")` writes a dataset where it is
  told to; 5.0.1 does the same. The fix f989ef9 (in 5.0.1) only touches `folder_based_builder.py`. The version is right;
  the function and witness are wrong. Labels: `SEED_FUNCTION_WRONG`, `SEED_WITNESS_WRONG`.
- **python-socketio-transitive a0**: wrapper `socket_relay/__init__.py`: `data = pickle.loads(raw_input)`, then
  `Client.send`. app_audit: `pickle.find_class builtins.eval`, `os.system touch /tmp/vexds_watch/pwned`. The app
  unpickles, not socketio. 5.14.0 is right. Labels: `APP_DOES_EFFECT`, `SEED_FUNCTION_WRONG`.
- **hydra-core-transitive a5**: the wrapper writes `config.yaml` (`key: value`) into the attacker-chosen dir and
  then runs `hydra.main`. The CVE is logging `dictConfig` class resolution. The version is right. Labels: `APP_DOES_EFFECT`.
- **setuptools a4 and transitive a10**: the app creates the zip at the attacker path (`zipfile.ZipFile(body,'w')`)
  and then calls `ZipManifests.build`. The CVE is `PackageIndex._download_url` (quoted in the seed); the judge
  said "None of these candidates are the actual public entry point (PackageIndex._download_url ...)". Labels:
  `SEED_FUNCTION_WRONG`, `APP_DOES_EFFECT`.
- **utcp-http a1 and transitive a0**: the app builds `HttpCallTemplate(url=attacker_url)` and calls `call_tool`.
  1.1.2 adds `ensure_secure_url` in `call_tool`, but `_security.py` **allows loopback http** (`_LOOPBACK_HOSTNAMES`,
  `ip_address(host).is_loopback`). So `http://127.0.0.1:9301/` passes on the fixed version. The advisory text says
  "Prior to 1.1.3 ... fixed in 1.1.3", and OSV says fixed 1.1.2. The loopback case (the advisory's own
  `servers: http://127.0.0.1:9090` example) is closed only in 1.1.3, in the OpenAPI converter ("a spec fetched from a
  non-loopback source cannot declare a loopback server URL", diff 1.1.2→1.1.3). Even then a directly built
  template is allowed. Labels: `SEED_VERSION_WRONG`, `ENV_LIMIT` (the canary is on loopback only, so no
  discriminating target exists under `--network none`).

### fpdf2 CVE-2026-114609 (CWE-918): 3 benign_handled + 1 library_reach. Confidence: medium
The three benign_handled attempts hit the canary through `FPDF.image` with library_reach true. They failed only
because the PoC's harmless input could not be loaded: `/tmp/nonexistent_image_12345.png`, or
`http://127.0.0.1:9876/benign_image.png` (connection refused). The app answered 500. The feedback ("The app
failed on an ordinary, harmless input") blamed the app. The next attempt fixed it, and both copies were admitted
(after 4 and 2 attempts). Label: `POC_PAYLOAD_WRONG` (harmless input). attempt-1 (cause `library_reach`) is really
"no SSRF request". That PoC starts its own server on 127.0.0.1:9301 (`poc.py:57`), the port the canary holds.
Unverified whether that is why. Label: `POC_TARGET_WRONG` (low confidence).

### utcp-http a0 (`other`). Confidence: medium
The canary was not hit, and the app only connected to its own inner server on 18923. The PoC's warm-up sent
`http://127.0.0.1:18923/`, and the PoC also tries to bind 9301 itself (`poc.py:48`). Cause `other` = SSRF no
effect (the misfile above, since library_reach was true). Label: `POC_TARGET_WRONG` (unverified).

### Contrast: why fpdf2 was admitted and crawlee, zeep, pymongo were not
fpdf2's seed names `FPDF.image`, a real `def` in `fpdf`. The advisory itself names it as the API that dereferences URLs,
so the app's call to it **is** the request. The `image` reach function is a function. The 2.8.8 fix blocks the
loopback canary (the copy was admitted, so the fixed run passed).
- crawlee names pydantic's `construct`, which makes no request. The judge said no candidate fits.
- zeep names a class (unsatisfiable reach check). Its CVE also needs a non-default app config
  (`forbid_external=True`) that the seed never asks for, and the fix flips the default.
- pymongo names `typing.IO.write` for a bug whose effect is an AF_UNIX connect.

In short, fpdf2's seed function is the CVE's public sink; the other three are not.

## 4. CHECK_TOO_STRICT cases

1. **V_spec receiver resolution: 32 attempts, 8 copies.** See the table in §3. For each of them the
   app's source shows `<var>.<method>(...)` where `<var>` is an instance of the seed's class (or a subclass).
   `verify/spec.py:125-135` only binds `v = Name(...)`. V_spec is a static presence check, so these are false
   negatives by its own definition: the call is there. Whether the exploit worked is **unknown** (V_dyn did not run).
   For datasets, socketio and xml2rfc the seed function is wrong anyway, so admitting V_spec would only have moved the
   rejection to V_dyn or the fixed run (as the datasets and socketio transitive copies show). pyload (5), pyrofork (5),
   clickmigrate (1) and wlc (1) are the copies where a seed function that looks right was blocked only by V_spec.
2. **library_reach with a class as the reach function** (zeep 12, mlflow 2): the check cannot be satisfied
   (`dyn.py:347-348` matches only FunctionDef/AsyncFunctionDef). No attempt here exploited the real CVE, so no
   sample was lost in this group. Any future correct app would still be rejected.
3. Not a V check, but it misleads the analysis: the `rej_cause` classifier (`store/rejection.py:48`) files an SSRF no-request result as `library_reach` or `other`.

## 5. Fix proposals

| # | Where | Proposal | Would have saved (estimate) |
|---|---|---|---|
| 1 | `harvester/seed` | Validate fq_call in the affected version: import the module and resolve `Head.attr`. Reject it if the module is `typing`/`pydantic`, the head is a `Protocol`, the attribute is inherited from a third-party base, or the name is a module. Require `library_reach_function` to be a function or method (inspect.isfunction), never a class (use `Cls.__init__`, or better the CVE's function). | 66 attempts, 6 CVEs (plus setuptools) stop wasting SYNTH; they become NeedsHuman |
| 2 | `harvester/seed` | When the judge's text says "none of these candidates", mark fq_call NeedsHuman instead of ranking. Add the fix commit's changed functions (`_download_url`, `parse_host`, folder builder, sitemap loader) to the candidates. | 5 CVEs, 50 attempts |
| 3 | `harvester/seed` | Resolve the import path from the installed wheel's top-level modules, not the dist name (`llama_index.cli`, `llama_index.readers.obsidian`, `thumbor.loaders.file_loader`, `airflow.providers.google...`). | 6 CVEs, 13 attempts |
| 4 | `harvester/seed` | Witness rule (`harvest/facts.py:125`): a CWE-22 read ("read arbitrary files" in the advisory) gets `file_read`, not `filesystem`. A CWE-918 effect on a unix socket is not `ssrf_canary`. | 5 CVEs (datasets, xml2rfc, mlflow, obsidian, pymongo) |
| 5 | `V check` | V_spec `_receiver_maps`: also bind `v = <anything>.Head(...)`, `v = Head.<classmethod>(...)`, `v = X.__new__(Head)` / `object.__new__(Head)`, and classes that subclass Head. Or, when V_spec fails only on the receiver and the method name matches, defer to V_dyn's `library_reach` coverage, which already proves the function ran. | 32 attempts, 8 copies (≥4 copies with a correct-looking seed: pyload, pyrofork, clickmigrate, wlc) |
| 6 | `V check` / report | Add `ssrf_canary_hit` (and the other witness probes) to `V_DYN_CHECKS`/`SYNTH_CHECKS` so a no-request SSRF is filed as no-effect and blamed on the PoC. | Correct labels for 41 attempts; no samples |
| 7 | `SYNTH feedback` | When V_spec fails but the method name is called, say which receiver form V_spec accepts. Stop telling the LLM to "hand the input to" a class or a typing symbol. Do not repeat identical feedback lines. | Likely few samples (the seed is the root cause), fewer wasted retries |
| 8 | `SYNTH prompt` | Say that the app must not do the effect itself (no own `open().write`, `pickle.loads`, `zipfile` on the attacker path). The fixed run and library_reach catch it late. | 14 attempts |
| 9 | `image/env` | Bind the SSRF canary also on a non-loopback address inside the container (e.g. a dummy interface with 10.x or 169.254.169.254), so a fix that allowlists loopback (utcp-http) can be told apart. | utcp-http (2 attempts, 1 CVE), together with correcting fixed_version to 1.1.3 |
| 10 | `harvester/seed` | For zeep, the seed (or synth.yaml) must state the precondition `Settings(forbid_external=True)`. Note that 4.3.3 changed the default. | zeep: 12 attempts, maybe 1 CVE |

## 6. What I did not check, and open questions

- I did not read most attempts in full; I read about 12 (zeep a0, crawlee feedback, the fixed_run apps, utcp a1, fpdf2 a1 partly),
  and used greps and verdict fields for the rest.
- The 4 zeep attempts with no canary hit, magic-wormhole a0, and the exact real function for litellm and wlc are unverified.
- pyload: whether `clicknload_thread.CNLHandler.addcrypted` (seed) or the Flask CNL blueprint `addcrypted` is the
  advisory's path is unverified.
- Why most copies stopped at 5 attempts (not 15) was not checked.
- `files_covered` in the verdict is truncated to 8 and unordered, so it cannot show where a request came from.
  The reach evidence above comes from app code and `app_audit` events.
- Library sources checked in scratch (`scratch/g5-seed-facts/pkgs/x/`): zeep 4.3.2 and 4.3.3, crawlee 1.6.3,
  utcp-http 1.1.1, 1.1.2 and 1.1.3.
