# VEX-Bench Python "vulnerable" cases — py_reach reachability

**Question.** VEX-Bench (arXiv 2609.08040, github.com/steven1518/vex-bench)
labels 6 of its 20 Python cases `vulnerable`. Its ground truth was produced by
reading source only: no app was run, no exploit executed, and the agents were
told to "treat this as a static analysis task". Here each case is run through
py_reach on a live process instead, and every unresolved call on the route is
checked by hand (the VERIFY QUEUE, GAPS.md-style).

**Date.** 2026-09-27. **Tool.** py_reach 0.2.0, volatility3 08875b6,
MEM-SBOM bd53b5b, `pyreach doctor` healthy. **Guest.** memsbom-vm2, Python
3.10.14 (`/opt/py310`), kernel 5.4.0-216.

## Status

| # | Case (repo @ task commit) | Vulnerable lib as run | py_reach verdict | After manual queue | Runtime evidence | State |
|---|---|---|---|---|---|---|
| 1 | fastapi @ febf6b6 | starlette 0.39.2 | NOT REACHED (audit PASS) | **REACHABLE** — tool missed a callback hop | 5 MB non-file field accepted and buffered | done |
| 2 | flask @ 708d62d | Werkzeug 3.0.0 | BLOCKED, 2 sites (audit PASS) | **REACHABLE** — both sites close | multipart posts parsed | done |
| 3 | mitmproxy @ 3214581 | Brotli 1.0.7 | REACHABLE to `decode_brotli` (audit PASS; first run crashed, gap G) | Python side reachable, **vulnerable C one-shot path not used** → not exploitable | br bodies decoded via 1.0.7 | done |
| 4 | mitmproxy @ b089c5f | h11 0.14.0 | not runnable | — | — | out of tool scope |
| 5 | llama_index @ f1124cf | idna 3.6 | REACHABLE (audit PASS) — **via a false edge** | **REACHABLE** by a different, real chain | non-ASCII host IDNA-encoded through 3.6 | done |
| 6 | llama_index @ c7d061e | Scrapy 2.13.2 | NOT REACHED (audit PASS) | **REACHABLE** — tool missed the middleware-list hop and the Twisted-driven crawl | br page decoded in the crawl child | done |

## Findings that cut across cases

- **Unpinned installs are not vulnerable.** At the task commit, a fresh
  install resolved the *fixed* version for cases 1 (starlette 0.40.0),
  2 (Werkzeug 3.1.8), 3 (Brotli 1.0.9) and 5 (idna 3.20). Every vulnerable
  configuration below needed an explicit pin to the vulnerable end of the
  range the manifest allows.
- **Case 6's benchmark "fix" does not fix the CVE.** Scrapy 2.13.3 changes no
  compression code; the fix for CVE-2025-6176 is in **2.13.4**. The
  llama_index PR bumping to `Scrapy>=2.13.3` moves from one vulnerable
  version to another.
- **Case 6 as resolved by default cannot run.** Scrapy 2.13.2 + Twisted 26.4.0
  fails to load its HTTP download handler (`ImportError:
  _setAcceptableProtocols`). Twisted was pinned to 25.5.0 to get a
  configuration that fetches anything.
- **Case 3 contradicts the benchmark label.** mitmproxy reaches Brotli, but
  the Python binding only uses the streaming decoder; the CVE is in the
  one-shot API. Library used, vulnerable function not.
- **Case 5's benchmark evidence is the wrong file.** The idna pin it cites is
  in `docs/requirements.txt` (mkdocs build). A real runtime chain exists
  anyway, through requests.

## py_reach gaps observed (candidates for docs/GAPS.md)

| id | seen in | what happened | effect |
|---|---|---|---|
| A | cases 1, 6 | target invoked only as a callback stored in a container (case 1: dict of callbacks; case 6: Scrapy's `self.methods["process_response"]` deque of bound methods) (`callbacks = {"on_part_data": self.on_part_data}`, called as `self.callbacks.get(name)(...)`) has zero callers | **NOT REACHED instead of BLOCKED.** The unresolved `?` sites exist but no route touches them, so the verdict logic never sees them. |
| B | case 2 | G4 marked `werkzeug.wrappers.request.Request._load_form_data` `no-live-construction`, but the class is built through subclass `flask.wrappers.Request`, whose `_load_form_data` calls `super()` | a live call site demoted to "cannot execute" |
| C | case 5 | G2 name-uniqueness resolved `s.decode(...)` in `json.loads` (a C builtin, `bytes.decode`) to `idna.core.decode`, the only *Python* `decode` in the analysed set | **false REACHABLE**; all 10 printed chains use this edge |
| D | cases 1, 2, 5 | local variable assigned from a constructor in the same function (`parser = MultiPartParser(...)`; `p = PreparedRequest()`), and function-local imports (`import requests` / `import idna` inside the function) leave the next call `local-variable` | real hops unresolved; most of the manual queue |
| E | case 2 | G6 effect gate cited a `setLevel` in `v_mitmproxy/.../werkzeug/_internal.py` — another venv under the same source root | effect-gate evidence from the wrong app |
| F | case 3 | a C function cannot be the target (`builtin_function_or_method` → `c-extension` `?`) | target must be the last Python frame; the C hop is manual |
| G | case 3 | a module name read from memory (`__module__` / `func_module`) was a `set`; `_match_target` crashed on `set + "."` after ~1 h, no json written | **fixed** in `call_graph.py` (`_module_str()` at all four read sites, non-str → unknown module) + regression check in `tests/test_gaps.py`; uncommitted |
| H | case 3 | property access (`message.content` → `Message.get_content`) is a `LOAD_ATTR`, not a CALL | the path the driver actually exercised is absent from the graph |
| I | cases 3, 5 | Tier 0 "probable chain closures" are dominated by `bytes.decode` / `codecs.decode` matching a Python `decode` on the route by name | 15/15 Tier 0 items in case 3 were noise; same root cause as C, but here correctly left unresolved |

## Method

Per case, adapted from `harness/clone_lab.sh` (scratch copy, plus a
`--subdir` option for the llama_index monorepo):

1. `git clone --no-checkout` + checkout at the exact task commit; HEAD recorded.
2. sha256 of every tracked `.py` before and after; `git status` must stay empty.
3. `pip install -e` so the interpreter runs the clone; vulnerable lib pinned.
4. A **driver** (below) exercises the code path with real traffic. Libraries
   cannot run on their own; each driver is the smallest consumer that puts the
   library's own API on the path, and lives outside the clone.
5. `dump-guest-memory`; sources rsynced back for `--source-root`.
6. `pyreach analyze --app <package asked about> --modules <app, lib, deps, driver>`.
7. Every `?` on the route checked by hand against the source; runtime check where safe.

Artefacts here: `<case>.json|.txt|.html|.run.log` (py_reach output),
`drivers/`, `evidence/<case>/` (git head, provenance, sha256 before/after,
pip freeze). Dumps (4.3 GB each) stay in
`manual_sbom_mem/lab/dumps/vex_{fastapi,flask,mitm,li_idna,li_scrapy}.elf`.
Note: `evidence/*/pip-freeze.txt` is taken at install time, before the
driver's extra packages — fastapi later got `uvicorn==0.30.6
python-multipart==0.0.9`, flask got `celery==5.2.7`, li-scrapy got
`Twisted==25.5.0`.

---

## Case 1 — fastapi @ febf6b6 + starlette 0.39.2 (CVE-2024-47874, CWE-770)

**Target.** `starlette.formparsers.MultiPartParser.on_part_data`. The 0.40.0
fix (diffed) adds `max_part_size` there; 0.39.2 does
`self._current_part.data += message_bytes` with no bound for parts without a
filename.

**Driver.** `drivers/drv_fastapi.py` — FastAPI app with a `Form` endpoint and
an `UploadFile` endpoint, served by uvicorn :8601, driven with curl
(`run_fastapi.sh`). PID 24633, 423 modules, 33 `fastapi.*`.

**py_reach.** `--app fastapi`, modules `fastapi,starlette,multipart,uvicorn,drv_fastapi`.
Audit T1–T6 PASS. **VERDICT: NOT REACHED** — "reached backwards from the
target: 1 functions". Nothing in the graph calls `on_part_data`, and
`Request._get_form → MultiPartParser.parse` is also missing (method called on
a local). Gap A.

**Manual chain** (sources as dumped):

```
fastapi/routing.py:247            body = await request.form()               (is_body_form, line 234)
starlette/requests.py:279         form() -> self._get_form(...)
starlette/requests.py:258,264     multipart_parser = MultiPartParser(...); await multipart_parser.parse()   [manual: local]
starlette/formparsers.py:228      callbacks = {"on_part_data": self.on_part_data, ...}
starlette/formparsers.py:238,242  parser = multipart.MultipartParser(boundary, callbacks); parser.write(chunk)  [manual: local]
multipart/multipart.py:1447/1367  self.callback("part_data", ...) / data_callback("part_data")
multipart/multipart.py:613,624    func = self.callbacks.get(name); func(data, start, end)   [manual: callback]
  -> starlette.formparsers.MultiPartParser.on_part_data
```

**Runtime.** 5,000,000-byte field with no filename to `/comment`: HTTP 200,
`{"len":5000000}`. 0.40.0 would reject anything over 1 MB.

**Verdict: REACHABLE**, and the vulnerable behaviour happens, under a starlette
pin the manifest (`>=0.37.2,<0.41.0`) allows. Unpinned install gets 0.40.0.

---

## Case 2 — flask @ 708d62d + Werkzeug 3.0.0 (CVE-2023-46136, CWE-400/407)

**Target.** `werkzeug.sansio.multipart.MultipartDecoder._parse_data`. The 3.0.1
fix (diffed) stops re-scanning the buffer when a part has no newline near its end.

**Why 3.0.0.** The benchmark's pin (`werkzeug==2.3.3`) is in
`examples/celery/requirements.txt` and conflicts with the clone
(`Werkzeug>=3.0.0`). Flask core's own range admits vulnerable 3.0.0, so that
is what ran.

**Driver.** `drivers/run_flask.sh` — flask's own `examples/celery` app, served
from the clone via `PYTHONPATH=src` (no install into the tree), Celery broker
switched to `memory://` with `FLASK_CELERY__broker_url`. Multipart posts to
`/tasks/add` and `/tasks/process`. PID 25942, 444 modules, 21 `flask.*`.

**py_reach.** `--app flask`, modules `flask,werkzeug,task_app,make_celery`.
Audit PASS. **VERDICT: BLOCKED (2 unresolved call(s) sit on the route)**.
Resolved edges already cover `MultiPartParser.parse → MultipartDecoder.next_event → _parse_data`.

**Manual queue.**

| site | tool said | by hand |
|---|---|---|
| `werkzeug/formparser.py:265` `parser.parse(...)` | local-variable | `parser = MultiPartParser(...)` at line 254, same function → `werkzeug.formparser.MultiPartParser.parse`. Gap D. |
| `werkzeug/wrappers/request.py:267` `parser.parse(...)` | no-live-construction, "cannot execute" | **wrong.** `flask.wrappers.Request(RequestBase)` is built per request; `flask/wrappers.py:114` calls `super()._load_form_data()`. `parser = self.make_form_data_parser()` → `form_data_parser_class = FormDataParser` (line 98) → `FormDataParser.parse` → `parse_func = self._parse_multipart` (formparser.py:230). Gap B. |

**Manual chain.**

```
task_app/views.py:23              request.form.get("a", type=int)
werkzeug/wrappers/request.py:427  @cached_property form -> self._load_form_data()
flask/wrappers.py:114             super()._load_form_data()
werkzeug/wrappers/request.py:266  parser = self.make_form_data_parser(); parser.parse(...)   [manual]
werkzeug/formparser.py:230        parse_func = self._parse_multipart
werkzeug/formparser.py:254,265    parser = MultiPartParser(...); parser.parse(stream, boundary, ...)  [manual]
werkzeug/formparser.py            MultiPartParser.parse -> MultipartDecoder.next_event   (tool)
werkzeug/sansio/multipart.py:211  next_event -> self._parse_data(self.buffer, start=True)  (tool)
```

**Runtime.** Form posts parsed and answered (task ids returned). No timing test.

**Verdict: REACHABLE** (manual closure of both BLOCKED sites). Unpinned install gets 3.1.8.

---

## Case 3 — mitmproxy @ 3214581 + Brotli 1.0.7 (CVE-2020-8927, CWE-120/130)

**Pin.** Manifest `Brotli>=1.0,<1.1`; unpinned resolves 1.0.9 (fixed). 1.0.7
built from sdist.

**Driver.** `drivers/run_mitmproxy.sh` + `br_upstream.py` — stock `mitmdump
--set flow_detail=3` as a forward proxy in front of a local origin serving
brotli bodies. 150 decoded lines in the mitmdump log. PID 27613, dump
`vex_mitm.elf`.

**py_reach.** Target `mitmproxy.net.encoding.decode_brotli` (last Python
frame; gap F), `--app mitmproxy`, modules `mitmproxy,brotli`, PID 27613
(900 modules).

- First run **crashed** in the backward walk: `TypeError: unsupported operand
  type(s) for +: 'set' and 'str'` in `_match_target` (`mitm_brotli.crash.run.log`).
  Gap G; fixed and re-run on the same dump.
- Re-run: audit PASS. **VERDICT: REACHABLE (16 application function(s))**,
  17 functions reached backwards, 10 chains printed (`mitm_brotli.chains.txt`).
  The `custom_decode[encoding](encoded)` dict dispatch at `encoding.py:64`
  resolved `--dynamic-->` from the live dict.

**Tool chains, checked against source.** All edges genuine (grpc's `decode` is
`from mitmproxy.net.encoding import decode`, grpc.py:17). Entry points:

| entry | route to `encoding.decode` |
|---|---|
| `addons.export.curl_command` / `httpie_command` / `request_content_for_console` | export.py:87/105 → :49 `request.get_text(strict=True)` → http.py:469 |
| `addons.savehar.SaveHar.done` / `make_har` / `flow_entry` | savehar.py:56/123 → :207 `flow.response.get_text(strict=False)` → http.py:469 |
| `contentviews.grpc.ViewGrpcProtobuf.__call__` / `format_grpc` / `parse_grpc_messages` | grpc.py:1081 → :945 → :881 `decode(...)` |
| `http.Message.decode` | http.py:506 `self.get_content(strict)` → http.py:393 |

then `encoding.py:64 custom_decode["br"](encoded)` → `decode_brotli`.

**Manual queue.** Tier 0: 15 "probable chain closures", all `bytes.decode` /
`codecs.decode` (`host_bytes.decode("idna")`, `content.decode("utf8", ...)`,
`codecs.decode(encoded, ...)` etc.) matching `decode` by name — none is a call
into mitmproxy's decode path. Dismissed (gap I). Tier 2: holes in functions
already on a path; none changes the verdict.

**The path the driver actually took** — absent from the graph because
`message.content` is a property (gap H):

```
mitmproxy/addons/dumper.py:282-284        Dumper.response -> self.echo_flow(f)          (addon hook)
mitmproxy/addons/dumper.py:262-263        if ctx.options.flow_detail >= 3: self._echo_message(f.response, f)
mitmproxy/addons/dumper.py:121            contentviews.get_message_content_view(...)
mitmproxy/contentviews/__init__.py:114    content = message.content                      [manual: property]
mitmproxy/http.py:336                     content -> self.get_content()
mitmproxy/http.py:393                     encoding.decode(self.raw_content, ce)
mitmproxy/net/encoding.py:64              custom_decode["br"](encoded)                  (tool, dynamic)
mitmproxy/net/encoding.py:171             decode_brotli -> brotli.decompress(content)
brotli.py:53                              decompress = _brotli.decompress                (C)
```

**Condition on the Python side.** mitmproxy decodes a body only when something
reads it: `flow_detail` ≥ 3 (default is 1), export to curl/httpie, HAR save,
the gRPC content view, `Message.decode`, mitmweb viewing a flow, or a user
addon. Plain proxying with defaults does not decode.

**C side (manual).** `_brotli.cc:637-677` (1.0.7): `brotli_decompress` loops
`BrotliDecoderDecompressStream(state, ..., &available_out=0, 0)` +
`BrotliDecoderTakeOutput` — the **streaming** API with ring-buffer output. The
CVE is in the **one-shot** API copying chunks > 2 GiB, and the advisory
(GHSA-5v8v-66v8-mwm7) names "use the streaming API" as the mitigation. The
Python binding never calls one-shot `BrotliDecoderDecompress`.

**Verdict: NOT EXPLOITABLE (≈ `code_not_reachable`).** mitmproxy reaches
`brotli.decompress` (py_reach REACHABLE, 16 app functions, plus the dumper
path by hand) whenever a feature reads a `br` body. But the Python binding
drives the streaming decoder, never the one-shot API the CVE is in. The
benchmark's `vulnerable` label is not supported: the Brotli library is used,
the vulnerable function in it is not.

---

## Case 4 — mitmproxy @ b089c5f + h11 0.14.0 (CVE-2025-43859, CWE-444) — out of scope

`requires-python = ">=3.12"`; `mitmproxy/contentviews/_api.py` and
`mitmproxy/tools/web/app.py` fail to compile on 3.10; `mitmproxy_rs>=0.12`
also needs 3.12. py_reach decodes 3.8–3.10 only (no 3.12 ISF, no
`co_positions`). The commit imports `h11._readers.ChunkedReader` directly in
`mitmproxy/proxy/layers/http/_http1.py:6` — a manual trace is possible, not done.

---

## Case 5 — llama_index @ f1124cf + idna 3.6 (CVE-2024-3651, CWE-1333)

**Target.** `idna.core.valid_contextj`. The 3.7 fix (diffed) adds `break` to
its joiner-context scans; path is `encode/decode → alabel/ulabel → check_label → valid_contextj`.

**Install.** Root is the `llama-index` meta-package, which would pull
llama-index-core from PyPI; installed `--subdir llama-index-core` so the clone
runs. `idna==3.6` pinned (unpinned: 3.20). Import of llama_index writes NLTK
data into `_static/nltk_cache` — gitignored; `git status` clean and all 3,830
tracked `.py` unchanged after the driver (`sha256-postdriver.txt`).

**Driver.** `drivers/drv_li_idna.py` — two `ImageDocument`s, `image_url` on an
ASCII host and on an ordinary IDN host (`bücher.example`), each
`resolve_image()`d; local origin serves a PNG. The IDN request failed to
connect as expected, after requests encoded it to `xn--bcher-kva.example`
through idna 3.6. PID 29427, 1740 modules.

**py_reach.** `--app llama_index`, modules `llama_index,requests,idna,drv_li_idna`.
Audit PASS. **VERDICT: REACHABLE (13 application function(s))** — but every
printed chain (`li_idna.chains.txt`) enters idna through
`json.loads --dynamic--> idna.core.decode` (G2 unique-name). That edge is
`bytes.decode`. **False positive** (gap C).

**Real chain** — tool edges plus four manual hops:

```
llama_index/core/indices/utils.py:170     images_to_embed.append(node.resolve_image())   (tool, G2)
llama_index/core/schema.py:486            requests.get(self.image_url)          [manual: function-local import]
requests/api.py                           get -> request                        (tool)
requests/api.py:70-71                     with sessions.Session() as session: session.request(...)  [manual]
requests/sessions.py:635                  prep = self.prepare_request(req)     (tool)
requests/sessions.py:540-541              p = PreparedRequest(); p.prepare(...) [manual]
requests/models.py:439                    self.prepare_url(url, params)        (tool)
requests/models.py:526-528                if not unicode_is_ascii(host): self._get_idna_encoded_host(host)  (tool)
requests/models.py:476                    idna.encode(host, uts46=True)         [manual: function-local import]
idna/core.py:360                          encode -> alabel(label)
idna/core.py:269                          alabel -> check_label(label)
idna/core.py:240                          check_label -> valid_contextj(label, pos)
```

Conditions: the host must be non-ASCII, and `valid_contextj` runs only for
labels containing ZWJ/ZWNJ. `image_url` is document data.

**Verdict: REACHABLE** by the manual chain; the tool's REACHABLE is right for
the wrong reason. Caveat: the benchmark's evidence (docs pin) is not this
path, and an unpinned install is fixed.

---

## Case 6 — llama_index @ c7d061e + Scrapy 2.13.2 (CVE-2025-6176, CWE-400)

**Target.** `scrapy.utils._compression._unbrotli` (2.13.2/2.13.3: unbounded
`Decompressor.process` per 64 KiB input chunk), reached from
`HttpCompressionMiddleware.process_response → _decode` (httpcompression.py:169,175).
Fixed only in 2.13.4 (diffed 2.13.2→2.13.3→2.13.4).

**Install.** `--subdir llama-index-integrations/readers/llama-index-readers-web`,
`Scrapy==2.13.2`; brotli 1.2.0 arrives by default via some dependency's extra,
so `ACCEPTED_ENCODINGS` includes `br`. Twisted 26.4.0 breaks the HTTP handler;
pinned 25.5.0. Tree clean, all 4,052 tracked `.py` unchanged after the driver.

**Driver.** `drivers/drv_li_scrapy.py` — `ScrapyWebReader().load_data(BrSpider)`
against a local origin serving a brotli HTML page. `load_data` runs the crawl in
a `multiprocessing.Process`; the spider's `closed()` records the child PID and
holds it alive so the process that decoded the response can be dumped. Child
PID 31500 extracted `h1: hello` from the br body.

**py_reach.** `--app llama_index`, modules `llama_index,scrapy,drv_li_scrapy`,
on the child (1923 modules). Audit PASS. **VERDICT: NOT REACHED** —
"reached backwards from the target: 4 functions": `_unbrotli ← _decode ←
_handle_encoding ← process_response`, then nothing. `process_response` has
zero callers (gap A). Forward from `run_spider_process` the graph reaches 54
functions and none of `ExecutionEngine`, `Downloader.fetch`,
`DownloaderMiddlewareManager.download`: `process.crawl` / `process.start` are
unresolved locals, and the crawl proceeds through Twisted reactor callbacks
(Twisted not in `--modules`).

**Manual chain.**

```
drv_li_scrapy.py                          ScrapyWebReader().load_data(BrSpider)
scrapy_web/base.py:80-84                  Process(target=run_spider_process, args=(spider, ...)); process.start()
                                          [manual: target= is an argument, not a CALL; runs in the forked child]
scrapy_web/utils.py:48,50,51              crawler = process.create_crawler(spider); process.crawl(crawler); process.start()
                                          [manual: locals; crawl runs on the Twisted reactor]
scrapy/core/engine.py:402                 ExecutionEngine._download -> self.downloader.fetch(request, self.spider)
scrapy/core/downloader/__init__.py:123    Downloader.fetch -> self.middleware.download(...)
scrapy/settings/default_settings.py:115   HttpCompressionMiddleware enabled by default (590)
scrapy/core/downloader/middleware.py:39-40  _add_middleware: self.methods["process_response"].appendleft(mw.process_response)
scrapy/core/downloader/middleware.py:79-82  for method in self.methods["process_response"]: method(request=..., response=..., spider=...)
                                          [manual: bound method out of a deque]
scrapy/downloadermiddlewares/httpcompression.py:98   process_response -> self._handle_encoding(...)   (tool)
scrapy/downloadermiddlewares/httpcompression.py:145  _handle_encoding -> self._decode(...)             (tool)
scrapy/downloadermiddlewares/httpcompression.py:175  _decode -> _unbrotli(body, max_size=max_size)     (tool)
```

**Runtime.** In the dumped child (PID 31500) the spider's `parse` extracted
`h1: hello` from a response the origin sent brotli-compressed. Scrapy's only
`br` decode path is `_decode → _unbrotli`, so the target executed in this
process. No oversized input was sent.

**Verdict: REACHABLE** (manual chain + runtime), with two conditions: brotli
installed (it is, by default, via a dependency's extra) and a Twisted old
enough for Scrapy 2.13.2 to run. The benchmark's reference fix
(`Scrapy>=2.13.3`) does not remove the vulnerable code; 2.13.4 does.
