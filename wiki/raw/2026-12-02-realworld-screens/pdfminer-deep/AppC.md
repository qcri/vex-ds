STRONG-3 | App C @ <App C commit> (live) | upload route POST /documents (*.pdf) -> langchain_community PDFPlumberLoader -> pdfplumber -> pdfminer | 3 hops | no auth

# App C (staged copy ~/vexds-work/realapps/<App C staged>/pipeline/app/, HEAD <App C commit>, 2026-07-24)

Alias used on purpose (live app, on the disclosure list). Only the staged copy was read; nothing was run.
The brief's path ~/vexds-work/realapps/<App C clone> does not exist; the 11-05 clone is at
~/vexds-work/screen-pdfminer-2026-11-05/clones/ (not changed).

## Pins (ai-lawyer/requirements.txt, copied to pipeline/requirements.in)
pdfminer.six==20231228, pdfplumber==0.11.5 (pins pdfminer.six==20231228 exactly), langchain==0.3.20,
langchain-community==0.3.19, langchain-core==0.3.43, langchain-huggingface==0.1.2, faiss-cpu>=1.12.0,
sentence-transformers==3.4.1, torch==2.6.0, fastapi==0.116.1. Python 3.12 (runtime.txt).
Line numbers below are from the wheels at these exact versions
(/local/cshalby-vexds/pdfstage/uvcache: langchain_community 0.3.19, langchain_core 0.3.43; pdfplumber 0.11.5 in
pdfstage/wheels/p0.11.5; pdfminer 20231228 in screen-pdfminer/pkgs/x).

## Route, frame by frame (static), confirmed by a recorded runtime stack
Runtime evidence: /local/cshalby-vexds/check-1106/legal-stacks.log lines 1-101 (2026-11-06, event 1, the
`find_class('posix','system')` of the exploit pickle, raised during the upload request). Same frames as below.

| # | Package | Frame |
|---|---|---|
| P | app | ai-lawyer/api_server.py:373-374 `POST /documents` create_document; :385-387 writes `pdfs/<file.filename>`; :396 `if file.filename.lower().endswith(".pdf") and index_pdf is not None`; :398 `index_pdf(str(file_path))` |
| P | app | ai-lawyer/vector_database.py:49 `load_pdf(file_path)` -> :22 `PDFPlumberLoader(file_path)`, :23 `loader.load()` |
| 1 | langchain_community 0.3.19 | document_loaders/pdf.py:1040 `PDFPlumberLoader.load` -> :1052 `parser.parse(blob)` |
| (1) | langchain_core 0.3.43 | document_loaders/base.py:112/127 `BaseBlobParser.parse` -> `list(self.lazy_parse(blob))` (inherited base-class frame) |
| 1 | langchain_community 0.3.19 | document_loaders/parsers/pdf.py:1398 `PDFPlumberParser.lazy_parse`, :1403 `pdfplumber.open(file_path)`, :1407 -> :1431 `page.extract_text(**self.text_kwargs)` |
| 2 | pdfplumber 0.11.5 | page.py:547 `extract_text` -> :525 `_get_textmap` -> container.py:51 `chars` -> page.py:354 `objects` -> :459 `parse_objects` -> :270 `layout` -> :279 `interpreter.process_page(self.page_obj)` |
| 3 | pdfminer.six 20231228 | pdfinterp.py:985 `process_page` -> render_contents -> :384 `init_resources` -> :199/234 `get_font` -> pdffont.py:1138 `CMapDB.get_cmap(cmap_name)` -> cmapdb.py:260/273 `get_cmap` -> :240 `_load_data` (joins the PDF's /Encoding name onto CMAP_PATH or the cmap dir, appends `.pickle.gz`, unpickles) |

HOP COUNT: 3 packages from the app to the sink, pdfminer included (langchain_community -> pdfplumber -> pdfminer).
A strict per-frame package count sees 4 boundaries, because langchain_core's inherited `BaseBlobParser.parse`
sits between two langchain_community frames; it is a pass-through base-class method, not a separate hop.

## Attacker conditions
- (a) place the pickle: `POST /documents` with a file named `x.pickle.gz` is written to `pdfs/x.pickle.gz`
  (api_server.py:385-387: client filename, any extension, never deleted). It is not parsed: :396 needs `.pdf`.
  The path is cwd-relative (`PDFS_DIR = Path("pdfs")`, :40); the PDF must name the ABSOLUTE path minus
  `.pickle.gz` (pdfminer joins it onto its cmap dirs; an absolute name wins in os.path.join). In the sandbox the
  cwd is known (glue chdir to ai-lawyer/); on the live host the attacker would have to know the deploy dir
  (render.yaml rootDir ai-lawyer). Same assumption as the admitted 2-hop samples.
- (b) parse: a second `POST /documents` with the exploit PDF named `*.pdf` runs index_pdf at upload.
- Auth: none (no Depends on create_document).
- Before any LLM call: yes. The route has no LLM call at all. After the parse, index_pdf builds the HF embedding
  model (vector_database.py:55 -> :44); offline it raises and api_server.py:401-403 catches it, so the request
  still returns 200 and the document row is stored.

## Runnable
Same environment and glue as the admitted 2-hop samples (pipeline/app/app.py: uvicorn api_server:app,
127.0.0.1:8000, SQLite default, no GROQ key, HF offline). The 11-06 check run (above) already fired this exact route
in that environment, so `vector_database` imports there (api_server.py:27-31 would otherwise set index_pdf=None
silently and the route would never reach the loader: a hard requirement for the 3-hop seed).

## What a 3-hop seed for this route would need (see REPORT.md for the short version)
1. Entry point unchanged: `python app.py` (glue), port 8000. PoC = two multipart `POST /documents`
   (field `file`): first `x.pickle.gz`, then `contract.pdf` whose Type0 font `/Encoding` is the absolute
   `<cwd>/pdfs/x` (`#2F`-escaped). synth.poc: method POST, path /documents, content_type multipart/form-data.
2. Keep the 2-hop path out: the PoC must not call `POST /risk-analysis` (api_server.py:669 -> :683 -> :250 ->
   extract_pdf_text :493-499) or `POST /chat` (:584 -> extract_pdf_text). Those are the only two direct
   pdfplumber call sites (grep: extract_pdf_text at :250 and :584 only). Mirror of the 11-06 ablation: run once with
   extract_pdf_text made to raise (sitecustomize, app code untouched) and show the effect still happens; and once
   with PDFPlumberLoader.load raising and show NO unpickle on the upload-only PoC.
3. verification.v_dyn: location_filename_substring `vector_database.py`, location_function_name `load_pdf`
   (or `index_pdf`); library_reach pdfminer `_load_data`; witness filesystem.
4. reach_via / v_spec: the app calls `PDFPlumberLoader(...)` and `loader.load()`. Use
   `reach_via: [PDFPlumberLoader]` and `v_spec.affected_must_contain_call_to: PDFPlumberLoader`; avoid a bare
   `load` leaf (pysa.py:306-308 match on the last dotted part; `load` collides like `open` did).
5. FRAMEWORK GAP (needs a decision before a build): `resolve_wrapper_file` (src/vexds/verify/spec.py:197-216)
   takes the package from `reach_via[0]` and looks for the file that defines the leaf or calls `fq_call`
   directly, i.e. it assumes ONE wrapper package. Here the app calls M1 (langchain_community) but the file that
   calls L's `PDFPageInterpreter.process_page` is in M2 (pdfplumber/page.py:279). With `reach_via[0] =
   PDFPlumberLoader` it returns None, so not_affected mutants of the wrapper fall back to app.py. Options:
   let resolve_wrapper_file walk reach_via entries (e.g. `[PDFPlumberLoader, pdfplumber.Page.extract_text]`,
   first for app.py, second for M2), or add a `wrapper_chain` field. The 2-hop seed used `pdfplumber.open`
   (pipeline/seed.yaml:62) and does not hit this.
6. Benign inputs: a plain `*.pdf` upload (index_pdf runs, embedding fails offline, 200) and a non-pdf upload.
   The fixed run flips pdfminer to 20251107 only (pdfplumber 0.11.5 pins pdfminer exactly: same `pip check`
   caveat as before; or pdfplumber 0.11.8).
7. Lockfile: the existing requirements.lock already has langchain-community 0.3.19 / langchain-core 0.3.43; no new
   packages.
