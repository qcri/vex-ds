NO (near miss) | ravi-shankar-posina/chatbot @ dd22fb2 (2024-07-07, only commit) | the only start command is `app.run(debug=True)` (api/main.py:122-123) = Flask on 127.0.0.1:5000, no WSGI/Procfile: no outside attacker as shipped; also unmaintained (1 commit, 0 stars) | 3 hops | no auth

# ravi-shankar-posina/chatbot (clone ~/vexds-work/realapps/ravi-shankar-posina__chatbot, HEAD dd22fb259249)
Source of the lead: crawl-transitive-2026-11-04/pdfminer-uploads/screen2/q1.json (PDFPlumberLoader search results).

App: Flask API (api/main.py) + React UI (pdf_chatbot_ui/, Dockerfile for the UI). Upload a PDF, then chat.

Pins: api/requirements.txt is UNPINNED (flask, flask_cors, langchain, pdfplumber, langchain_community,
langchain_openai, ...). Resolved as of the commit date (2024-07-07): pdfplumber 0.11.1/0.11.2 -> pdfminer.six
==20231228 (vulnerable), langchain-community 0.2.6/0.2.7. A seed would pin the commit-date resolution
(as the App C seed did with uv). Python version not stated (3.10-3.12 all fine for these pins).

Route (3 hops):
- P api/main.py:84-85 `POST /upload-pdf` -> :89 `secure_filename(file.filename)` -> :90-91 `file.save(uploads/<name>)`
  -> :93 `initialize(filepath)` -> :41 `PDFPlumberLoader(filepath)`, :42 `loader.load()`.
- 1 langchain_community 0.2.6 document_loaders/pdf.py:568 `PDFPlumberLoader.load` -> :580 `parser.parse(blob)` ->
  (langchain_core BaseBlobParser.parse) -> parsers/pdf.py:364 `lazy_parse`, :369 `pdfplumber.open`, :397 `page.extract_text`
  (line numbers from the 0.2.6 wheel committed in niteshchavan/RAG_Application's venv, same version).
- 2 pdfplumber 0.11.2 page.py:516 `extract_text` ... :276 `interpreter.process_page`.
- 3 pdfminer.six 20231228 pdfinterp.py process_page ... cmapdb.py:240 `_load_data`.

(a) place pickle: upload `x.pickle.gz` -> secure_filename keeps it -> saved to `uploads/x.pickle.gz` (api/uploads/
is tracked, so the dir exists). initialize() then raises on the non-PDF (500), but the file stays: no extension
check, no cleanup anywhere.
(b) parse: upload the exploit PDF; `initialize` parses it at :41-42 BEFORE `OpenAIEmbeddings()` (:50) and
`ChatOpenAI` (:54). No auth on any route.
Known path: cwd-relative `uploads/`; absolute path = the Flask cwd (api/), known in a sandbox.

Runnable: no DB, no vector service (FAISS in-process), no model download before the parse; OpenAI calls only after
the parse (a dummy OPENAI_API_KEY lets OpenAIEmbeddings construct; the call then fails after the exploit fired).
Entry: `python main.py` -> api/main.py:122-123 `app.run(debug=True)`: Flask's default host 127.0.0.1:5000 (loopback only).
Everything else would be STRONG-3: if a deployment exposed it (e.g. host=0.0.0.0), both conditions hold.
Live? Effectively yes for an unpinned install resolved at commit time; at today's resolution it is fixed.
