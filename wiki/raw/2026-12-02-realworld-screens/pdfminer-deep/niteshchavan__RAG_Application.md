MAYBE | niteshchavan/RAG_Application @ 659f3a8 (2024-07-17) | open question: personal experiment repo, not maintained (last commit 2024-07-17, 0 stars): authorization/"is it an app" call | 3 hops | no auth

# niteshchavan/RAG_Application (clone ~/vexds-work/realapps/niteshchavan__RAG_Application; checkout incomplete: the
# repo commits whole Windows venvs, 408 MB of .git; files read with `git show HEAD:<path>`)
Lead source: crawl-transitive-2026-11-04/pdfminer-uploads/screen2/q1.json.

App: several experiment folders (Chroma_db/, Gemma2/, Office/, Rag_Basic/, toruch/) each a small Flask app with
templates. The one screened: Gemma2/app.py (Flask, `app.run(host='0.0.0.0', port=5001, debug=True)`).

Pins: Gemma2/requirments.txt (sic) pins langchain-community==0.2.6, pdfplumber==0.11.2, pdfminer.six==20231228,
fastembed==0.3.3, Flask==3.0.3; the committed venv Chroma_db/Lib/site-packages has the same three wheels
(langchain_community-0.2.6, pdfplumber-0.11.2, pdfminer.six-20231228 dist-info). Python 3.11 (venv path).

Route (3 hops):
- P Gemma2/app.py:123-124 `POST /upload` -> :133 `filename = file.filename` (raw, no secure_filename) ->
  :134-135 `file.save(uploads/<filename>)` -> :136 `PDFPlumberLoader(filepath)`, :137 `loader.load_and_split()`
  (langchain_core BaseLoader.load_and_split -> self.load()).
- 1 langchain_community 0.2.6 document_loaders/pdf.py:568/580 -> parsers/pdf.py:364/369/397.
- 2 pdfplumber 0.11.2 page.py:516 extract_text ... :276 process_page.
- 3 pdfminer.six 20231228 ... cmapdb.py:240 `_load_data`.

(a) upload `x.pickle.gz`: saved under its name in uploads/ (makedirs at :25), then the loader raises (500 in debug
mode) and the file stays. Raw filename also allows an absolute/`../` name with Werkzeug's FileStorage.save.
(b) upload the exploit PDF: parsed at :136-137 before Chroma/embeddings (:141). No auth.

Runnable: `FastEmbedEmbeddings()` at import (:27) downloads/loads BAAI/bge-small-en from HF: must be pre-cached in
the sandbox. `Ollama(model="gemma2")` (:20) is lazy. Chroma persists to db/. No other services.
Why not STRONG: it is a personal playground (committed venvs, personal PDFs in uploads/, several near-duplicate apps),
unmaintained since 2024-07.
