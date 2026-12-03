# Screen: pdfminer.six CVE-2025-64512 reached in 3+ hops (2026-12-02)

Read-only. Nothing was run, installed or sent to any deployment or owner. New clones (blobless, under
~/vexds-work/realapps/): apocas__restai (+ worktree apocas__restai-a3fe7e4), ravi-shankar-posina__chatbot, rohan-uiuc__pdf-processor,
gzhai5__research-agents, kaarthi2424__Prompta-AI-Backend, Ajay2478__rag-document-assistant,
AndikaRT421__nuii-rag-chatbot, niteshchavan__RAG_Application (checkout incomplete: commits whole venvs; read with
`git show`). Existing clones untouched. GitHub use: 0 code searches; 1 GraphQL call (repo createdAt) and 24 contents
API reads of single files (saved in files/).

Hop count = packages from the app's code to pdfminer, pdfminer included. Line numbers are from the wheels at
the app's pins (App C: langchain_community 0.3.19, langchain_core 0.3.43, pdfplumber 0.11.5, pdfminer 20231228;
the 0.2.6 leads: wheels committed in niteshchavan/RAG_Application's venv).

## Table (STRONG first)
| repo | commit | VERDICT | hops | route (<=25 words) | live? |
|---|---|---|---|---|---|
| App C | <App C commit> (2026-07-24) | STRONG-3 | 3 | POST /documents *.pdf (no auth) -> vector_database.index_pdf -> langchain PDFPlumberLoader.load -> pdfplumber extract_text -> pdfminer _load_data; pickle via earlier upload | yes |
| niteshchavan/RAG_Application | 659f3a8 (2024-07-17) | MAYBE | 3 | Gemma2/app.py POST /upload saves uploads/<raw name>, PDFPlumberLoader (lc-community 0.2.6) -> pdfplumber 0.11.2 -> pdfminer 20231228; open: personal unmaintained playground | no |
| ravi-shankar-posina/chatbot | dd22fb2 (2024-07-07) | NO (near miss) | 3 | /upload-pdf secure_filename save + PDFPlumberLoader, no auth; but only start is app.run(debug=True) = 127.0.0.1 | - |
| gzhai5/research-agents | 7fd26e5 (2024-05-07) | NO (near miss) | 3 | temp/<name> + PDFPlumberLoader, but temp/ absent from repo (route fails), MongoDB at start, JWT | - |
| AndikaRT421/nuii-rag-chatbot | 643fedb (2025-02-19) | NO | 3 | upload_folder/<name> + PDFPlumberLoader, but uvicorn bound to 127.0.0.1 | - |
| rohan-uiuc/pdf-processor | d2a601c (2025-01-17) | NO (near miss) | 2 | Gradio -> unstructured partition_pdf hi_res -> pdfminer; Postgres ARRAY + hi_res/Paddle models needed; pickle only via Gradio /upload | - |
| naman02sharma/AI-POWERED-DOCUMENT-PARSERER-AND-KEY-DETECTION | (push 2026-04-09), file only | NO | 3 | uploads saved as <uuid4>.pdf | - |
| Vishnuvamsith/GPT-for-Files | (push 2024-09-16), file only | NO | - | PDFPlumberLoader import commented out | - |
| SivaniVarada/frontendWincibl | (push 2024-10-02), file only | NO | - | PDFPlumberLoader import commented out | - |
| dawit-getahun-mengistu/reading-assistant-local-RAG | (push 2024-10-15), file only | NO | - | upload route's PDFPlumberLoader call commented out | - |
| 8pig/llm-ops | 9b71e3b (2026-11-03) | NO | 3 | Same LLMOps course template as niceagent: api/internal/core/file_extractor/file_extractor.py:43-45 writes into `tempfile.TemporaryDirectory()` (random, removed) from object storage | - |
| ARADHYA299/CodeAdvances | created 2026-05-04 (GitHub createdAt) | NO | 2 | Lead 3: unpinned, repo created after 2025-11-07, so every commit resolves to fixed pdfminer | - |
| Ajay2478/rag-document-assistant | bcaa358 (2026-05-19) | NO | 3 | Would be ideal 3 hops (backend/main.py:190-207: runtime_uploads/<file.filename>, no ext check, PDFPlumberLoader) but pins pdfminer.six==20251107 / pdfplumber==0.11.8 (fixed), and t | - |
| BeboFekry/Smart-Library | (push 2025-05-17), file only | NO | 3 | FlaskApp.py:109 accepts only names ending .pdf before saving (:110-112), so a .pickle.gz cannot be placed | - |
| Blink29/AI-Policy-Chatbot | (push 2025-03-25), file only | NO | 3 | Streamlit; src/document_processing/loader.py:28-47 checks the file with pypdf and uses PyPDFLoader first; PDFPlumberLoader only as fallback when pypdf fails on a pypdf-valid file | - |
| Divya4RS/CareerOS | created 2026-06-13 (GitHub createdAt) | NO | 2 | Lead 3: unpinned, repo created after 2025-11-07, so every commit resolves to fixed pdfminer | - |
| EddyGiusepe/Exploring_the_World_of_Programming_with_Python | b4ed592 (2026-10-12) | NO | 3 | Tutorial repo | - |
| Global-FPO/ChatApi | (push 2025-01-13), file only | NO | 3 | app.py:332-360: the saved name always ends with the matched extension (pdf/csv/xlsx/txt/ppt/doc/images); a `.gz` name matches no branch and is not saved, so no `.pickle.gz` can | - |
| Haohao-end/openagent | e3b5e6d (2026-11-05) | NO | 3 | Same template: api/internal/core/file_extractor/file_extractor.py:35 `tempfile.TemporaryDirectory()` before UnstructuredPDFLoader; random, removed. | - |
| HarshilForWork/CO-CODE_Project_JBBR | (push 2025-03-24), file only | NO | 3 | backend/main_flash.py:202 .pdf only; saved as `<uuid4>.pdf` (:206). | - |
| JayGuri/CoCodeJBBR | (push 2025-03-26), file only | NO | 3 | backend/main.py:280 .pdf only; `flash_<uuid4>.pdf` (:286), removed (:307). | - |
| Josh-XT/AGiXT | 72cc86e (2023-06-09, past pin) - not cloned | NO | - | From crawl data only (crawl-transitive-2026-11-12/pdfminer-wrappers/past_candidates.json): the only vulnerable-pin commit (poetry.lock pdfminer 20221105 via pdfplumber) has no call | - |
| MetaSonic001/local-pdf-rag-with-fastapi | (push 2024-12-19), file only | NO | 3 | main.py:136 rejects non-.pdf names before the save at :140-141 | - |
| OkBruh1234/Resume-Coach | created 2026-04-11 (GitHub createdAt) | NO | 2 | Lead 3: unpinned, repo created after 2025-11-07, so every commit resolves to fixed pdfminer | - |
| Pavan-244/SmartPDF-Search | (push 2025-11-14), file only | NO | 3 | main.py:149 allowed_file; names `<uuid4>_<filename>` (:152-153). | - |
| Tejasri-2705/Resume-Ai | created 2026-03-11 (GitHub createdAt) | NO | 2 | Lead 3: unpinned, repo created after 2025-11-07, so every commit resolves to fixed pdfminer | - |
| VedantSonani/ResumeAnalyzer | (push 2026-03-26), file only | NO | 3 | backend/app/services/document_parser.py:88 PDFPlumberLoader on uploads/<file>; repo pushed 2026 only (no pre-2025-11-07 history seen) and unpinned -> fixed | - |
| Yateesh0313/AI-PDF-Voice-Assistant-LLM-Integration- | (push 2026-10-25), file only | NO | 3 | routers/pdf_router.py:31 .pdf only; stored as `<uuid4>.pdf` (:34); auth required. | - |
| apocas/restai | a3fe7e4 (2025-04-05, past pin) / HEAD 2ccb9d5 | NO | - | At the past-pin commit (poetry.lock: pdfminer-six 20240706, unstructured 0.17.2, langchain-community 0.3.21, llama-index-readers-file 0.4.7) the upload route restai/routers/project | - |
| ayerohan/sih2026 | created 2026-09-09 (GitHub createdAt) | NO | 2 | Lead 3: unpinned, repo created after 2025-11-07, so every commit resolves to fixed pdfminer | - |
| blas1n/metacode_study | ff872aa (2026-06-25) | NO | 3 | LangChain study/tutorial repo (langchain-kr notebooks); 19-Streamlit/*/pages/01_PDF.py:50-79 is a lesson app with st.file_uploader(type=['pdf']) | - |
| codemie-ai/codemie | 780a7626 (2026-11-02) | NO | 2 | HEAD poetry.lock pins pdfminer-six 20251230 / pdfplumber 0.11.9 (fixed) | - |
| easy-physics-snu/physics-tutor | 3d2160f (2026-10-18) | NO | 3 | PDFPlumberLoader upload page lives in factory/01_PDF.py, which app.py does not route (st.navigation registers only pages_group/*, app.py:11-63); routed pages_group/99_*_new.py:69 e | - |
| genieincodebottle/parsemypdf | 6225465 (2026-09-07) | NO | 3 | Streamlit demo comparing parsers; every loader gets a `NamedTemporaryFile(suffix='.pdf')` (pdf_parser_app.py:437-479) | - |
| ironsupr/PaperFlow | created 2026-05-02 (GitHub createdAt) | NO | 2 | Lead 3: unpinned, repo created after 2025-11-07, so every commit resolves to fixed pdfminer | - |
| janani21-4/invoice-management-system | created 2026-06-28 (GitHub createdAt) | NO | 2 | Lead 3: unpinned, repo created after 2025-11-07, so every commit resolves to fixed pdfminer | - |
| kaarthi2424/Prompta-AI-Backend | 671ba16 (2026-05-02) | NO | 3 | First commit 2026-03-04, requirements.txt unpinned `pdfplumber`: resolves to a fixed pdfminer at any commit | - |
| kiiza-quark/Proxima-Chat | (push 2025-07-27), file only | NO | 3 | backend/app.py:34/117/327 pdf-only allowlist; UPLOAD_FOLDER = tempfile.mkdtemp() (:32). | - |
| maruf-67/7sg_rag_api | (push 2025-10-13), file only | NO | 3 | app.py:33/53 ALLOWED_EXTENSIONS={'pdf'}; parse copy is `<uuid4>.pdf` (:118-129), removed at :134. | - |
| onodera-10002/HyDE | (push 2026-01-05), file only | NO | 3 | backend/src/processor.py:17-23 saves temp_uploads/<filename> but `finally: self._cleanup(file_path)` (:22-23, :48-50) always deletes it. | - |
| ouerghi01/RAGentX | (push 2025-05-30), file only | NO | 3 | APP/services/load_data.py:35-46 loads files from a local directory (operator data), no upload. | - |
| pt287/PTPMMNM | 6d65839 (2026-05-14) | NO | 2 | PDFPlumberLoader appears only in UI text (app.py:131,145,175); the parse is direct pdfplumber (rag_engine.py:259-264, 2 hops) on NamedTemporaryFile names (rag_engine.py:312-315); b | - |
| raibhardwaj05/SafeStreets-Damage-Reporting | created 2026-01-26 (GitHub createdAt) | NO | 2 | Lead 3: unpinned, repo created after 2025-11-07, so every commit resolves to fixed pdfminer | - |
| raviii0/ResumeSyncAI | created 2026-08-01 (GitHub createdAt) | NO | 2 | Lead 3: unpinned, repo created after 2025-11-07, so every commit resolves to fixed pdfminer | - |
| sarishtshreshth0/Intelligent-PDF-Document-Classifier-Auto-Organiser | created 2026-06-19 (GitHub createdAt) | NO | 2 | Lead 3: unpinned, repo created after 2025-11-07, so every commit resolves to fixed pdfminer | - |
| tharun797/ai-coach-backend | created 2026-06-19 (GitHub createdAt) | NO | 2 | Lead 3: unpinned, repo created after 2025-11-07, so every commit resolves to fixed pdfminer | - |
| vaishnavimechineni/AI-Career-Navigator | created 2026-07-19 (GitHub createdAt) | NO | 2 | Lead 3: unpinned, repo created after 2025-11-07, so every commit resolves to fixed pdfminer | - |
| xiaomingtx12/niceagent | c8043ea (2026-10-27) | NO | 3 | 3 hops (UnstructuredPDFLoader -> unstructured 0.10.30 -> pdfminer) but files are downloaded from COS into a random tempfile.TemporaryDirectory (internal/core/file_extractor/file_ex | - |
| yaduwanshidiya9-png/AI-Noticeboard | created 2026-05-14 (GitHub createdAt) | NO | 2 | Lead 3: unpinned, repo created after 2025-11-07, so every commit resolves to fixed pdfminer | - |
| yujia1/Beaver-Research | created 2025-11-24 (GitHub createdAt) | NO | 2 | Lead 3: unpinned, repo created after 2025-11-07, so every commit resolves to fixed pdfminer | - |

Counts: STRONG-3 1 (App C), STRONG-2 0, MAYBE 1, NO 48 (50 verdict files).

## Lead 1: App C, what a 3-hop seed for the upload route needs (details and frames in AppC.md)
- Runtime proof already on disk: /local/cshalby-vexds/check-1106/legal-stacks.log lines 1-101 (11-06, event 1):
  api_server.py:398 -> vector_database.py:49/23 -> langchain_community pdf.py:1052 -> langchain_core base.py:127 ->
  parsers/pdf.py:1407/1431 -> pdfplumber page.py:548 ... :279 -> pdfminer pdfinterp.py:997 ... get_font.
- Entry and glue unchanged (`python app.py`, uvicorn api_server:app on 127.0.0.1:8000, SQLite, no GROQ key, HF offline).
  The environment must import `vector_database` (api_server.py:27-31 silently sets index_pdf=None otherwise).
- PoC: two multipart POST /documents (no auth): `x.pickle.gz` (stored at pdfs/x.pickle.gz, api_server.py:385-387,
  not parsed because :396 needs .pdf), then `contract.pdf` whose font /Encoding is the absolute `<cwd>/pdfs/x`.
  The parse happens before any LLM; the offline embedding failure after it is caught (:401-403), response 200.
- Keep the 2-hop path out: never call POST /risk-analysis (:669 -> :250 -> :497) or POST /chat (:584), the only two
  extract_pdf_text callers. Ablations to prove it: extract_pdf_text raising -> effect still seen; PDFPlumberLoader.load
  raising -> no unpickle.
- v_dyn location: vector_database.py / load_pdf; library reach pdfminer _load_data. reach_via `[PDFPlumberLoader]`,
  v_spec `affected_must_contain_call_to: PDFPlumberLoader` (avoid a bare `load` leaf).
- Framework gap: `resolve_wrapper_file` (src/vexds/verify/spec.py:197-216) assumes one wrapper package (reach_via[0]'s
  package must contain the call to fq_call). Here M1 = langchain_community, while the call to
  PDFPageInterpreter.process_page is in M2 = pdfplumber (page.py:279). This needs a decision (walk the reach_via
  chain, or add a field) before not_affected mutants can be checked.

## Leads 2-4, what was covered
- Lead 2 (3-hop set-asides): physics-tutor, PTPMMNM, metacode_study, EddyGiusepe, niceagent: all still NO (unrouted page,
  2-hop + random temp, tutorial x2, random TemporaryDirectory). Crawl past-pin candidates: restai (random
  NamedTemporaryFile), AGiXT (no call file at the vulnerable commit, crawl data only), sambanova (NO in 11-12).
- Lead 3: the unpinned 2026-11-05 leads are the group_repos.tsv rows without a `==` pin (36). 14 keep the client
  filename with no extension check and no delete (triage.py flags + reading the call files); all 14 were created
  2025-11-24 or later (GraphQL createdAt), so every commit resolves to fixed pdfminer: NO. The other 22 were flagged
  by triage.py for an extension check or a delete and were not re-read one by one.
- Lead 4 (crawl data on disk): git grep for 3-hop loaders over every realapps clone found codemie, parsemypdf,
  8pig/llm-ops, openagent (all NO), plus dify/open-webui/ragflow hits that are not PDF routes (not filed). The
  PDFPlumberLoader result files of crawl-transitive-2026-11-04/pdfminer-uploads/screen2 (q1, q2, q7; queries not
  recorded there) were read for 24 repos: 1 MAYBE (niteshchavan), 23 NO (3 of them near misses: ravi-shankar-posina, gzhai5, AndikaRT421 loopback/route; rohan-uiuc is 2 hops). Not read: the rest of q1/q2/q7 and q3-q9.

## Pitfalls seen
- Flask `app.run()` without host and uvicorn on 127.0.0.1 are loopback only: check the start command before STRONG.
- Unpinned requirements: decide by the first commit date (created after 2025-11-07 = never vulnerable).
- A path the app writes under a directory that the repo does not ship (gitignored, never created) fails on a fresh deploy.
