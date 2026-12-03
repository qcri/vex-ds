NO | AndikaRT421/nuii-rag-chatbot @ 643fedb (2025-02-19) | binds 127.0.0.1 only (app.py `start()`: uvicorn host="127.0.0.1", port 11436; README runs `python app.py`): no outside attacker | 3 hops | no auth

# AndikaRT421/nuii-rag-chatbot (clone ~/vexds-work/realapps/AndikaRT421__nuii-rag-chatbot)
Lead source: crawl-transitive-2026-11-04/pdfminer-uploads/screen2/q1.json.
Pins: requirements.txt unpinned (langchain-community, pdfplumber); commit-date resolution (2025-02) = pdfplumber 0.11.5
-> pdfminer 20231228.
Route: app.py:130 `POST /upload` -> :138-144 writes `upload_folder/<file.filename>` (raw) -> :147-148 `.pdf` ->
PDFPlumberLoader -> :153 `load_and_split()` -> langchain_community -> pdfplumber -> pdfminer (3 hops).
(a) `x.pickle.gz` is written, then `loader` is unbound (no branch) -> exception -> 500, file stays. (b) holds.
Why NO: the shipped start command binds loopback only (an API meant to sit behind another chatbot backend), so no
outside attacker reaches it as shipped. Also CrossEncoder + SentenceTransformer models at import (app.py:36, :39),
Ollama; unmaintained (7 commits, 2025-02).
