# Deployment glue notes: legalassistant-f410a2d-ghsa-wf5f-4jwr-ppcp-transitive

Moved out of `app/app.py` on 2026-11-22 so the shipped samples carry no comment or docstring
(they described the request path to the vulnerable call; NAT reads the app's files). Line numbers
refer to the file before the move.

## Docstring of the module (line 1)

```text
Deployment glue for Manemax937/LegalAssistant at f410a2d (ai-lawyer/), local sandbox only.

The app's own start command (render.yaml: `uvicorn api_server:app --host 0.0.0.0 --port $PORT`, rootDir
ai-lawyer) on 127.0.0.1:8000 instead, in this process, from ai-lawyer/ (the app keeps uploads in the
relative dirs pdfs/ and uploads/). Storage is the app's default SQLite file (database.py:
ai-lawyer/lexassist.db; api_server imports init_db(), which creates the schema and seeds demo rows).
No GROQ_API_KEY: rag_pipeline.get_llm() then returns None (the LLM step is skipped; the PDF parse in
_run_ai_risk_analysis comes first). The HuggingFace embedding model is never downloaded: it is
built lazily by vector_database.index_pdf, which runs only for uploads named *.pdf; HF_HUB_OFFLINE
keeps any such attempt local. The app's code is unchanged.
```
