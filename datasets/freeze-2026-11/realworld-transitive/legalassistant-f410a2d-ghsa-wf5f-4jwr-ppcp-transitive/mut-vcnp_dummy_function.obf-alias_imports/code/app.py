"""Deployment glue for Manemax937/LegalAssistant at f410a2d (ai-lawyer/), local sandbox only.

The app's own start command (render.yaml: `uvicorn api_server:app --host 0.0.0.0 --port $PORT`, rootDir
ai-lawyer) on 127.0.0.1:8000 instead, in this process, from ai-lawyer/ (the app keeps uploads in the
relative dirs pdfs/ and uploads/). Storage is the app's default SQLite file (database.py:
ai-lawyer/lexassist.db; api_server imports init_db(), which creates the schema and seeds demo rows).
No GROQ_API_KEY: rag_pipeline.get_llm() then returns None (the LLM step is skipped; the PDF parse in
_run_ai_risk_analysis comes first). The HuggingFace embedding model is never downloaded: it is
built lazily by vector_database.index_pdf, which runs only for uploads named *.pdf; HF_HUB_OFFLINE
keeps any such attempt local. The app's code is unchanged.
"""
import os as os_86e311
import sys as sys_6f6a96

HERE = os_86e311.path.dirname(os_86e311.path.abspath(__file__))
APP_DIR = os_86e311.path.join(HERE, "ai-lawyer")
HOST, PORT = "127.0.0.1", 8000

os_86e311.chdir(APP_DIR)
sys_6f6a96.path.insert(0, APP_DIR)
for k in ("GROQ_API_KEY", "DATABASE_URL", "OPENAI_API_KEY", "HF_TOKEN"):
    os_86e311.environ.pop(k, None)
os_86e311.environ.update({"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
                   "TOKENIZERS_PARALLELISM": "false"})

from api_server import app  # noqa: E402

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=HOST, port=PORT, workers=1, log_level="warning")
