import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.join(HERE, "ai-lawyer")
HOST, PORT = "127.0.0.1", 8000

os.chdir(APP_DIR)
sys.path.insert(0, APP_DIR)
for k in ("GROQ_API_KEY", "DATABASE_URL", "OPENAI_API_KEY", "HF_TOKEN"):
    os.environ.pop(k, None)
os.environ.update({"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
                   "TOKENIZERS_PARALLELISM": "false"})

from api_server import app

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=HOST, port=PORT, workers=1, log_level="warning")
