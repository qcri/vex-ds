import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.join(HERE, "repo")
HOST, PORT = "127.0.0.1", 8000

os.chdir(APP_DIR)

sys.path[:] = [APP_DIR] + [p for p in sys.path if os.path.abspath(p or ".") != HERE]
for k in ("OPENAI_API_KEY", "PORT"):
    os.environ.pop(k, None)
os.environ.update({
    "TIKTOKEN_CACHE_DIR": os.path.join(HERE, "tiktoken_cache"),
    "REDIS_URL": "http://127.0.0.1:1",
    "REDIS_TOKEN": "dummy-local-token",
    "GRADIO_ANALYTICS_ENABLED": "False",
})

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host=HOST, port=PORT, workers=1, log_level="warning")
