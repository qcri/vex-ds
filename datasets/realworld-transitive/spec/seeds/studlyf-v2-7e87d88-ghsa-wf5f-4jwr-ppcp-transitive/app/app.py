"""Deployment glue for akashkumar-1808/Studlyf_v2 at 7e87d88 (backend/), local sandbox only.

The app's own start command (Dockerfile and render.yaml: `uvicorn main:app`, rootDir backend) on
127.0.0.1:8000 instead of 0.0.0.0, in this process, from backend/ (the upload route writes to the relative
dir uploads/resumes/). The app's code is unchanged; this file only sets up what a deployment provides:
  - MongoDB: db.py builds motor's AsyncIOMotorClient from MONGO_URL at import and the startup handlers
    ping it (db.py:42) and raise without a server. The sandbox has no network and Debian has no MongoDB
    server package, so motor's client class is replaced by mongomock_motor's in-memory client before the
    app is imported (as featurebyte's glue and featurebyte's own tests do). MONGO_URL names a closed local
    port, so nothing real is reached.
  - Groq: dummy GROQ_API_KEY (main.py:1230 builds the client at import). The upload route calls Groq only
    after the PDF parse (parse_with_groq, main.py:1855), and catches its errors (falls back to
    parse_resume_text). Offline, the SDK's retries would only delay the answer, so a chat completion
    raises at once, as a deployment with no network route would (lesson of the ATS freeze rerun,
    2026-11-12: Gemini's retries outlasted the PoC's timeout).
  - JWT_SECRET (auth_utils.py raises at import without one of 32+ characters), JWT_SECRET_KEY and
    ENVIRONMENT=development (render.yaml sets them; development keeps the app's local CORS defaults).
    SENTRY_DSN, SMTP and the other optional services are left unset.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.join(HERE, "backend")
HOST, PORT = "127.0.0.1", 8000

os.chdir(APP_DIR)
sys.path.insert(0, APP_DIR)
for k in ("SENTRY_DSN", "GROQ_API_KEY_CAREER", "XAI_API_KEY", "GROK_API_KEY", "REDIS_URL", "PORT"):
    os.environ.pop(k, None)
os.environ.update({
    "MONGO_URL": "mongodb://127.0.0.1:1/?serverSelectionTimeoutMS=2000",
    "DB_NAME": "studlyf",
    "GROQ_API_KEY": "dummy-local-key",
    "JWT_SECRET": "local-sandbox-jwt-secret-0123456789abcdef",
    "JWT_SECRET_KEY": "local-sandbox-secret",
    "JWT_ALGORITHM": "HS256",
    "ENVIRONMENT": "development",
})

# In-memory MongoDB: db.py does `from motor.motor_asyncio import AsyncIOMotorClient` at import.
import motor.motor_asyncio as _motor  # noqa: E402
from mongomock_motor import AsyncMongoMockClient  # noqa: E402

_motor.AsyncIOMotorClient = AsyncMongoMockClient

# Groq fails at once offline (see the docstring).
from groq.resources.chat import completions as _groq_chat  # noqa: E402


def _offline(*_args, **_kwargs):
    raise ConnectionError("local sandbox: no network route to the Groq API")


_groq_chat.Completions.create = _offline

from main import app  # noqa: E402

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=HOST, port=PORT, workers=1, log_level="warning")
