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

import motor.motor_asyncio as _motor
from mongomock_motor import AsyncMongoMockClient

_motor.AsyncIOMotorClient = AsyncMongoMockClient

from groq.resources.chat import completions as _groq_chat


def _offline(*_args, **_kwargs):
    raise ConnectionError("local sandbox: no network route to the Groq API")


_groq_chat.Completions.create = _offline

from main import app

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=HOST, port=PORT, workers=1, log_level="warning")
