"""Deployment glue, as the app's own Dockerfile runs it (uvicorn on titiler.eopf.main:app); the app's
code at 208a4ce is unchanged."""
import uvicorn

from titiler.eopf.main import app

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")
