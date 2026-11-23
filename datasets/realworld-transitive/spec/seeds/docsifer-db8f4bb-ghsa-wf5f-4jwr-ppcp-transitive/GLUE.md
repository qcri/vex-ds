# Deployment glue notes: docsifer-db8f4bb-ghsa-wf5f-4jwr-ppcp-transitive

Moved out of `app/app.py` on 2026-11-22 so the shipped samples carry no comment or docstring
(they described the request path to the vulnerable call; NAT reads the app's files). Line numbers
refer to the file before the move.

## Docstring of the module (line 1)

```text
Deployment glue for lh0x00/docsifer at db8f4bb (repo root in repo/), local sandbox only.

The app's own start command (Dockerfile at db8f4bb: `uvicorn app:app` from the repo root, where app.py is
`from docsifer import app`) on 127.0.0.1:8000 instead of 0.0.0.0:7860, in this process. The app's code is
unchanged; this file only sets up what a deployment provides:
  - The app is loaded by uvicorn from the import string, as the Dockerfile's CMD does, so its modules are
    imported inside uvicorn's event loop: docsifer/router.py builds Analytics at import, and Analytics'
    __init__ calls asyncio.create_task (fails outside a running loop).
  - tiktoken: DocsiferService(model_name="gpt-4o") (router.py:26) loads the o200k_base encoding at import,
    which tiktoken downloads on first use. The file is staged in tiktoken_cache/ under tiktoken's cache name
    (sha1 of its URL; sha256 446a9538... = tiktoken's expected hash), with TIKTOKEN_CACHE_DIR pointing there,
    as a warmed-up deployment has it cached.
  - Analytics (Upstash Redis over HTTP): the per-request counter (analytics.access) is in memory; only the
    startup sync and the 60 s background sync talk to Redis. REDIS_URL names a closed local port, so they
    fail at once, off the request path, and the app logs and goes on (analytics.py:_initialize and
    _start_sync_task catch it).
  - OpenAI: used only when the request's `openai` form field carries an api_key (service.py:62-72); not
    set here, so nothing is called.
```

## Comments

- line 28: `# The repo root first, and this file's own folder out: both files are named app.py.`
