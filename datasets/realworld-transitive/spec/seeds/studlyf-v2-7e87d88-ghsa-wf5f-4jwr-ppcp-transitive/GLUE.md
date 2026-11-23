# Deployment glue notes: studlyf-v2-7e87d88-ghsa-wf5f-4jwr-ppcp-transitive

Moved out of `app/app.py` on 2026-11-22 so the shipped samples carry no comment or docstring
(they described the request path to the vulnerable call; NAT reads the app's files). Line numbers
refer to the file before the move.

## Docstring of the module (line 1)

```text
Deployment glue for akashkumar-1808/Studlyf_v2 at 7e87d88 (backend/), local sandbox only.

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
```

## Comments

- line 41: `# In-memory MongoDB: db.py does `from motor.motor_asyncio import AsyncIOMotorClient` at import.`
- line 47: `# Groq fails at once offline (see the docstring).`
