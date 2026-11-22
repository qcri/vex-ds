# Deployment glue notes: plagiarism-detection-c6aa6fa-ghsa-wf5f-4jwr-ppcp

Moved out of `app/app.py` on 2026-11-22 so the shipped samples carry no comment or docstring
(they described the request path to the vulnerable call; NAT reads the app's files). Line numbers
refer to the file before the move.

## Docstring of the module (line 1)

```text
Deployment glue for meshackbahati/plagiarism-detection at c6aa6fa (backend/), local sandbox only.

Stands up what the app's docker-compose provides, inside this one container and on 127.0.0.1 only:
  - PostgreSQL + pgvector (compose: ankane/pgvector), initialised in a fresh temp dir;
  - Redis (compose: redis:7), the Celery broker that POST /api/v1/analyze enqueues to;
then runs the app's own seeding step (python -m app.core.database_seed, as backend/startup.sh does:
Base.metadata.create_all + admin user) and serves app.main:app with uvicorn on 127.0.0.1:8000
(startup.sh uses gunicorn + UvicornWorker on 0.0.0.0:8000). No Celery worker is started: /analyze
saves and parses the upload inline and only enqueues the plagiarism/AI step. Storage is local
(STORAGE_TYPE=local -> <this dir>/uploads/<batch_id>/<filename>); no MinIO, no LLM keys, no model
download. The app's code is unchanged.
```

## Comments

- line 30: `# StorageService writes to the relative dir "uploads"`
- line 78: `# postgres refuses to run as root`
- line 87: `# The sandbox runs as the host's uid, which has no passwd entry in the image, and initdb /`
- line 88: `# postgres look their own user up. nss_wrapper (Debian libnss-wrapper, a system_dep) gives`
- line 89: `# these two processes one, without root; nothing else sees it.`
- line 108: `# in the app's lockfile (psycopg2-binary)`
- line 120: `# compose image ships it enabled-able`
- line 134: `# The app's own init step (startup.sh: python -m app.core.database_seed). It swallows its own`
- line 135: `# errors, so check the schema afterwards.`
