NO | apocas/restai @ a3fe7e4 (2025-04-05, past pin) / HEAD 2ccb9d5 | At the past-pin commit (poetry.lock: pdfminer-six 20240706, unstructured 0.17.2, langchain-community 0.3.21, llama-index-readers-file 0.4.7) the upload route restai/routers/project

# apocas/restai
At the past-pin commit (poetry.lock: pdfminer-six 20240706, unstructured 0.17.2, langchain-community 0.3.21, llama-index-readers-file 0.4.7) the upload route restai/routers/projects.py:564-590 `/projects/{id}/embeddings/ingest/upload` copies the file into `tempfile.NamedTemporaryFile(delete=False)` (random name, not returned) and never uses the client filename for the path. Auth: project user. No attacker-known path. Worktree: ~/vexds-work/realapps/apocas__restai-a3fe7e4.
