NO: FastAPI server (server/app.py) does NL search over a JSONL; the lead xarray open is a pipeline script on a fixed EMBEDDINGS_PATH.

Repo yashsmehta/ScholarBoard-ai (current, default-branch head) @ ad39564 (2026-11-02). Clone: ~/vexds-work/realapps/yashsmehta__ScholarBoard-ai
fsspec pin (lead): uv.lock 2026.2.0 (huggingface-hub, torch)

App: yes, server/app.py (FastAPI /api/nl-search). No xarray/fsspec use in the server.
scholar_board/pipeline/build.py:181 xr.open_dataset(EMBEDDINGS_PATH), constant. fsspec only via HF/torch.
