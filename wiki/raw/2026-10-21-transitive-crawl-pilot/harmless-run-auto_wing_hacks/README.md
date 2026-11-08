# Harmless run: Sivolc2/auto_wing_hacks (streamlit_agent/chat_pandas_df.py), 2026-10-21

Labelling steps 3 and 4 (`wiki/suggestions/real-world-labelling.md`) for CVE-2023-47248 (pyarrow < 14.0.1).
Live project: disclosure rule (#23); no PoC, nothing sent.

- `requirements.txt`: the closure of streamlit, pandas and pyarrow in the app's `streamlit_agent/poetry.lock`
  (85 packages; pandas 2.0.3, pyarrow 12.0.1, streamlit 1.25.0), installed by `install.sh` into python:3.11-slim.
- `driver.py` runs the app's own `file_formats` table and `load_data` (taken unchanged from the file by AST)
  on a one-column Parquet file holding the marker `vexmark-7f3a`, named `upload.parquet` as Streamlit's
  uploader would pass it, and traces calls into pyarrow's Parquet code.
- `run.sh`: no network, read-only mounts, non-root. Docker cannot mount the NFS home here; runs live under `/local`.

`result.json`: `pyarrow.parquet.core.read_table` is called with the uploaded BytesIO, and the marker is in it;
the returned DataFrame carries the marker. So the uploaded bytes reach the vulnerable reader (step 4: the
attacker controls the argument). Not shown: the extension-type unpickling itself (that is the PoC, step 6).
The app also loads uploaded pickles with `pd.read_pickle`, a separate issue not pursued.
