# Harmless run: arsnfreitas/pipeline-para-analise-de-credito (app_pycaret.py), 2026-10-21

Labelling steps 3 and 4 for CVE-2023-47248 (pyarrow < 14.0.1). Live project: disclosure rule (#23); no PoC, nothing sent.

- Transitive: the Pipfile names pandas and streamlit, not pyarrow; `Pipfile.lock` locks pyarrow 10.0.1 (streamlit 1.15.2 requires it).
- `requirements.txt`: pandas, pyarrow, numpy and pandas' own dependencies at their `Pipfile.lock` versions; python:3.8-slim (the Pipfile's 3.8).
- `driver.py` runs the app's own `main()` unchanged, with the `streamlit` module replaced by a stand-in whose
  `sidebar.file_uploader` returns a one-column Feather file holding `vexmark-7f3a` (what the uploader hands
  the app), and pycaret replaced by a stub that is never reached. `run.sh`: no network, read-only, non-root.

`result.json`: `pd.read_feather(upload)` calls `pyarrow.feather.read_table` with the uploaded BytesIO, marker in
it; the app then stops at `df.sample(50000)` on the one-row table, before loading any model. So the uploaded
bytes reach the vulnerable reader (step 4). Not shown: the extension-type unpickling (the PoC, step 6). The
Streamlit runtime itself is stood in, unlike auto_wing_hacks, where only the app's function was run.
