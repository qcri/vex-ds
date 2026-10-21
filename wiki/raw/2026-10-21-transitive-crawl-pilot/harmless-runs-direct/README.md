# Harmless runs on the five direct pyarrow candidates, 2026-10-21

Labelling steps 3 and 4 for CVE-2023-47248 (pyarrow < 14.0.1). Live projects: disclosure rule (#23); no PoC, nothing sent.
Each app is installed at the pins it declares (`requirements.txt`, pip resolving what they leave open;
`common/install.sh`) and run with no network, its files copied into a scratch dir, non-root (`common/run.sh`).
`common/trace_arrow.py` records calls into pyarrow's Parquet/Feather/IPC code; the test file (a one-column
table holding `vexmark-7f3a`) is built **before** tracing starts, so `calls_with_marker` lists only reads.

| App | Driver | pyarrow | Result |
|---|---|---|---|
| hemanthm1234/Convolve | real `POST /api/upload` (Flask test client), app unchanged | 13.0.0 | **reaches** `parquet.read_table`; 200 "File uploaded successfully" |
| DaliaSmirnov/vistool | real `POST /uploader` (Flask test client); two local modules that import a private package (`beehive_infra`) stood in | 9.0.0 | **reaches** `parquet.read_table`; the app answers "wrong edges file!", a check it makes after reading |
| boostcamp…/final-project-level3-cv-06 | real `POST /create` (FastAPI TestClient, meta_db router unchanged); DB, utils and crud stood in | 11.0.0 | **reaches** `feather.read_feather` -> `read_table`; the app then logs `create_from_df is not defined` (the stood-in DB step, after the read) |
| fabianocastello/fca2web | the app's `analysis(file)` on a Feather file placed where `run()` writes uploads, with the globals `run()` sets; Streamlit, requests, seaborn, matplotlib, PIL stood in; placeholder `url_post_stat` | 12.0.1 | **reaches** `feather.read_feather` -> `read_table`; analysis completes |
| kylm-art/Vesta_transaction_fraud_detection | dashboard `predictions_page` with Streamlit stood in | 12.0.0 | **cannot run as declared**: pandas 2.1.0 does not import with numpy 2.1.0 ("numpy.dtype size changed", `vesta/result-import-error.txt`); the FastAPI route also needs python-multipart, which is not listed |

So 4 of 5 pass steps 3 and 4 (the upload reaches the vulnerable reader). Vesta's declared environment is
broken, so the upload code never runs as written: not affected as declared, but by a broken install, which
is none of the five justifications; recorded as such, not as a seed. Not shown for any app: the
extension-type unpickling (the PoC, step 6). Docker work lives under `/local` (Docker cannot mount the NFS home).
