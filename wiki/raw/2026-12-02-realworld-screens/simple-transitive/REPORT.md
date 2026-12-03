# Simple transitive real apps (pandas -> fsspec, pandas -> pyarrow): screen 2026-12-02

PANDAS-FSSPEC.md in 3 lines:
- Reachable: a request string `reference://::<inner url>` given to pd.read_csv/read_json/read_excel/read_parquet goes to fsspec.open / url_to_fs (pandas/io/common.py is_fsspec_url -> _get_filepath_or_buffer, e.g. v2.2.0 :292-300, :398, :430; v3.1.0 :287-296, :421, :453; read_parquet via parquet.py _get_path_or_handle url_to_fs) in pandas 1.1.0 through 3.1.0; pandas <= 1.0 never calls fsspec. No storage_options or http check blocks it.
- `reference::<inner>` passes only in 1.1-1.3 and >= 3.0 (1.4-2.3 need the `reference://::` form). The app needs fsspec < 2026.6.0 and jinja2 installed (pandas never requires fsspec); aiohttp only for an http inner URL.
- Without aiohttp the inner URL `data:application/json;base64,...` works by reading fsspec 2025.7.0 (no network); torch >= 2.1 and gradio/gradio_client bring fsspec + jinja2.

Counts (one file per repo; 5 files group several repos): STRONG 4, MAYBE 3, NO 42 files (37 single repos + 5 group files covering ~90 more repos).
Searches: 33 GitHub code searches (8 of them returned 0 because gh quoted multi-word queries as one phrase, 4 hit the rate limit), plus the unmaintained part of the old pyarrow-readers crawl (codefirst.jsonl, 283 files) for pair B. Hit files fetched read-only into search/files*, triage scripts in scripts/.

| pair | repo | commit | VERDICT | hops | route (<=25 words) | live? |
|---|---|---|---|---|---|---|
| B | Robin66014/DataQualityTool | 59448fb (2023-08-04) | STRONG | 2 | Dash dcc.Upload -> parse_contents -> pd.read_parquet(BytesIO(decoded)) (dashapp.py:138-140); pyarrow==12.0.1, pandas 1.5.2; nltk data to pre-stage | no |
| B | sutd-rms/fillet-flask | 042bf08 (2020-08-14) | STRONG | 2 | POST /train/ upload saved -> pd.read_parquet(saved path) (app.py:69-83); pyarrow 0.17.1, pandas 1.0.4; env HOME_SITE/FUNCTIONS_KEY dummies; py3.8 | no |
| B | msk-mind/luna-waystation | e959bf1 (2022-05-10) | STRONG | 2 | POST /datasets/<dsid>/segments/<sid> -> pd.read_parquet(request.files['segment_data']) (app.py:97-105); deps unpinned (pyarrow ~7/8); dummy S3 env | internal image |
| A | chinkan/wizledger-statement-processor | 8853bb4 (2025-11-01) | STRONG | 2 | POST /export_transactions {output} -> pd.read_json(output) (src/ui.py:90-94); fsspec+jinja2 via gradio; use data: inner (no aiohttp) | Docker image, not contacted |
| B | DaliaSmirnov/vistool | 71d47ad (2023-10-19) | MAYBE | 2 | POST /uploader edgesfile saved -> pd.read_parquet (app.py:57-61); pyarrow 9.0.0. Open: imports private beehive_infra at start | no |
| B | sethkimmel3/regrail | 06f4a3b (2023-06-12) | MAYBE | 2 | upload via /save-user-file, then /run-model block data-ref 'model_assets/../...' -> pd.read_parquet (app.py:41-51, 87-88, 150-153); pyarrow 10.0.0. Open: needs '..' | regrail.io (not contacted) |
| A | yangzj21/ChatExosome | cffda41a (2024-11-26) | MAYBE | 2 | POST /predict {data_url} not starting 'http' -> pd.read_csv(data_url) (main.py:73-84, 119-127). Open: no dependency file (torch -> fsspec) | no |
| A | niiicolai/00_data_parsing_server | c417f09d | NO | 2 | GET /csv.json?url -> pd.read_csv(url); no fsspec installed (no deps file) | no |
| A | VivekVardhan275/CleanSheetBackend | 10d1560b | NO | 2 | ?data_url / ?url -> pd.read_csv; ydata-profiling closure has no fsspec | Azure app, unknown |
| A | asdevsol/just-blr | 2ff873da | NO | 2 | GET /salary?file_path -> pd.read_excel; no fsspec | no |
| A | encoreunpseudo/OCR-Administratif | c8ebbdf1 | NO | 2 | GET /result?output=x.csv -> pd.read_csv; no fsspec | no |
| A | urban-toolkit/neural-3d | 612b27bf | NO | 2 | ?bph -> pd.read_csv in except branch; torch 1.13.1, no fsspec | no |
| A | Karthik-J23/..., abhishekmali9191/Python, Aman1496/..., mrugeles/..., omkarmutte/..., ayurvsrivastava/vm2, nadavlotan6-zz/PB-HH, dvdbisong/google-cloud-run | various | NO | 2 | form/args string -> pd.read_csv/read_excel, but no fsspec (or pandas < 1.1) | no |
| A | MikePfunk28/Databot-AI | HEAD | NO | - | requests.get(url) first; InvalidSchema returns before pd.read_csv | no |
| A+B | dangtrunganh/CyberspaceCombat, callistachang/SLMDash, CoastalResilienceExplorer/GeospatialServices | various | NO | - | no pyarrow/fsspec at the commit, app-written files only, or 2024 code without fsspec | no |
| B | ayushranjan2806/datachef, gemberth/IoT, Darel2214/ProIOT, jeremite/grouping, zuzg/drug-screening, titusss/Dataframe-Playground, werserk/TrueTechHack-2nd-place, marcosdh1987/dashboards, PortML/openml.org-docker | various | NO | - | no pyarrow, app-written parquet, S3/Mongo at start, constant path, or copy of admitted openml.org | no |
| B | AdejuT01/..., AaryanPalve5/..., IwkooO/..., EnzoZirotti/..., QuaRaion/MyData, brun0meira/dataloom, gedasv/..., readcoil/..., lpanigrahi/... | 2024+ | NO | 2 | upload -> read_parquet, but pyarrow fixed (>= 14.0.1) | no |
| B | attila-balint-kul/energy-forecast-benchmark-toolkit | 3b65bc47 (2023-06-28) | NO | 3 | library server_factory: POST /forecast -> pd.read_parquet(BytesIO) on pyarrow 12; handler in the library, not an app (3-hop lead) | no |
| A/B | groups: lerobot-visualize-dataset-html-copies (23 repos), constant-url-reads, read-parquet-request-hits, targeted-search-hits, other-cli-or-constant-hits | - | NO | - | https-prefixed or constant URLs, server-side paths, uploads only, CLI tools, 2024+ pyarrow | - |

Notes
- Clones made (all under ~/vexds-work/realapps/): pandas-dev__pandas (blobless, no checkout; read with git show), Robin66014__DataQualityTool, DaliaSmirnov__vistool, CoastalResilienceExplorer__GeospatialServices, sutd-rms__fillet-flask, sethkimmel3__regrail, msk-mind__luna-waystation, chinkan__wizledger-statement-processor. A clone of urban-toolkit/neural-3d grew past 1 GB (many <200k blobs); I stopped it and removed that partial directory (1003M, my own clone from this session), and read the repo via the API instead.
- Not done: nothing was installed or run; the `data:` inner URL and the pyarrow ArrowInvalid fall-through in read_parquet are from reading code only. sortinghatinf/pandas_dq deps (DataQualityTool) and cvxpy cp38 wheels (fillet-flask) not checked.
- Side findings (not part of the verdicts): CoastalResilienceExplorer/GeospatialServices commits GCS HMAC keys in two Dockerfiles; DataQualityTool and fillet-flask pickle-load client-influenced server paths.
