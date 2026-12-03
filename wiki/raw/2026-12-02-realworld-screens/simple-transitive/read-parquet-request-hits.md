NO: hits from the 'read_parquet request.args url' / 'read_parquet Query url FastAPI' searches (pair A via read_parquet, pair B via uploads). Almost all are 2024-2026 code (pyarrow resolves >= 14.0.1) and read server-side or prefixed paths:
- InseeFrLab/hackathon-ntts-2025 app/main.py:154-157: url = f'https://minio.lab.sspcloud.fr/...' (https prefix -> urllib, not fsspec).
- rajautara/ai mcp_server.py:131-143: MCP tool read_parquet(file_path) checks Path(file_path).exists() first (blocks URLs); operator-run MCP server.
- MatiasDW/Titulo-CostBench app/blueprints/api_v1.py:13-16: os.path.join(DATA_DIR, rel) + os.path.exists.
- pycaret/pycaret services/api plots.py:196-207: path from the app's DataSource row (its own stored upload path).
- ServiceNow/SyGra studio/api.py:1238-1241, Icar0S/SmartDataTest src/gold/routes.py:208-209, mikamikasuki/forest services/api/resources.py:313-315 (safe_path): server-side task/output paths.
- whrc/RTSmapping_v2 review/app.py:113-121: manifest URI from env REVIEW_MANIFEST.
- graphrag UIs (severian42/GraphRAG-Local-UI, wade1010/graphrag-ui, win4r/GraphRAG4OpenWebUI, JKLeGend/graphrag-api): fixed artifact tables under input_dir; 2024.
- man-group/dtale, openml/openml.org, lilab-bcb/cirrocumulus: already admitted. rogerlew/wepppy: screened in screen-fsspec-2026-11-05.
- Uploads read as BytesIO (ShashankRapolu07/ResearchPaL, Vamsi2198/*, daviruy61/projeto-avd, nektcom/data-api-server, srthkdev/tds-project2, YMM19212/OmniRAG, juxgen2/easy-parquet-reader, attila-balint-kul/enfobench): right pair B shape but all created 2024-2026 (pyarrow fixed).
