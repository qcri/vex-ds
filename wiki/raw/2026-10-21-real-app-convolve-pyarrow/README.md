# A real app through the pipeline: Convolve, pyarrow CVE-2023-47248, 2026-10-21

**Live project (hemanthm1234/Convolve): run locally only, not reported, not in the dataset; disclosure rule (#23).
The generated PoC is not committed.** Everything ran under `/local/cshalby-vexds/realapps/convolve/`.

- `seed.yaml`: current seed format with an `app:` block (the app's `app.py` unchanged, `requirements.lock` resolved
  from its `declared-requirements.txt` by `lock.sh`; pyarrow 13.0.0, fixed 14.0.1). Transitive in code (the app calls
  `pandas.read_parquet`, which calls pyarrow), so `reach_via: [pandas.read_parquet]`. V_stat semgrep, advisory.
- `synth.poc.json`: `vexds synth --target poc --app-from app/` (SYNTH's PoC prompt rho_poc_v1, claude-opus-4-6,
  4,249 + 3,187 tokens). `vexds build --seeds seed.yaml` (no `--synthesize`: the real app is staged with that PoC).
- `verdict.json`, `metrics.json`, `build.log`: **not admitted** (one staged attempt).

| Probe | Result |
|---|---|
| runnable, poc_delivered | yes: `POST /api/upload` answered 200 |
| library_reach (pyarrow `read_table`) | yes |
| fs_region (the effect) | no: no file in the watched directory |
| poc_client (PoC audit) | no: one `ctypes.dlopen`, the PoC loading pyarrow to write its Parquet file |
| V_spec | no, a seed error: `pd.read_parquet` instead of `pandas.read_parquet` (fixed afterwards: 4 calls found) |
| V_stat (advisory) | no semgrep finding for `parquet.read_table` (the app calls pandas) |

The `poc_client` failure is general: CVE-2023-47248 is a malicious Parquet/Arrow file, which cannot reasonably be
written without pyarrow, so no PoC for it passes the audit as it stands. Jawed's F07 (MegaTTS3, torch) met the same
audit and got around it with a stdlib pickle; that does not exist for Parquet. Asked on #5 (2026-10-21) whether to add
the allow-list F07 proposed.
