# pandas -> fsspec ReferenceFileSystem reachability (GHSA-27vj-qcqg-25rc), read 2026-12-02

Conclusion: REACHABLE. A user string `reference://::http://host/ref.json` passed as the path to pd.read_csv /
read_json / read_excel / read_parquet reaches `fsspec.open` (or `fsspec.core.url_to_fs` for read_parquet) in
pandas >= 1.1.0 (2020-07-28) through 3.1.0 (current), with no storage_options needed and no allowlist. pandas 1.0.x
and older never call fsspec (s3/gcs only). The shorter form `reference::http://...` passes pandas' check only in
1.1.x-1.3.x and >= 3.0.0; in 1.4.0-2.3.x only the `reference://::<inner url>` form is recognised.
Extra conditions in the app's environment: fsspec installed (pandas never requires it; it is an optional extra),
jinja2 installed (fsspec imports it lazily in _process_references1/_process_gen; no jinja2 -> ImportError, no
render), and for an http inner URL aiohttp (fsspec HTTPFileSystem). Not run: read from source only.

Sources: pandas git clone (blobless, no checkout) ~/vexds-work/realapps/pandas-dev__pandas, files read with
`git show <tag>:<path>`; fsspec 2025.7.0 source in ~/vexds-work/realapps/titiler-eopf-208a4ce/hostvenv/.../fsspec.

## 1. pandas/io/common.py: the shared gate
All four readers end in `_get_filepath_or_buffer` (named `get_filepath_or_buffer` in 1.1.x):
1. `is_url(path)` (http-like schemes from urllib `uses_relative+uses_netloc+uses_params`) goes to urllib, not fsspec.
   "reference" is not in that set, so this branch is skipped (v3.1.0 common.py:157-171 is_url, :395 branch).
2. `is_fsspec_url(path)` -> `fsspec.open(path, mode=..., **(storage_options or {}))`.

| pandas | is_fsspec_url test | `reference://::http://h/r.json` | `reference::http://h/r.json` | fsspec call |
|---|---|---|---|---|
| <= 1.0.x | (function absent; s3/gcs only, v1.0.0 common.py:144-190) | no fsspec | no fsspec | none |
| 1.1.0-1.3.x | `"://" in url and not url.startswith(("http://","https://"))` (v1.1.0 common.py:140-149) | yes | yes | v1.1.0 common.py:192, 221 `fsspec.open(` |
| 1.4.0-2.3.x | `_RFC_3986_PATTERN = ^[A-Za-z][A-Za-z0-9+\-+.]*://` (v1.4.0 :63, :242; v2.2.0 :77, :292) | yes | no (treated as a local path) | v2.2.0 common.py:398, 430 (v2.3.0 same lines) |
| 3.0.0-3.1.0 | `_FSSPEC_URL_PATTERN = ^[A-Za-z][A-Za-z0-9+\-+.]*(::[A-Za-z0-9+\-+.]+)*://` (v3.0.0 :71; v3.1.0 :72, :287-296), added by 95280573e1 "Recognize chained fsspec URLs (#61041)" | yes | yes | v3.1.0 common.py:421, 453 (retry with anon=True at :465 only on botocore errors) |

No storage_options requirement: `fsspec.open(..., **(storage_options or {}))`. The only `storage_options` ValueError
(v3.1.0 :478-481) is for non-fsspec paths. The only http block is the `startswith(("http://","https://"))` test,
which does not apply because the string starts with `reference`.

## 2. Per reader
- read_csv: TextFileReader._make_engine -> get_handle (v3.1.0 parsers/readers.py:2988) -> common.py:776
  `_get_filepath_or_buffer`. In 1.1.x parsers.py calls get_filepath_or_buffer directly. Same gate.
- read_json: `_get_data_from_filepath`: 1.3-2.x calls get_handle when `is_url or is_fsspec_url or file_exists`
  (v1.3.0 json/_json.py:708-712, v2.2.0 :940-942); 3.x calls get_handle unconditionally (v3.1.0 :1198-1212).
  1.1.x uses get_filepath_or_buffer (v1.1.0 :593). Same gate.
- read_excel: ExcelFile/inspect_excel_format -> get_handle (v1.2.0 excel/_base.py:938, v2.2.0 :1402,
  v3.1.0 :1511); 1.1.x `get_filepath_or_buffer` (v1.1.0 :344). Same gate. (Note: the RCE happens while the
  filesystem is constructed, before pandas sees whether the bytes are a valid workbook.)
- read_parquet (own path, pandas/io/parquet.py `_get_path_or_handle`): if `is_fsspec_url(path)` and no filesystem:
  1.1.0 pyarrow engine `fsspec.core.url_to_fs(path)` (v1.1.0 parquet.py:103-108; fastparquet engine
  `fsspec.open` :203-206); 1.2-1.5 `fsspec.core.url_to_fs` (v1.2.0 :63-66, v1.3.0 :80-83);
  2.x/3.x first try `pyarrow.fs.FileSystem.from_uri(path)` and fall back to `fsspec.core.url_to_fs` on
  TypeError/ArrowInvalid (v2.2.0 parquet.py:111-123; v3.1.0 :123-148, catches pa.ArrowException). pyarrow does
  not know a "reference" scheme, so it should raise ArrowInvalid and fall through (expected from pyarrow's
  scheme list; not run). Same reachability via url_to_fs, which also builds the chained filesystem.

## 3. fsspec side (2025.7.0, read; same mechanism as the admitted titiler-eopf case, NOTES.md 2026-11-03)
- `fsspec.open` -> `open_files` -> `get_fs_token_paths` (core.py:615) -> `_un_chain` (core.py:331-367) splits on
  "::" into `reference://` and `http://host/ref.json`, then builds `filesystem("reference", fo="http://host/ref.json",
  target_protocol="http", target_options={})` (core.py:659-667). `url_to_fs` does the same (core.py:369-413).
- `ReferenceFileSystem.__init__` (implementations/reference.py:614): `fo` is a str -> `url_to_fs(fo)`, `isfile`,
  `json.load` (:696-706) -> `_process_references` (:977) -> `_process_references1` (:999): `templates` rendered
  via `jinja2.Template` (:1006-1007, :1032-1044), `gen` entries via `_process_gen` `jinja2.Template(gen["key"])...
  .render(...)` (:1046-1071). This happens in the constructor, i.e. inside pandas' fsspec.open/url_to_fs call,
  before any data is read, so the reader's later error (bad path / bad format) comes after the side effect.
- Inner URL options for a PoC: `http://` (needs aiohttp; attacker-hosted JSON, as in titiler-eopf), or `file:///`
  of a file the attacker can place (e.g. via an upload in the same app). A `data:` inner URL might avoid any
  server (fsspec registry has "data") but is untested here.

## 4. What this means for app screening
Any pandas >= 1.1 app that passes a request string as the reader path, with fsspec < 2026.6.0 AND jinja2 installed,
is a 2-hop candidate (app -> pandas -> fsspec). Flask/Django/FastAPI-with-templates apps already have jinja2. fsspec
often arrives indirectly (s3fs, gcsfs, dask, datasets, huggingface_hub, gradio). For pandas 1.4-2.3 the app must not
prefix or rewrite the string (e.g. no `"https://" + x`, no `os.path.join(dir, x)`), and must not check
`startswith("http")` (that check alone blocks it, since the URL must start with `reference://`).
Additional source of fsspec + jinja2: torch >= 2.1.0 lists both in install_requires (pytorch setup.py at v2.1.0,
lines 1142-1146), so any torch app from late 2023 on has them; torch does not bring aiohttp. Without aiohttp the
http inner URL fails with ImportError when HTTPFileSystem is built (before the reference JSON is read), so such an
app needs the `data:` inner form (unverified) or a `file://` path the attacker can write.
An app that pre-checks `url.startswith('http')` and only then fetches with requests, sending everything else to the
reader (e.g. yangzj21/ChatExosome main.py:73-84), does not block `reference://...`; an app that always calls
requests.get(url) first and returns on error does (requests raises InvalidSchema).

## 5. Inner URL without aiohttp: `data:` (read from fsspec 2025.7.0 source, not run)
`reference://::data:application/json;base64,<b64 of the reference JSON>`:
- pandas: matches the is_fsspec_url pattern in every version >= 1.1 (starts with `reference://`).
- `_un_chain` (core.py:331-367): splits on "::"; the second bit has ':' so it is kept as is; `split_protocol` returns
  protocol "data" for a `data:` prefix (core.py:548-560); `AbstractFileSystem._strip_protocol` only strips
  `data://` / `data::` (spec.py:188-204), so the path stays `data:application/json;base64,...` (avoid a trailing '/').
- `ReferenceFileSystem.__init__` -> `url_to_fs(fo, protocol='data')` -> `DataFileSystem.isfile` -> `info`
  (implementations/data.py: splits on ',' and ':', base64-decodes) is True -> `fsspec.open(fo)` -> BytesIO ->
  `json.load` -> `_process_references` -> jinja2 render. No network and no aiohttp needed, only fsspec (with the
  'data' registry entry, present in 2025.7.0; the first fsspec release that has it was not checked) and jinja2.
