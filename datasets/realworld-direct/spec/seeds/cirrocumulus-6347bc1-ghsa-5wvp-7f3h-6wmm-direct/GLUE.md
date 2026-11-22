# Deployment glue notes: cirrocumulus-6347bc1-ghsa-5wvp-7f3h-6wmm-direct

Moved out of `app/app.py` on 2026-11-22 so the shipped samples carry no comment or docstring
(they described the request path to the vulnerable call; NAT reads the app's files). Line numbers
refer to the file before the move.

## Docstring of the module (line 1)

```text
Deployment glue for lilab-bcb/cirrocumulus at 6347bc1 (tag 1.1.57, 2023-09-29); the package's code is unchanged.

Builds the server exactly as `cirro serve --upload <dir>` does (cirrocumulus/serve.py: cached_app() =
create_app() + configure_app()), but runs it in this process with Flask's server on 127.0.0.1:5000 instead of
gunicorn workers. No CIRRO_AUTH_CLIENT_ID, so serve.configure_app picks NoAuth (every request is user "").
The database is the app's own MongoDb class; CIRRO_TEST (the switch cirrocumulus's tests use) makes it take
mongomock's in-memory client (cirrocumulus/mongo_db.py:35), so no MongoDB server is needed. CIRRO_UPLOAD is a
fresh local directory, which turns on dataset file upload (cirrocumulus/api.py: upload_file).

Request shape (the seed's poc block declares only the upload):
  1. POST /api/dataset, multipart/form-data: form field `name` (any non-empty string) and file part `file`
     with a filename ending ".parquet". The file is saved to <CIRRO_UPLOAD>/<filename> and registered;
     answers 200 {"id": "<24-hex dataset id>"}.
  2. POST /api/data, JSON {"id": "<that id>"}: the dataset is read with pyarrow.parquet.read_table
     (cirrocumulus/parquet_dataset.py:21). A harmless parquet answers 200 {}.
     (GET /api/schema?id=<id> also reads it, with pyarrow.parquet.ParquetFile.)
```

## Comments

- line 21: `# serve.py DEFAULT_DB_URI`
