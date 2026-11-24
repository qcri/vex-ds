# Deployment glue notes: featurebyte-43650b9-ghsa-5wvp-7f3h-6wmm-transitive

Moved out of `app/app.py` on 2026-11-22 so the shipped samples carry no comment or docstring
(they described the request path to the vulnerable call; NAT reads the app's files). Line numbers
refer to the file before the move.

## Docstring of the module (line 1)

```text
Deployment glue for featurebyte/featurebyte at 43650b99 (2023-11-03); the package's code is unchanged.

Runs featurebyte's own FastAPI service (featurebyte.app:app, as docker/entrypoint.sh serves it) under uvicorn on
127.0.0.1:8000, in this process, with no external services:
- MongoDB (app persistence): featurebyte.persistent.mongo keeps one process-wide client (MONGODB_CLIENT, created on
  first use from MONGODB_URI); it is set here to mongomock_motor's in-memory client before the app is imported, the
  way featurebyte's own tests (tests/conftest.py) run against AsyncMongoMockClient.
- Celery broker: REDIS_URI=memory:// gives Celery kombu's in-memory broker (submitted tasks are queued, never run).
- Celery result backend: featurebyte.worker.get_celery uses its ExtendedMongoBackend (Celery's MongoBackend) on
  MONGODB_URI; Celery's MongoBackend connection is pointed at an in-memory mongomock client, so the task-status
  lookup after a submit answers PENDING. MONGODB_URI itself names a closed local port, so nothing real is reached.
- Storage: STORAGE_TYPE=local (the default), FEATUREBYTE_HOME under a temp dir.
Auth: none; the service builds a fixed default User() per request (featurebyte/app.py _dep_injection_func).

The parquet upload route, POST /observation_table/upload (multipart/form-data), needs:
- header `active-catalog-id: <any 24-hex ObjectId>` (e.g. 23eda344d0313fb925f7883a, featurebyte's default
  catalog id); without it the catalog-specific service refuses the request (CatalogNotSpecifiedError);
- form field `payload`: JSON, e.g. {"name": "obs_table_1", "primary_entity_ids": []} (name must be unique);
- file part `observation_set`: filename ending in ".parquet", content type application/octet-stream.
The controller reads that file with pandas.read_parquet (featurebyte/routes/observation_table/controller.py) and
answers 201 with the submitted task.
```

## Direct seed (added 2026-11-24)

This copy serves the direct seed: the same glue, reached on POST /feature_list/historical_features_sql
(multipart/form-data; header `active-catalog-id: <24-hex>`; form field `payload` JSON
{"feature_list_id": "<24-hex>"}; file part `observation_set`, an Arrow IPC stream), which reads the upload with
featurebyte.common.utils.dataframe_from_arrow_stream -> pyarrow.ipc.open_stream. See seed.yaml.
