"""Deployment glue for featurebyte/featurebyte at 43650b99 (2023-11-03); the package's code is unchanged.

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
"""
import os
import tempfile

_home = tempfile.mkdtemp(prefix="featurebyte-home-")
os.environ.setdefault("FEATUREBYTE_HOME", _home)
os.environ.setdefault("STORAGE_TYPE", "local")
os.environ.setdefault("REDIS_URI", "memory://")
os.environ.setdefault("MONGODB_URI", "mongodb://127.0.0.1:1/?serverSelectionTimeoutMS=2000")

import mongomock  # noqa: E402
import uvicorn  # noqa: E402
from celery.backends.mongodb import MongoBackend  # noqa: E402
from mongomock_motor import AsyncMongoMockClient  # noqa: E402

import featurebyte.persistent.mongo as fb_mongo  # noqa: E402

fb_mongo.MONGODB_CLIENT = AsyncMongoMockClient()

_celery_results_client = mongomock.MongoClient()


def _in_memory_connection(self):
    self._connection = _celery_results_client
    return self._connection


MongoBackend._get_connection = _in_memory_connection

from featurebyte.app import app  # noqa: E402

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
