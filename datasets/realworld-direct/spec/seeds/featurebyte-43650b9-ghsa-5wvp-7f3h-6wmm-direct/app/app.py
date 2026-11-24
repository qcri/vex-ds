import os
import tempfile

_home = tempfile.mkdtemp(prefix="featurebyte-home-")
os.environ.setdefault("FEATUREBYTE_HOME", _home)
os.environ.setdefault("STORAGE_TYPE", "local")
os.environ.setdefault("REDIS_URI", "memory://")
os.environ.setdefault("MONGODB_URI", "mongodb://127.0.0.1:1/?serverSelectionTimeoutMS=2000")

import mongomock
import uvicorn
from celery.backends.mongodb import MongoBackend
from mongomock_motor import AsyncMongoMockClient

import featurebyte.persistent.mongo as fb_mongo

fb_mongo.MONGODB_CLIENT = AsyncMongoMockClient()

_celery_results_client = mongomock.MongoClient()


def _in_memory_connection(self):
    self._connection = _celery_results_client
    return self._connection


MongoBackend._get_connection = _in_memory_connection

from featurebyte.app import app

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
