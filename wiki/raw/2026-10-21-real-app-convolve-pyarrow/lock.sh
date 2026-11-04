#!/bin/bash
# Resolve the app's declared requirements into a fully pinned lock (pip freeze), python 3.11.
B=$(cd "$(dirname "$0")" && pwd)
docker run --rm -u $(id -u):$(id -g) -e HOME=/tmp -v "$B":/w python:3.11-slim sh -c \
  'python -m venv /tmp/v && /tmp/v/bin/pip install --quiet --disable-pip-version-check -r /w/declared-requirements.txt && /tmp/v/bin/pip freeze > /w/app/requirements.lock'
