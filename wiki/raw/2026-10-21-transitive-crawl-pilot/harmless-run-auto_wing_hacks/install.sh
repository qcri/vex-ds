#!/bin/bash
# Install the app's locked closure for pandas/pyarrow/streamlit into ./pkgs (wheels only, nothing run).
R=$(cd "$(dirname "$0")" && pwd)
docker run --rm -u $(id -u):$(id -g) -e HOME=/tmp -v "$R":/w python:3.11-slim \
  pip install --quiet --disable-pip-version-check --no-deps --prefer-binary --target /w/pkgs -r /w/requirements.txt
