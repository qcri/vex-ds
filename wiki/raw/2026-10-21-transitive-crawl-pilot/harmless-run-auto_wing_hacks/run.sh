#!/bin/bash
# Run the driver with no network, read-only app and packages, non-root.
R=$(cd "$(dirname "$0")" && pwd)
docker run --rm --network none -u $(id -u):$(id -g) -e HOME=/tmp -e PYTHONPATH=/pkgs \
  -v "$R/pkgs":/pkgs:ro -v "$R/app":/app:ro -v "$R/driver.py":/driver.py:ro \
  python:3.11-slim python /driver.py
