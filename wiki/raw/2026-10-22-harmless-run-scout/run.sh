#!/bin/bash
# run.sh <run dir> <python image>: no network, app copied to a scratch dir in the container, non-root
R=$1; IMG=$2
docker run --rm --network none -u $(id -u):$(id -g) -e HOME=/tmp -e PYTHONPATH=/pkgs:/common \
  --tmpfs /work:rw,exec,size=200m -v "$R/pkgs":/pkgs:ro -v "$R/app":/app_ro:ro -v "$R/driver.py":/driver.py:ro \
  -v "$(dirname "$0")":/common:ro $IMG sh -c 'cp -r /app_ro/. /work/ && cd /work && python /driver.py'
