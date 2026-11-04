#!/bin/bash
# install.sh <run dir> <python image>: the app's declared pins, with pip resolving what they leave open
R=$1; IMG=$2
docker run --rm -u $(id -u):$(id -g) -e HOME=/tmp -v "$R":/w $IMG \
  pip install --quiet --disable-pip-version-check --prefer-binary --target /w/pkgs -r /w/requirements.txt
