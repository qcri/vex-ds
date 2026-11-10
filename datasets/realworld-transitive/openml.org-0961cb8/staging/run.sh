#!/bin/bash
# openml.org 0961cb8 (Flask backend), pyarrow CVE-2023-47248 (transitive: openml.org -> pandas.read_parquet -> pyarrow 8.0.0), Python 3.8. Local only.
# The staged app ships no poc.py, so `vexds build` writes the PoC (staged_poc_loop, up to --retry-poc
# attempts, each told why the last was rejected), with the advisory and the code around the sink.
# Code: ~/VEXDS-run38 ad8a806 (f24deb1 + frameless-thread audit fix), from 15:10 2026-11-05. Rounds 1-3: f24deb1 (= ~/VEXDS-rundtale 9bc662e + older-python a0fb6ae + the 3.8 uname fix 448cd8e).
# Before a run that counts: rmi every -v0-2-0 image (the harness image copies src/ at build time).
# usage: run.sh <round> [retry_poc]
P=$(cd "$(dirname "$0")" && pwd)
C=$HOME/VEXDS-run38
cd $C || exit 1
set -a; . $HOME/VEXDS/.env >/dev/null 2>&1; set +a
export PYTHONPATH=$C/src
n=$1; r=${2:-5}
[ ! -e $P/app/poc.py ] || { echo "app/poc.py exists: the build would use it, not Synth" >&2; exit 1; }
echo "$(date +%H:%M) $n start code=$(git -C $C rev-parse --short HEAD) retry_poc=$r" >> $P/run.out
timeout 7200 $HOME/VEXDS/.venv-host/bin/python -m vexds build --seeds $P/seed.yaml --retry-poc $r --out $P/build-$n > $P/build-$n.log 2>&1
rc=$?
echo "$(date +%H:%M) $n build rc=$rc admitted=$(grep -c 'admitted=True' $P/build-$n.log) | $(grep -E 'PoC context|attempt [0-9]+\.[0-9]+:' $P/build-$n.log | cut -c1-200 | tr '\n' ' ')" >> $P/run.out
