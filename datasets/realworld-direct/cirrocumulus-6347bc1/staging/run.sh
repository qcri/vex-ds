#!/bin/bash
# cirrocumulus 6347bc1 (tag 1.1.57), pyarrow CVE-2023-47248 (DIRECT: cirrocumulus -> pyarrow.parquet.read_table, pyarrow 13.0.0), Python 3.11. Local only.
# The staged app ships no poc.py, so `vexds build` writes the PoC (staged_poc_loop, up to --retry-poc
# attempts, each told why the last was rejected), with the advisory and the code around the sink.
# Code: ~/VEXDS-run38 ad8a806 (= f24deb1 + the frameless-thread audit fix 5320cb9), from 14:45 2026-11-05.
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
