#!/bin/bash
# LegalAssistant f410a2d (FastAPI, ai-lawyer/), pdfminer.six CVE-2025-64512 (transitive: api_server.py -> pdfplumber 0.11.5 -> pdfminer.six 20231228), Python 3.12. Local only.
# The staged app ships no poc.py, so `vexds build` writes the PoC (staged_poc_loop, up to --retry-poc
# attempts, each told why the last was rejected), with the advisory and the code around the sink.
# Code: ~/VEXDS-run38 4920a60 (PoC audit: exact distribution files, only code-running unpickles count).
# Before a run that counts: rmi every -v0-2-0 image (the harness image copies src/ at build time); done 2026-11-05 17:07, see ../../rmi-log.txt.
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
