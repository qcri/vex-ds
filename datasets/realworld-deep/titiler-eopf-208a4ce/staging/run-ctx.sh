#!/bin/bash
# From 2026-11-03 (round 12 on): the staged app ships no poc.py, so `vexds build` writes the PoC
# itself (staged_poc_loop: up to --retry-poc attempts, each told why the last was rejected), with
# the advisory text (seed.yaml cve.advisory_text, from `vexds seed advisory`) and the installed code
# around the sink in the prompt (build/context.py).
# Code: ~/vexds-work/wt-eopf-ctx = claude/poc-context 3216d61 (on claude/reach-lazy-module)
#   + origin/claude/fast-verify, manifest-extra-reqs, pip-cache (#93 #94 #95)
#   + the staged-app V_spec fallback (claude/realapp-transitive-spec, uncommitted there).
# usage: run-ctx.sh <round> [retry_poc]
P=$(cd "$(dirname "$0")" && pwd)
C=$HOME/vexds-work/wt-eopf-ctx
cd $C || exit 1
set -a; . $HOME/VEXDS/.env >/dev/null 2>&1; set +a
export PYTHONPATH=$C/src
n=$1; r=${2:-5}
[ ! -e $P/app/poc.py ] || { echo "app/poc.py exists: the build would use it, not Synth" >&2; exit 1; }
timeout 7200 $HOME/VEXDS/.venv-host/bin/python -m vexds build --seeds $P/seed.yaml --retry-poc $r --out $P/build-$n > $P/build-$n.log 2>&1
rc=$?
echo "$(date +%H:%M) $n ctx build rc=$rc retry_poc=$r admitted=$(grep -c 'admitted=True' $P/build-$n.log) | $(grep -E 'PoC context|attempt [0-9]+\.[0-9]+:' $P/build-$n.log | cut -c1-200 | tr '\n' ' ')" >> $P/run.out
