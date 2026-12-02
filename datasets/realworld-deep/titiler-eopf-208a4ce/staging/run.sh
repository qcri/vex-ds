#!/bin/bash
# For each n: SYNTH writes a PoC for the staged real app (vexds synth --app-from), staged unedited as
# app/poc.py; vexds build verifies it. Code: ../VEXDS-runb4 (taint-param + #93 + #94 + #95 + experiment).
# From round 9: Code: ~/vexds-work/wt-eopf8 = runb4 5bcfe0c + the staged-app V_spec fallback (claude/realapp-transitive-spec),
# and the PoC prompt sees fsspec's source (../sources, written by poc-source-exp/sink_source.py with claude/reach-lazy-module).
# (Same procedure as realapps/titiler-multidim/pipeline/run.sh, which admitted that app on 2026-10-27.)
P=$(cd "$(dirname "$0")" && pwd)
C=$HOME/vexds-work/wt-eopf8
cd $C || exit 1
set -a; . $HOME/VEXDS/.env >/dev/null 2>&1; set +a
export PYTHONPATH=$C/src VEXDS_SINK_SOURCE_DIR=$(dirname $P)/sources
for n in "$@"; do
  timeout 900 $HOME/VEXDS/.venv-host/bin/python -m vexds synth --seed $P/seed.yaml --target poc --app-from $P/app --out $P/synth-$n > $P/synth-$n.log 2>&1
  poc=$(find $P/synth-$n -name 'poc.py' | head -1)
  [ -n "$poc" ] || { echo "$(date +%H:%M) $n SYNTH: no poc.py ($(tail -1 $P/synth-$n.log | cut -c1-200))" >> $P/run.out; continue; }
  cp "$poc" $P/app/poc.py
  timeout 3600 $HOME/VEXDS/.venv-host/bin/python -m vexds build --seeds $P/seed.yaml --out $P/build-$n > $P/build-$n.log 2>&1
  adm=$(grep -c "admitted affected" $P/build-$n.log)
  echo "$(date +%H:%M) $n build rc=$? admitted=$adm | $(grep -E 'attempt|staged affected|fixed run' $P/build-$n.log | tail -2 | cut -c1-220 | tr '\n' ' ')" >> $P/run.out
done
echo "$(date +%H:%M) done" >> $P/run.out
