#!/bin/bash
# For each n: SYNTH writes a PoC for the staged app (vexds synth, after #67), staged unedited as
# app/poc.py; vexds build verifies it (after #71: V_spec/V_stat over every app file).
P=$1; shift
cd /export/home/cshalby/VEXDS-run
for n in "$@"; do
  rm -rf $P/synth-$n $P/build-$n
  PYTHONPATH=$PWD/src timeout 900 python -m vexds synth --seed $P/seed.yaml --target poc --app-from $P/app --out $P/synth-$n > $P/synth-$n.log 2>&1
  poc=$(find $P/synth-$n -name 'poc.py' | head -1)
  [ -n "$poc" ] || { echo "$n SYNTH: no poc.py ($(tail -1 $P/synth-$n.log | cut -c1-200))"; continue; }
  cp "$poc" $P/app/poc.py
  PYTHONPATH=$PWD/src timeout 3000 python -m vexds build --seeds $P/seed.yaml --out $P/build-$n > $P/build-$n.log 2>&1
  v=$(find $P/build-$n -name verdict.json | head -1)
  python3 -c "
import json; d=json.load(open('$v'))['verdict']; e=d['evidence']
print('$n', 'admitted=',d['admitted'], '| spec:', e['v_spec']['detail'][:120], '| dyn:', e['v_dyn']['detail'][:200])" 2>/dev/null || echo "$n no verdict: $(grep -E 'ERROR|crashed|Error' $P/build-$n.log | head -2 | cut -c1-200)"
done
