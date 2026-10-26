#!/bin/bash
run() { # dsdir seeddir specyaml tag extra
  mkdir -p /tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/035b9621-083d-4577-baa5-8d69557d431d/scratchpad/vstat-exp/h/$4; cp -r /tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/035b9621-083d-4577-baa5-8d69557d431d/scratchpad/vstat-exp/cqlhome/. /tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/035b9621-083d-4577-baa5-8d69557d431d/scratchpad/vstat-exp/h/$4/ 2>/dev/null
  docker run --rm --user 1000:1000 -e HOME=/cqlhome -v /tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/035b9621-083d-4577-baa5-8d69557d431d/scratchpad/vstat-exp/h/$4:/cqlhome -v /tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/035b9621-083d-4577-baa5-8d69557d431d/scratchpad/vstat-exp:/exp -v /home/user/Documents/Vex-DS/vex-ds-v4/.claude/worktrees/vstat-one-engine/src:/w/src:ro -v /home/user/Documents/Vex-DS/vex-ds-v4/datasets:/data:ro -e PYTHONPATH=/w/src -e PATH=/opt/vexds-venv/bin:/opt/codeql:/usr/local/bin:/usr/bin:/bin --memory=5g --entrypoint python vexds-harness:base-py3.11-v0-2-0 /exp/vstat_exp.py /data/$1/$2 /data/$1/spec/seeds/$3 /exp/out/$4.jsonl $5 > /tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/035b9621-083d-4577-baa5-8d69557d431d/scratchpad/vstat-exp/out/$4.log 2>&1
}
export -f run
jobs=()
for y in /home/user/Documents/Vex-DS/vex-ds-v4/datasets/paper10-direct/spec/seeds/*.yaml; do b=$(basename $y .yaml); d=$(echo $b | tr _ -); echo "paper10-direct $d $b.yaml direct-$b --regen"; done > /tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/035b9621-083d-4577-baa5-8d69557d431d/scratchpad/vstat-exp/jobs.txt
for y in /home/user/Documents/Vex-DS/vex-ds-v4/datasets/paper10/spec/seeds/*.yaml; do b=$(basename $y .yaml); d=$(echo $b | tr _ -); echo "paper10 $d $b.yaml trans-$b"; done >> /tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/035b9621-083d-4577-baa5-8d69557d431d/scratchpad/vstat-exp/jobs.txt
cat /tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/035b9621-083d-4577-baa5-8d69557d431d/scratchpad/vstat-exp/jobs.txt | xargs -P 5 -L 1 bash -c 'run "$@"' _
echo ALLDONE
