#!/bin/bash
# Batch 4 build (2026-11-01): the 4 seeds verified by `vexds seed recipe`, one per lane.
# Code: ../VEXDS-runb4 = taint-param + main 58b1539 + fast-verify 7d93a3f + the two source-in-prompt EXPERIMENT commits.
B=$HOME/vexds-work/batch4-build-2026-11-01
H=$HOME/vexds-work/harvest-b4-2026-11-01
log() { echo "$(date +%H:%M:%S) $*" >> $B/progress.txt; }
set -a; . $HOME/VEXDS/.env >/dev/null 2>&1; set +a
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^vexds.*[-_]v0-2-0$' | xargs -r docker rmi >/dev/null 2>&1
cd $HOME/VEXDS-runb4 || exit 1
export PYTHONPATH=$HOME/VEXDS-runb4/src VEXDS_SINK_SOURCE_DIR=$B/sources
mkdir -p $B/build
lane() { $HOME/VEXDS/.venv-host/bin/python -m vexds build --seeds "$H/seeds/$1" --out $B/build/$2 > $B/build-$2.log 2>&1; log "build $2 $1 rc=$?"; }
log start
lane jw.util-cve-2020-13388 lane1 &
lane langgraph-checkpoint-cve-2026-27794 lane2 &
lane linuxfabrik-lib-cve-2026-55426 lane3 &
lane transmute-core-cve-2023-47204 lane4 &
wait
log "all done"
