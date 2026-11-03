#!/bin/bash
# Batch 5 build (2026-11-03): the 9 path-traversal seeds verified by `vexds seed recipe`, 5 lanes.
# Code: ../VEXDS-runb4 = taint-param + #93 + #94 + #95 + the two source-in-prompt EXPERIMENT commits
# (same code as the recipe checks, so the images are reused).
B=$HOME/vexds-work/batch5-path-build-2026-11-03
H=$HOME/vexds-work/harvest-b5-path-2026-11-02
log() { echo "$(date +%H:%M:%S) $*" >> $B/progress.txt; }
set -a; . $HOME/VEXDS/.env >/dev/null 2>&1; set +a
cd $HOME/VEXDS-runb4 || exit 1
export PYTHONPATH=$HOME/VEXDS-runb4/src VEXDS_SINK_SOURCE_DIR=$B/sources
mkdir -p $B/build
lane() { local name=$1; shift; local seeds=""; for s in "$@"; do seeds="$seeds,$H/seeds/$s"; done
  $HOME/VEXDS/.venv-host/bin/python -m vexds build --seeds "${seeds#,}" --out $B/build/$name > $B/build-$name.log 2>&1; log "build $name rc=$?"; }
log start
lane lane1 mako-cve-2026-41205 python-liquid-cve-2026-45017 &
lane lane2 copier-cve-2025-55214 copier-cve-2026-34726 &
lane lane3 jaraco.context-cve-2026-23949 luigi-cve-2024-21542 &
lane lane4 flask-reuploaded-cve-2026-27641 mistune-cve-2026-59924 &
lane lane5 linuxfabrik-lib-cve-2026-73974 &
wait
log "all done"
