#!/bin/bash
# #95 (#88): time the harness-base build after a source change, with and without the BuildKit pip
# cache. "v1" then "v2" = the same code with a one-line change, so the pip layer re-runs as after any
# code change. Own tags (vexds-pcbench:*), so the shared vexds-harness tag is never touched.
# usage: pipcache_bench.sh   (worktrees: ../VEXDS-pipcache = #95, ../VEXDS-mainAB = main)
# Result 2026-11-02 (srv038): cache v1 210 s, v2 30 s; main v1 170 s, v2 162 s.
# (Recreated 2026-11-03 from the session record.)
W=/local/cshalby-vexds/pcbench; mkdir -p $W
build() {  # name, worktree, marker
  local name=$1 wt=$2 marker=$3 ctx=$W/ctx-$1-$3
  mkdir -p "$ctx"
  cp -r $wt/pyproject.toml $wt/src $wt/docker "$ctx"/
  echo "# bench marker $marker" >> "$ctx/src/vexds/__init__.py"
  local s=$(date +%s)
  docker build -q --build-arg PYVER=3.11 -f "$ctx/docker/harness.Dockerfile" -t vexds-pcbench:$name-$marker "$ctx" >/dev/null 2>$W/$name-$marker.err
  echo "$name $marker rc=$? $(( $(date +%s) - s ))s"
}
build cache /export/home/cshalby/VEXDS-pipcache v1
build cache /export/home/cshalby/VEXDS-pipcache v2
build main /export/home/cshalby/VEXDS-mainAB v1
build main /export/home/cshalby/VEXDS-mainAB v2
