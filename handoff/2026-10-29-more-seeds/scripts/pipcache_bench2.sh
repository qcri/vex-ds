#!/bin/bash
# #95 (#88): per-CVE images (the Dockerfile ensure_cve_image writes) on each bench base from
# pipcache_bench.sh, with the cache mount ("yes") or main's --no-cache-dir ("no").
# usage: NUMEXPR=2.8.4 pipcache_bench2.sh
# Result 2026-11-02: langgraph-checkpoint 2.1.2 main 40-59 s, cache warm 11 s; numexpr 2.8.4 22 s -> 5 s;
# Pillow 10.1.0 15-16 s -> 2 s. (Recreated 2026-11-03 from the session record; Pillow ran in an
# earlier version of the loop.)
W=/local/cshalby-vexds/pcbench
seed() {  # name, base tag, mount (yes/no), reqs...
  local name=$1 base=$2 mount=$3; shift 3
  local ctx=$W/seed-$name-$(date +%s%N); mkdir -p $ctx
  local m=""; [ "$mount" = yes ] && m="--mount=type=cache,id=vexds-pip,target=/root/.cache/pip "
  local nc=""; [ "$mount" = no ] && nc="--no-cache-dir "
  printf 'FROM %s\nWORKDIR /app\nRUN %spip install %s--disable-pip-version-check %s\n' "$base" "$m" "$nc" "$(printf "'%s' " "$@")" > $ctx/Dockerfile
  local s=$(date +%s)
  docker build -q -t vexds-pcbench:seed-$name $ctx >/dev/null 2>$ctx/err
  echo "$name rc=$? $(( $(date +%s) - s ))s"
}
for v in v1 v2; do
  seed lg-cache-$v vexds-pcbench:cache-$v yes "langgraph-checkpoint==2.1.2" "coverage>=7.4"
  seed lg-main-$v vexds-pcbench:main-$v no "langgraph-checkpoint==2.1.2" "coverage>=7.4"
  seed numexpr-cache-$v vexds-pcbench:cache-$v yes "numexpr==$NUMEXPR" "coverage>=7.4" "numpy<2"
  seed numexpr-main-$v vexds-pcbench:main-$v no "numexpr==$NUMEXPR" "coverage>=7.4" "numpy<2"
  seed pillow-cache-$v vexds-pcbench:cache-$v yes "pillow==10.1.0" "coverage>=7.4"
  seed pillow-main-$v vexds-pcbench:main-$v no "pillow==10.1.0" "coverage>=7.4"
done
