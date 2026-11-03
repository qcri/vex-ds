#!/bin/bash
# #95 (#88): make test-slow on fresh images, twice, from ../VEXDS-pipcache: run 1 fills the pip
# cache, run 2 uses it (the normal case after a code change).
# Result 2026-11-02: run 1 7 min 49 s, run 2 6 min 19 s (1586 passed, 4 skipped); main 7:00-7:33.
# With #93 merged in as well (../VEXDS-combo, same command, --durations): 4 min 28 s.
# (Recreated 2026-11-03 from the session record.)
cd /export/home/cshalby/VEXDS-pipcache || exit 1
for run in 1 2; do
  docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '[-_]v0-2-0$' | xargs -r docker rmi >/dev/null 2>&1
  s=$(date +%s)
  PYTHONPATH=/export/home/cshalby/VEXDS-pipcache/src /export/home/cshalby/VEXDS/.venv-host/bin/python -m pytest -p no:cacheprovider -rfE > /local/cshalby-vexds/slow-pipcache-$run.txt 2>&1
  echo "run $run: pytest exit=$? wall=$(( $(date +%s) - s ))s" | tee -a /local/cshalby-vexds/slow-pipcache-$run.txt
done
